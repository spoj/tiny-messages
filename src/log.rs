//! Only the roster at the immediate parent can authorize an event.
use crate::{
    git::Git,
    mail,
    store::{Entry, Identity, Pending, State, oid},
};
use anyhow::{Context, Result, bail, ensure};
use std::{collections::HashSet, thread::sleep, time::Duration};

pub const EMPTY: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
const MAIN: &str = "refs/heads/main";
const INCOMING: &str = "refs/tmsg/incoming";
const COMMIT_LIMIT: usize = 128 * 1024;

pub struct Event {
    pub tree: String,
    pub body: Vec<u8>,
}

impl Git {
    pub fn event(&self, id: &str) -> Result<Option<Event>> {
        ensure!(oid(id), "expected a full commit ID");
        if self.str_out(&["cat-file", "-s", id])?.parse::<usize>()? > COMMIT_LIMIT {
            return Ok(None);
        }
        let raw = self.run(&["cat-file", "commit", id], &[])?;
        let Some(split) = raw.windows(2).position(|s| s == b"\n\n") else {
            return Ok(None);
        };
        let Ok(head) = std::str::from_utf8(&raw[..split]) else {
            return Ok(None);
        };
        // Never dispatch a foreign signature format or a second signature to Git.
        let mut lines = head.split('\n');
        let Some(tree) = lines
            .next()
            .and_then(|l| l.strip_prefix("tree "))
            .filter(|s| oid(s))
        else {
            return Ok(None);
        };
        let mut sig = false;
        for line in lines {
            if sig {
                if !line.starts_with(' ') {
                    return Ok(None);
                }
            } else if line == "gpgsig -----BEGIN SSH SIGNATURE-----" {
                sig = true;
            } else if !["parent ", "author ", "committer "]
                .iter()
                .any(|k| line.starts_with(k))
            {
                return Ok(None);
            }
        }
        if !sig || !head.ends_with("\n -----END SSH SIGNATURE-----") || head.contains('\0') {
            return Ok(None);
        }
        Ok(Some(Event {
            tree: tree.to_owned(),
            body: raw[split + 2..].to_vec(),
        }))
    }
    pub fn file_oid(&self, tree: &str) -> Result<Option<String>> {
        if tree == EMPTY {
            return Ok(None);
        }
        ensure!(oid(tree), "bad tree ID");
        // Never ask for the blob's size while browsing an inbox (partial clone).
        if self.str_out(&["cat-file", "-s", tree])?.parse::<usize>()? != 42 {
            return Ok(None);
        }
        let raw = self.run(&["cat-file", "tree", tree], &[])?;
        Ok(raw
            .strip_prefix(b"100644 attachment.age\0")
            .filter(|x| x.len() == 20)
            .map(hex::encode))
    }
    pub fn attachment(&self, data: &[u8]) -> Result<String> {
        let blob = String::from_utf8(self.run(&["hash-object", "-w", "--stdin"], data)?)?;
        let line = format!("100644 blob {}\tattachment.age\n", blob.trim_end());
        Ok(String::from_utf8(self.run(&["mktree"], line.as_bytes())?)?
            .trim_end()
            .to_owned())
    }
    pub fn download(&self, id: &str) -> Result<Vec<u8>> {
        ensure!(oid(id), "bad blob ID");
        if self.status(&["cat-file", "-e", id])?.0 != 0 {
            self.run(
                &[
                    "fetch",
                    "--no-filter",
                    "--no-write-fetch-head",
                    "--no-tags",
                    "--no-auto-maintenance",
                    "--no-recurse-submodules",
                    "origin",
                    id,
                ],
                &[],
            )?;
        }
        ensure!(
            self.str_out(&["cat-file", "-t", id])? == "blob"
                && self.str_out(&["cat-file", "-s", id])?.parse::<usize>()?
                    <= mail::MAX_FILE_CIPHER,
            "not a permitted attachment"
        );
        self.run(&["cat-file", "blob", id], &[])
    }
}

impl State {
    // A skipped commit is still part of the physical chain. Local I/O or verifier
    // errors are not the same thing as an unknown sender or a different addressee.
    fn apply(&mut self, g: &Git, me: &Identity, id: &str) -> Result<bool> {
        let Some(event) = g.event(id)? else {
            return Ok(false);
        };
        let Some(principal) = g.verify(id, &self.roster.allowed(&self.pin.admin))? else {
            return Ok(false);
        };
        if principal == "admin" {
            ensure!(event.tree == EMPTY, "admin event cannot have files");
            self.roster
                .replace(&self.pin.admin, &event.body)
                .context("invalid signed admin roster")?;
            me.check(self)?;
            return Ok(true);
        }
        ensure!(self.tip.is_some(), "genesis must have the admin signature");
        let Some(author) = self.roster.members.get(&principal) else {
            return Ok(false);
        };
        let file = event.tree != EMPTY;
        if (file && g.file_oid(&event.tree)?.is_none())
            || !event
                .body
                .starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----")
        {
            return Ok(false);
        }
        if let Some((my, secret)) = &me.device
            && self.roster.members.get(&my.short()) == Some(my)
        {
            let from = author.id();
            match mail::open(secret, &self.pin.genesis, &from, &my.id(), &event.body) {
                Ok(None) => (),
                Ok(Some(m)) if m.file.is_some() == file => self.inbox.push(Entry {
                    id: id.to_owned(),
                    from,
                    unread: true,
                }),
                _ => return Ok(false),
            }
        }
        Ok(true)
    }

    pub fn message(
        &self,
        g: &Git,
        me: &Identity,
        entry: &Entry,
    ) -> Result<(mail::Message, String)> {
        let (card, secret) = me.member()?;
        let event = g.event(&entry.id)?.context("missing indexed mail")?;
        let msg = mail::open(
            secret,
            &self.pin.genesis,
            &entry.from,
            &card.id(),
            &event.body,
        )?
        .context("cannot reopen indexed mail")?;
        Ok((msg, event.tree))
    }

    fn advance(&mut self, g: &Git, me: &Identity, id: &str) -> Result<()> {
        let accepted = self
            .apply(g, me, id)
            .with_context(|| format!("could not validate {id}"))?;
        if self.tip.is_none() {
            ensure!(
                id == self.pin.genesis && accepted,
                "wrong or invalid pinned genesis"
            );
        }
        if self.pending.as_ref().is_some_and(|p| p.id == id) {
            ensure!(accepted, "our pending commit failed validation");
            self.pending = None;
        }
        if !accepted {
            eprintln!("ignored invalid or unauthorized event {id}");
        }
        self.tip = Some(id.to_owned());
        Ok(())
    }

    fn fetch(&mut self, g: &Git, me: &Identity, rescan: bool) -> Result<()> {
        g.run(
            &[
                "fetch",
                "--no-tags",
                "--no-write-fetch-head",
                "--no-auto-maintenance",
                "--no-recurse-submodules",
                "--filter=blob:none",
                "origin",
                &format!("+{MAIN}:{INCOMING}"),
            ],
            &[],
        )
        .context("could not fetch main; check Git access and mailbox history")?;
        let head = g.str_out(&["rev-parse", "--verify", INCOMING])?;
        ensure!(oid(&head), "expected a SHA-1 Git repository");
        if !rescan && self.tip.as_ref() == Some(&head) {
            return Ok(());
        }
        let mut acked = HashSet::new();
        let previous = self.tip.clone();
        if rescan {
            acked.extend(
                self.inbox
                    .iter()
                    .filter(|e| !e.unread)
                    .map(|e| e.id.clone()),
            );
            self.tip = None;
            self.roster = Default::default();
            self.inbox.clear();
        }
        let first = self.tip.is_none();
        let range = self
            .tip
            .as_ref()
            .map_or_else(|| head.clone(), |base| format!("{base}..{head}"));
        let lines = g.str_out(&["rev-list", "--parents", "--reverse", &range, "--"])?;
        let mut checkpoint = !first;
        let mut saw_previous = !rescan || previous.is_none();
        for line in lines.lines() {
            let mut fields = line.split(' ');
            let id = fields.next().context("empty history record")?;
            ensure!(
                oid(id) && fields.next() == self.tip.as_deref() && fields.next().is_none(),
                "history is not a single-parent extension; refusing to reset"
            );
            checkpoint |= id == self.pin.checkpoint;
            saw_previous |= Some(id) == previous.as_deref();
            self.advance(g, me, id)?;
        }
        ensure!(
            self.tip.as_ref() == Some(&head) && checkpoint && saw_previous,
            "remote rollback or missing pinned checkpoint"
        );
        if rescan {
            for e in &mut self.inbox {
                e.unread = !acked.contains(&e.id);
            }
        }
        self.save(g)
    }

    pub fn prepare(
        &mut self,
        g: &Git,
        me: &Identity,
        tree: &str,
        body: &[u8],
        target: Option<crate::roster::Card>,
    ) -> Result<()> {
        let id = g.commit(self.tip.as_deref(), tree, body)?;
        ensure!(
            oid(&id) && g.event(&id)?.is_some(),
            "invalid or oversized candidate"
        );
        let signer = if target.is_some() {
            me.active(self)?.short()
        } else {
            "admin".to_owned()
        };
        ensure!(
            g.verify(&id, &self.roster.allowed(&self.pin.admin))?
                .as_deref()
                == Some(signer.as_str()),
            "wrong signing key or verifier"
        );
        if self.tip.is_none() {
            self.pin.genesis.clone_from(&id);
            self.pin.checkpoint.clone_from(&id);
        }
        // A proposal is reachable even if killed between updating the ref and state.
        g.run(
            &["update-ref", &format!("refs/tmsg/proposals/{id}"), &id],
            &[],
        )?;
        self.pending = Some(Pending {
            id,
            parent: self.tip.clone(),
            target,
        });
        self.save(g)
    }

    // Fetch before retrying. Never generate a new ciphertext on uncertain delivery.
    pub fn publish(&mut self, g: &Git, me: &Identity) -> Result<String> {
        for attempt in 0..4 {
            let p = self.pending.clone().context("no pending operation")?;
            let spec = format!("{}:{MAIN}", p.id);
            let failure = match g.run(&["push", "--quiet", "--no-verify", "origin", &spec], &[]) {
                Ok(_) => {
                    self.advance(g, me, &p.id)?;
                    self.save(g)?;
                    forget(g, &p.id);
                    return Ok(p.id);
                }
                Err(e) => e,
            };
            self.fetch(g, me, false)
                .with_context(|| format!("push unconfirmed ({failure:#}); run sync to recover"))?;
            if self.pending.is_none() {
                forget(g, &p.id);
                return Ok(p.id);
            }
            if self.tip == p.parent {
                return Err(failure)
                    .context("push unconfirmed; operation retained, retry with sync");
            }
            self.rebase(g, me, p)?;
            if attempt < 3 {
                sleep(Duration::from_millis(
                    80 * (1 << attempt) + u64::from(std::process::id() % 97),
                ));
            }
        }
        bail!("busy mailbox; retry with sync")
    }

    fn rebase(&mut self, g: &Git, me: &Identity, p: Pending) -> Result<()> {
        let eligible = p.target.as_ref().is_some_and(|t| {
            self.roster.members.get(&t.short()) == Some(t) && me.active(self).is_ok()
        });
        if !eligible {
            self.pending = None;
            self.save(g)?;
            forget(g, &p.id);
            bail!(
                "membership changed or admin edit conflicted; proposal not published, review the new roster"
            );
        }
        let event = g.event(&p.id)?.context("missing proposal")?;
        self.prepare(g, me, &event.tree, &event.body, p.target)?;
        forget(g, &p.id);
        Ok(())
    }

    pub fn sync(&mut self, g: &Git, me: &Identity, rescan: bool) -> Result<Option<String>> {
        let old = self.pending.clone();
        // A first push has no pre-existing main branch to fetch. Re-publishing
        // its identical root cannot fast-forward a different history.
        if self.tip.is_none()
            && old.is_some()
            && g.str_out(&["ls-remote", "--heads", "origin", MAIN])?
                .is_empty()
        {
            return self.publish(g, me).map(Some);
        }
        self.fetch(g, me, rescan)?;
        if let Some(p) = old {
            if self.pending.is_none() {
                forget(g, &p.id);
                return Ok(Some(p.id));
            }
            if self.tip != p.parent {
                self.rebase(g, me, p)?;
            }
            return self.publish(g, me).map(Some);
        }
        Ok(None)
    }
}

fn forget(g: &Git, id: &str) {
    let _ = g.run(
        &["update-ref", "-d", &format!("refs/tmsg/proposals/{id}")],
        &[],
    );
}
