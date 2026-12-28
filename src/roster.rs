//! The public roster is deliberately a narrow subset of OpenSSH allowed_signers.
use crate::mail;
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const TYPE: &str = "ssh-mldsa44-ed25519";

pub fn digest(blob: &str) -> Result<String> {
    // SSH wire encoding: string algorithm, string ML-DSA-44 + Ed25519 public key.
    let raw = STANDARD.decode(blob)?;
    ensure!(
        raw.len() == 1371
            && raw.starts_with(b"\0\0\0\x13ssh-mldsa44-ed25519\0\0\x05\x40")
            && STANDARD.encode(&raw) == blob,
        "expected a canonical {TYPE} key"
    );
    Ok(hex::encode(Sha256::digest(&raw)))
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct Card {
    pub sign: String,
    pub age: String,
}

impl Card {
    pub fn id(&self) -> String {
        digest(&self.sign).expect("validated signing key")
    }

    pub fn short(&self) -> String {
        self.id()[..16].to_owned()
    }

    pub fn row(&self) -> String {
        format!("{} {TYPE} {} {}\n", self.short(), self.sign, self.age)
    }

    pub fn parse(line: &str) -> Result<Self> {
        let mut fields = line.split(' ');
        let fp = fields.next().unwrap_or_default();
        ensure!(fields.next() == Some(TYPE), "expected {TYPE}");
        let sign = fields.next().unwrap_or_default();
        let age = fields.next().unwrap_or_default();
        ensure!(
            fields.next().is_none() && &digest(sign)?[..16] == fp,
            "invalid public row or fingerprint"
        );
        mail::validate_recipient(age)?;
        Ok(Self {
            sign: sign.to_owned(),
            age: age.to_owned(),
        })
    }
}

#[derive(Default, Serialize, Deserialize, Clone)]
pub struct Roster {
    pub members: BTreeMap<String, Card>,
    retired: BTreeSet<String>,
    retired_age: BTreeSet<String>,
}

impl Roster {
    pub fn allowed(&self, admin: &str) -> String {
        let mut out = format!("admin {TYPE} {admin}\n");
        for (fp, c) in &self.members {
            out.push_str(&format!("{fp} {TYPE} {}\n", c.sign));
        }
        out
    }

    pub fn body(&self) -> String {
        self.members.values().map(Card::row).collect()
    }

    pub fn replace(&mut self, admin: &str, body: &[u8]) -> Result<()> {
        let admin_fp = &digest(admin)?[..16];
        let mut next = BTreeMap::new();
        let mut recipients = BTreeSet::new();
        let text = std::str::from_utf8(body)?;
        ensure!(
            text.is_empty() || text.ends_with('\n'),
            "unterminated roster"
        );
        for row in text.split_terminator('\n') {
            ensure!(next.len() < 24, "at most 24 active devices");
            let card = Card::parse(row)?;
            let fp = card.short();
            ensure!(
                fp != admin_fp
                    && !self.retired.contains(&fp)
                    && !self.retired_age.contains(&card.age),
                "reserved or retired device key"
            );
            ensure!(
                next.last_key_value().is_none_or(|(k, _)| k < &fp)
                    && recipients.insert(card.age.clone()),
                "duplicate keys or unsorted roster"
            );
            ensure!(
                self.members.get(&fp).is_none_or(|c| c == &card)
                    && self
                        .members
                        .iter()
                        .all(|(other, c)| *other == fp || c.age != card.age),
                "a device key cannot be reassigned"
            );
            next.insert(fp, card);
        }
        for (fp, card) in &self.members {
            if !next.contains_key(fp) {
                self.retired.insert(fp.clone());
                self.retired_age.insert(card.age.clone());
            }
        }
        self.members = next;
        Ok(())
    }
}
