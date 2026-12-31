//! The first receiver owns Iroh. Others subscribe over loopback and compete
//! for the same OS lock on EOF, so there's no daemon or stale PID to clean up.
use super::*;
use std::{fs::File, io::ErrorKind::*, net::Ipv4Addr, sync::Mutex};
use tiny_messages::net::accept_filtered;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
    time::{Instant, sleep, timeout},
};

const LOCAL_TIMEOUT: Duration = Duration::from_secs(5);
const CONCURRENCY: usize = 4;

fn lock(path: &Path) -> Result<Option<File>> {
    let file = File::options().create(true).write(true).truncate(false).open(path.with_extension("lock"))?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(fs::TryLockError::WouldBlock) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn address(dir: &Path, ident: &LocalIdentity) -> PathBuf {
    dir.join("keys").join(format!("{}.local", ident.id()))
}

pub(super) fn exclusive(dir: &Path, ident: &LocalIdentity) -> Result<File> {
    let path = address(dir, ident);
    let owner = lock(&path)?.context("identity already listening; serve requires a separate identity")?;
    fs::write(path, "serve")?;
    Ok(owner)
}

// Both sides prove access to the private rendezvous file before exchanging
// metadata. Send bodies separately, without JSON expansion.
async fn write_json(s: &mut TcpStream, value: &impl serde::Serialize) -> Result<()> {
    let data = serde_json::to_vec(value)?;
    s.write_u32(data.len().try_into()?).await?;
    s.write_all(&data).await?;
    Ok(())
}

async fn read_json<T: serde::de::DeserializeOwned>(s: &mut TcpStream) -> Result<T> {
    let len = s.read_u32().await? as usize;
    ensure!(len <= DEFAULT_MAX_BYTES, "oversize local header");
    let mut data = vec![0; len];
    s.read_exact(&mut data).await?;
    Ok(serde_json::from_slice(&data)?)
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Filter {
    allow: Allowlist,
    tags: Vec<String>,
    max_bytes: usize,
}

impl Filter {
    fn matches(&self, req: &IncomingRequest) -> bool {
        req.body.len() <= self.max_bytes && self.allow.is_allowed(&req.from_id).is_some()
            && (self.tags.is_empty() || req.header.tag.as_ref().is_some_and(|t| self.tags.contains(t)))
    }
}

type Delivery = (Arc<IncomingRequest>, oneshot::Sender<bool>);
type Clients = Arc<Mutex<Vec<(Filter, mpsc::Sender<Delivery>)>>>;

async fn subscriber(mut s: TcpStream, key: [u8; 32], ready: Ready, clients: Clients) -> Result<()> {
    s.set_nodelay(true)?;
    let (tx, mut rx) = mpsc::channel(CONCURRENCY);
    timeout(LOCAL_TIMEOUT, async {
        let mut proof = [0; 16];
        s.read_exact(&mut proof).await?;
        ensure!(proof == key[..16], "unknown local subscriber");
        s.write_all(&key[16..]).await?;
        let filter = read_json(&mut s).await?;
        let mut peers = clients.lock().unwrap();
        peers.retain(|(_, tx)| !tx.is_closed());
        peers.push((filter, tx));
        Ok(())
    }).await??;
    write_json(&mut s, &ready).await?;
    loop {
        let Some((req, ack)) = (tokio::select! {
            msg = rx.recv() => msg,
            _ = s.read_u8() => None, // subscriber exited
        }) else { return Ok(()) };
        timeout(LOCAL_TIMEOUT, async {
            write_json(&mut s, &(&*req, req.body.len())).await?;
            s.write_all(&req.body).await?;
            let _ = ack.send(s.read_u8().await? != 0);
            Ok::<_, anyhow::Error>(())
        }).await??;
    }
}

pub(super) struct Receiver {
    filter: Filter,
    opts: ListenOpts,
    json: bool,
}

impl Receiver {
    pub fn new(listen: Subscription, allow: Allowlist, max_bytes: usize, json: bool) -> Self {
        Self { filter: Filter { allow, tags: listen.tags, max_bytes }, opts: listen.opts, json }
    }

    fn deliver(&self, req: &mut IncomingRequest) -> OutgoingResponse {
        req.from_name = self.filter.allow.is_allowed(&req.from_id).flatten();
        deliver_incoming_msg(req, self.opts.save_dir.as_deref(), self.json)
    }

    async fn fanout(self: Arc<Self>, mut req: IncomingRequest, clients: Clients) -> (OutgoingResponse, bool) {
        let reject = |msg| OutgoingResponse {
            header: ResponseHeader::err(req.header.id.clone(), msg),
            body: vec![],
        };
        if req.header.kind != RequestKind::Msg { return (reject("use serve for call"), false); }
        let counted = self.filter.matches(&req);
        let mut out = if counted { self.deliver(&mut req) } else { reject("no matching listener") };
        let req = Arc::new(req);
        let mut replies = Vec::new();
        for (filter, tx) in clients.lock().unwrap().iter() {
            if filter.matches(&req) {
                let (ack, reply) = oneshot::channel();
                if tx.try_send((req.clone(), ack)).is_ok() { replies.push(reply); }
            }
        }
        for reply in replies {
            if reply.await.unwrap_or(false) { out.header = ResponseHeader::ok(req.header.id.clone()); }
        }
        (out, counted)
    }

    async fn own(self: Arc<Self>, built: &BuiltEndpoint, ready: Ready, listener: TcpListener, key: [u8; 32], max: Option<usize>, left: Option<Duration>) -> Result<usize> {
        let clients = Clients::default();
        let authorize = |id: &iroh::EndpointId| {
            let peers = clients.lock().unwrap();
            let active = peers.iter().filter(|(_, tx)| !tx.is_closed()).map(|(f, _)| f);
            std::iter::once(&self.filter).chain(active)
                .filter_map(|f| Some((f.allow.is_allowed(id)?, f.max_bytes)))
                .max_by_key(|(_, bytes)| *bytes)
        };
        let peers = clients.clone();
        let owner = self.clone();
        let network = accept_filtered(built, authorize, CONCURRENCY, max, left,
            move |req| owner.clone().fanout(req, peers.clone()));
        tokio::pin!(network);
        loop {
            tokio::select! {
                count = &mut network => return count,
                conn = listener.accept() => {
                    tokio::spawn(subscriber(conn?.0, key, ready.clone(), clients.clone()));
                }
            }
        }
    }

    async fn follow(&self, mut s: TcpStream, key: [u8; 32], handled: &mut usize, max: Option<usize>) -> Result<()> {
        s.set_nodelay(true)?;
        s.write_all(&key[..16]).await?;
        let mut proof = [0; 16];
        s.read_exact(&mut proof).await?;
        ensure!(proof == key[16..], "invalid local listener");
        write_json(&mut s, &self.filter).await?;
        read_json::<Ready>(&mut s).await?.announce(self.opts.ready_file.as_deref())?;
        while max != Some(*handled) {
            let (mut req, len): (IncomingRequest, usize) = read_json(&mut s).await?;
            ensure!(len <= self.filter.max_bytes, "oversize local message");
            req.body.resize(len, 0);
            s.read_exact(&mut req.body).await?;
            ensure!(self.filter.matches(&req), "unexpected local delivery");
            let reply = self.deliver(&mut req);
            *handled += 1;
            s.write_u8(u8::from(reply.header.ok)).await?;
        }
        Ok(())
    }

    async fn join(&self, path: &Path, handled: &mut usize, max: Option<usize>) -> Result<Option<File>> {
        let mut retry = false;
        while max != Some(*handled) {
            if let Some(owner) = lock(path)? {
                return Ok(Some(owner));
            }
            // Another process can hold the lock before publishing its new port.
            let data = fs::read(path).unwrap_or_default();
            ensure!(!retry || data != b"serve", "identity is in use by serve");
            retry = true;
            if let Ok((port, key)) = serde_json::from_slice::<(u16, [u8; 32])>(&data)
                && let Ok(s) = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await
            {
                if let Err(e) = self.follow(s, key, handled, max).await {
                    match e.downcast_ref::<io::Error>().map(io::Error::kind) {
                        Some(UnexpectedEof | ConnectionReset | BrokenPipe | ConnectionAborted) => continue,
                        _ => return Err(e),
                    }
                }
            } else {
                sleep(Duration::from_millis(30)).await;
            }
        }
        Ok(None)
    }

    pub async fn run(self, dir: &Path, ident: &LocalIdentity, relay: &RelaySetting, max: Option<usize>, seconds: Option<u64>) -> Result<usize> {
        let path = address(dir, ident);
        let mut handled = 0;
        let started = Instant::now();
        let budget = seconds.map(Duration::from_secs);
        let join = self.join(&path, &mut handled, max);
        let owner = match budget {
            Some(left) => timeout(left, join).await.unwrap_or(Ok(None))?,
            None => join.await?,
        };
        let Some(_owner) = owner else { return Ok(handled) };
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let mut key = [0u8; 32];
        getrandom::fill(&mut key)?;
        fs::write(&path, serde_json::to_vec(&(listener.local_addr()?.port(), key))?)?;
        let left = budget.map(|b| b.saturating_sub(started.elapsed()));
        let built = build_endpoint(ident, relay, true, Duration::from_secs(20)).await?;
        let ready = Ready::new(ident, &built);
        ready.announce(self.opts.ready_file.as_deref())?;
        let remaining = max.map(|n| n - handled);
        handled += Arc::new(self).own(&built, ready, listener, key, remaining, left).await?;
        built.close(None).await;
        Ok(handled)
    }
}
