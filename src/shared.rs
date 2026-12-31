//! The first receiver owns Iroh. Others subscribe over loopback and compete
//! for the same OS lock on EOF, so there's no daemon or stale PID to clean up.
use super::*;
use std::{fs::File, io::ErrorKind::*, net::Ipv4Addr, sync::Mutex};
use tiny_messages::{
    net::{ExchangeResult, LocalDelivery, accept_filtered},
    peers::ResolvedTarget,
};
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

async fn connect(port: u16, key: [u8; 32]) -> Result<TcpStream> {
    let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await?;
    s.set_nodelay(true)?;
    s.write_all(&key[..16]).await?;
    let mut proof = [0; 16];
    s.read_exact(&mut proof).await?;
    ensure!(proof == key[16..], "invalid local listener");
    Ok(s)
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct Message {
    pub target: ResolvedTarget,
    pub header: RequestHeader,
    pub dial: DialOpts,
    pub max_bytes: usize,
    pub len: usize,
}

impl Message {
    async fn exchange(&self, built: &BuiltEndpoint, body: &[u8]) -> Result<ExchangeResult> {
        let opts = ExchangeOpts {
            direct_addrs: &self.dial.addrs,
            max_response_bytes: self.max_bytes,
            timeout: Duration::from_secs(self.dial.timeout),
            retry: Duration::from_secs(self.dial.retry),
        };
        run_exchange(built, &self.target, self.header.clone(), body, opts).await
    }

    // A local send can race the previous owner's exit. Retry only the
    // rendezvous, never the message: a lost delivery ACK is ambiguous.
    async fn listener(&self, dir: &Path, ident: &LocalIdentity) -> Result<Option<TcpStream>> {
        let path = address(dir, ident);
        let local = ident.id() == self.target.id;
        let start = Instant::now();
        loop {
            if !path.exists() || lock(&path)?.is_some() {
                if !local {
                    return Ok(None);
                }
            } else {
                let data = fs::read(&path)?;
                ensure!(data != b"serve", "cannot send as an active serve identity");
                if let Ok((port, key)) = serde_json::from_slice(&data)
                    && let Ok(s) = timeout(LOCAL_TIMEOUT, connect(port, key)).await?
                {
                    return Ok(Some(s));
                }
            }
            ensure!(
                start.elapsed() < Duration::from_secs(self.dial.retry.max(1)),
                "no active local listener"
            );
            sleep(Duration::from_millis(30)).await;
        }
    }

    pub async fn send(
        &self,
        dir: &Path,
        ident: &LocalIdentity,
        relay: &RelaySetting,
        body: &[u8],
    ) -> Result<ExchangeResult> {
        if let Some(mut s) = self.listener(dir, ident).await? {
            s.write_u8(1).await?;
            write_json(&mut s, self).await?;
            s.write_all(body).await?;
            let wait =
                Duration::from_secs(self.dial.timeout.max(self.dial.retry).saturating_add(self.dial.timeout));
            let result: Result<ExchangeResult, String> = timeout(wait, read_json(&mut s)).await??;
            return result.map_err(anyhow::Error::msg);
        }
        let built =
            build_endpoint(ident, relay, false, Duration::from_secs(self.dial.timeout.max(5))).await?;
        let result = self.exchange(&built, body).await;
        built.close(Some(Duration::from_millis(300))).await;
        result
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Filter {
    allow: Allowlist,
    tags: Vec<String>,
    max_bytes: usize,
}

impl Filter {
    fn matches(&self, req: &IncomingRequest) -> bool {
        req.body.len() <= self.max_bytes
            && self.allow.is_allowed(&req.from_id).is_some()
            && (self.tags.is_empty() || req.header.tag.as_ref().is_some_and(|t| self.tags.contains(t)))
    }
}

type Delivery = (Arc<IncomingRequest>, oneshot::Sender<bool>);
type Clients = Arc<Mutex<Vec<(Filter, mpsc::Sender<Delivery>)>>>;

#[derive(Clone)]
struct Hub {
    key: [u8; 32],
    ready: Ready,
    built: BuiltEndpoint,
    clients: Clients,
    owner: Arc<Receiver>,
    local: mpsc::Sender<LocalDelivery>,
}

impl Hub {
    async fn handle(self, mut s: TcpStream) -> Result<()> {
        s.set_nodelay(true)?;
        let send = timeout(LOCAL_TIMEOUT, async {
            let mut proof = [0; 16];
            s.read_exact(&mut proof).await?;
            ensure!(proof == self.key[..16], "unknown local subscriber");
            s.write_all(&self.key[16..]).await?;
            Ok(s.read_u8().await? == 1)
        })
        .await??;
        if send {
            let msg: Message = read_json(&mut s).await?;
            ensure!(msg.header.kind == RequestKind::Msg && msg.len <= msg.max_bytes, "invalid send");
            let mut body = vec![0; msg.len];
            s.read_exact(&mut body).await?;
            if msg.target.id.to_string() != self.ready.id {
                let result = msg.exchange(&self.built, &body).await.map_err(|e| format!("{e:#}"));
                return write_json(&mut s, &result).await;
            }
            // Iroh cannot dial itself. Count same-device delivery in the same
            // loop as remote delivery so recv and --max cannot overrun.
            let req = IncomingRequest {
                from_id: msg.target.id,
                from_name: None,
                header: msg.header,
                body,
                paths: vec!["local".into()],
            };
            let job: LocalDelivery = Box::pin(async move {
                let paths = req.paths.clone();
                let (reply, counted) = self.owner.fanout(req, self.clients).await;
                let result = Ok::<_, String>(ExchangeResult {
                    id: reply.header.id.clone(),
                    response: reply.header,
                    body: vec![],
                    connect_ms: 0,
                    paths,
                });
                let _ = write_json(&mut s, &result).await;
                counted
            });
            let _ = self.local.send(job).await;
            return Ok(());
        }

        let filter = read_json(&mut s).await?;
        let (tx, mut rx) = mpsc::channel(CONCURRENCY);
        {
            let mut peers = self.clients.lock().unwrap();
            peers.retain(|(_, tx)| !tx.is_closed());
            peers.push((filter, tx));
        }
        write_json(&mut s, &self.ready).await?;
        loop {
            let Some((req, ack)) = (tokio::select! {
                msg = rx.recv() => msg,
                _ = s.read_u8() => None, // subscriber exited
            }) else {
                return Ok(());
            };
            timeout(LOCAL_TIMEOUT, async {
                write_json(&mut s, &(&*req, req.body.len())).await?;
                s.write_all(&req.body).await?;
                let _ = ack.send(s.read_u8().await? != 0);
                Ok::<_, anyhow::Error>(())
            })
            .await??;
        }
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
        let reject =
            |msg| OutgoingResponse { header: ResponseHeader::err(req.header.id.clone(), msg), body: vec![] };
        if req.header.kind != RequestKind::Msg {
            return (reject("use serve for call"), false);
        }
        let counted = self.filter.matches(&req);
        let mut out = if counted { self.deliver(&mut req) } else { reject("no matching listener") };
        let req = Arc::new(req);
        let mut replies = Vec::new();
        for (filter, tx) in clients.lock().unwrap().iter() {
            if filter.matches(&req) {
                let (ack, reply) = oneshot::channel();
                if tx.try_send((req.clone(), ack)).is_ok() {
                    replies.push(reply);
                }
            }
        }
        for reply in replies {
            if reply.await.unwrap_or(false) {
                out.header = ResponseHeader::ok(req.header.id.clone());
            }
        }
        (out, counted)
    }

    async fn own(
        self: Arc<Self>,
        built: &BuiltEndpoint,
        ready: Ready,
        listener: TcpListener,
        key: [u8; 32],
        max: Option<usize>,
        left: Option<Duration>,
    ) -> Result<usize> {
        let clients = Clients::default();
        let authorize = |id: &iroh::EndpointId| {
            let peers = clients.lock().unwrap();
            let active = peers.iter().filter(|(_, tx)| !tx.is_closed()).map(|(f, _)| f);
            std::iter::once(&self.filter)
                .chain(active)
                .filter_map(|f| Some((f.allow.is_allowed(id)?, f.max_bytes)))
                .max_by_key(|(_, bytes)| *bytes)
        };
        let peers = clients.clone();
        let owner = self.clone();
        let (local, jobs) = mpsc::channel(CONCURRENCY);
        let hub =
            Hub { key, ready, built: built.clone(), clients: clients.clone(), owner: self.clone(), local };
        let network = accept_filtered(built, authorize, CONCURRENCY, max, left, jobs, move |req| {
            owner.clone().fanout(req, peers.clone())
        });
        tokio::pin!(network);
        loop {
            tokio::select! {
                count = &mut network => return count,
                conn = listener.accept() => {
                    tokio::spawn(hub.clone().handle(conn?.0));
                }
            }
        }
    }

    async fn follow(&self, port: u16, key: [u8; 32], handled: &mut usize, max: Option<usize>) -> Result<()> {
        let mut s = timeout(LOCAL_TIMEOUT, connect(port, key)).await??;
        s.write_u8(0).await?;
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
            if let Ok((port, key)) = serde_json::from_slice(&data) {
                if let Err(e) = self.follow(port, key, handled, max).await {
                    match e.downcast_ref::<io::Error>().map(io::Error::kind) {
                        Some(
                            UnexpectedEof | ConnectionReset | BrokenPipe | ConnectionAborted
                            | ConnectionRefused,
                        ) => sleep(Duration::from_millis(30)).await,
                        _ => return Err(e),
                    }
                }
            } else {
                sleep(Duration::from_millis(30)).await;
            }
        }
        Ok(None)
    }

    pub async fn run(
        self,
        dir: &Path,
        ident: &LocalIdentity,
        relay: &RelaySetting,
        max: Option<usize>,
        seconds: Option<u64>,
    ) -> Result<usize> {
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
        let mut opts = File::options();
        opts.create(true).write(true).truncate(true);
        let mut file = opts.open(&path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(&serde_json::to_vec(&(listener.local_addr()?.port(), key))?)?;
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
