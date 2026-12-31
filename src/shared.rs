//! The first receiver owns Iroh. Others subscribe over loopback and compete
//! for the same OS lock on EOF, so there's no daemon or stale PID to clean up.
use super::*;
use std::{
    collections::HashMap,
    fs::File,
    io::ErrorKind::*,
    net::Ipv4Addr,
    sync::{Mutex, atomic::AtomicUsize},
};
use tiny_messages::{
    net::{ExchangeResult, LocalDelivery, accept_filtered, reserve},
    peers::ResolvedTarget,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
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

// Distinguish older, message-only shared listeners before sending any payload.
#[derive(serde::Serialize, serde::Deserialize)]
struct Address {
    port: u16,
    key: [u8; 32],
}

fn rendezvous(path: &Path) -> Result<Option<Address>> {
    let data = fs::read(path).unwrap_or_default();
    ensure!(!data.starts_with(b"[") && data != b"serve", "restart the pre-2.2 listener first");
    Ok(serde_json::from_slice(&data).ok())
}

// Both sides prove access to the private rendezvous file before exchanging
// metadata. Send bodies separately, without JSON expansion.
async fn write_json(s: &mut (impl AsyncWrite + Unpin), value: &impl serde::Serialize) -> Result<()> {
    let data = serde_json::to_vec(value)?;
    s.write_u32(data.len().try_into()?).await?;
    s.write_all(&data).await?;
    Ok(())
}

async fn read_json<T: serde::de::DeserializeOwned>(s: &mut (impl AsyncRead + Unpin)) -> Result<T> {
    let len = s.read_u32().await? as usize;
    ensure!(len <= DEFAULT_MAX_BYTES, "oversize local header");
    let mut data = vec![0; len];
    s.read_exact(&mut data).await?;
    Ok(serde_json::from_slice(&data)?)
}

async fn read_body(s: &mut (impl AsyncRead + Unpin), len: usize, limit: usize) -> Result<Vec<u8>> {
    ensure!(len <= limit, "oversize local payload");
    let mut body = vec![0; len];
    s.read_exact(&mut body).await?;
    Ok(body)
}

async fn write_exchange(s: &mut TcpStream, result: Result<ExchangeResult>) -> Result<()> {
    let mut body = vec![];
    let meta = result
        .map(|mut r| {
            body = std::mem::take(&mut r.body);
            r
        })
        .map_err(|e| format!("{e:#}"));
    write_json(s, &(meta, body.len())).await?;
    s.write_all(&body).await?;
    Ok(())
}

async fn connect(Address { port, key }: Address) -> Result<TcpStream> {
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
                if let Some(addr) = rendezvous(&path)?
                    && let Ok(s) = timeout(LOCAL_TIMEOUT, connect(addr)).await?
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
            let wait =
                Duration::from_secs(self.dial.timeout.max(self.dial.retry).saturating_add(self.dial.timeout));
            return timeout(wait, async {
                s.write_u8(1).await?;
                write_json(&mut s, self).await?;
                s.write_all(body).await?;
                let (meta, len): (Result<ExchangeResult, String>, usize) = read_json(&mut s).await?;
                let mut result = meta.map_err(anyhow::Error::msg)?;
                result.body = read_body(&mut s, len, self.max_bytes).await?;
                Ok(result)
            })
            .await?;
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
    service: bool,
}

impl Filter {
    fn matches(&self, req: &IncomingRequest) -> bool {
        if req.body.len() > self.max_bytes || self.allow.is_allowed(&req.from_id).is_none() {
            return false;
        }
        let tagged = req.header.tag.as_ref().is_some_and(|t| self.tags.contains(t));
        match req.header.kind {
            RequestKind::Msg => self.tags.is_empty() || (!self.service && tagged),
            RequestKind::Req => self.service && self.tags.is_empty() && req.header.tag.is_none(),
            RequestKind::TaggedReq => self.service && tagged,
            RequestKind::Ping => false,
        }
    }
}

type Delivery = (Arc<IncomingRequest>, oneshot::Sender<OutgoingResponse>);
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
            let body = read_body(&mut s, msg.len, msg.max_bytes).await?;
            if msg.target.id.to_string() != self.ready.id {
                return write_exchange(&mut s, msg.exchange(&self.built, &body).await).await;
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
                let result = Ok(ExchangeResult {
                    id: reply.header.id.clone(),
                    response: reply.header,
                    body: reply.body,
                    connect_ms: 0,
                    paths,
                });
                let _ = write_exchange(&mut s, result).await;
                counted
            });
            let _ = self.local.send(job).await;
            return Ok(());
        }

        let filter: Filter = read_json(&mut s).await?;
        let (tx, mut rx) = mpsc::channel(CONCURRENCY);
        let limit = filter.max_bytes;
        let registered = {
            let mut peers = self.clients.lock().unwrap();
            peers.retain(|(_, tx)| !tx.is_closed());
            let taken = |f: &Filter| f.service && f.tags == filter.tags;
            if filter.service && (taken(&self.owner.filter) || peers.iter().any(|(f, _)| taken(f))) {
                Err("service tag already registered")
            } else {
                peers.push((filter, tx));
                Ok(&self.ready)
            }
        };
        write_json(&mut s, &registered).await?;
        if registered.is_err() {
            return Ok(());
        }

        // Calls may finish out of order. Correlate on a local sequence, never
        // the message ID chosen by the remote peer.
        let (mut read, mut write) = s.into_split();
        let pending = Mutex::new(HashMap::new());
        let send = async {
            let mut seq = 0u64;
            while let Some((req, reply)) = rx.recv().await {
                seq += 1;
                pending.lock().unwrap().insert(seq, reply);
                write_json(&mut write, &(seq, &*req, req.body.len())).await?;
                write.write_all(&req.body).await?;
            }
            Ok::<_, anyhow::Error>(())
        };
        let receive = async {
            loop {
                let (seq, header, len): (u64, ResponseHeader, usize) = read_json(&mut read).await?;
                let body = read_body(&mut read, len, limit).await?;
                let reply = pending.lock().unwrap().remove(&seq).context("unknown subscriber reply")?;
                let _ = reply.send(OutgoingResponse { header, body });
            }
        };
        tokio::select! {
            result = send => result,
            result = receive => result,
        }
    }
}

pub(super) struct Handler {
    pub program: OsString,
    pub args: Vec<OsString>,
    pub ident: LocalIdentity,
    pub concurrency: usize,
}

pub(super) struct Receiver {
    filter: Filter,
    opts: ListenOpts,
    json: bool,
    handler: Option<Handler>,
    slots: AtomicUsize,
    permits: tokio::sync::Semaphore,
}

impl Receiver {
    pub fn new(
        listen: Subscription,
        allow: Allowlist,
        max_bytes: usize,
        json: bool,
        handler: Option<Handler>,
    ) -> Self {
        let filter = Filter { allow, tags: listen.tags, max_bytes, service: handler.is_some() };
        let permits = tokio::sync::Semaphore::new(handler.as_ref().map_or(CONCURRENCY, |h| h.concurrency));
        Self { filter, opts: listen.opts, json, handler, slots: AtomicUsize::new(usize::MAX), permits }
    }

    fn concurrency(&self) -> usize {
        self.handler.as_ref().map_or(CONCURRENCY, |h| h.concurrency)
    }

    async fn deliver(&self, req: &mut IncomingRequest) -> OutgoingResponse {
        req.from_name = self.filter.allow.is_allowed(&req.from_id).flatten();
        if req.header.kind == RequestKind::Msg {
            return deliver_incoming_msg(req, self.opts.save_dir.as_deref(), self.json);
        }
        let h = self.handler.as_ref().expect("only a matching service receives calls");
        run_exec_handler(&h.program, &h.args, &h.ident, req, self.filter.max_bytes).await
    }

    async fn fanout(self: Arc<Self>, mut req: IncomingRequest, clients: Clients) -> (OutgoingResponse, bool) {
        let call = req.header.kind != RequestKind::Msg;
        let matches = self.filter.matches(&req);
        let _permit = if matches && call {
            let Ok(permit) = self.permits.try_acquire() else {
                return (
                    OutgoingResponse {
                        header: ResponseHeader::err(req.header.id, "service busy"),
                        body: vec![],
                    },
                    false,
                );
            };
            Some(permit)
        } else {
            None
        };
        let counted = matches && reserve(&self.slots);
        let mut out = if counted {
            self.deliver(&mut req).await
        } else {
            let reason = if call { "no authorized handler for this tag" } else { "no matching listener" };
            OutgoingResponse { header: ResponseHeader::err(req.header.id.clone(), reason), body: vec![] }
        };
        if call && counted {
            return (out, true);
        }
        let req = Arc::new(req);
        let mut replies = Vec::new();
        for (filter, tx) in clients.lock().unwrap().iter() {
            if filter.matches(&req) {
                let (ack, reply) = oneshot::channel();
                if tx.try_send((req.clone(), ack)).is_ok() {
                    replies.push(reply);
                }
                if call {
                    break;
                }
            }
        }
        for reply in replies {
            if call {
                out = reply.await.unwrap_or_else(|_| OutgoingResponse {
                    header: ResponseHeader::err(
                        req.header.id.clone(),
                        "handler disconnected; outcome unknown",
                    ),
                    body: vec![],
                });
            } else if let Ok(Ok(response)) = timeout(LOCAL_TIMEOUT, reply).await
                && response.header.ok
            {
                out = response;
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
        // Leave independent capacity for chat while a service is busy.
        let network = accept_filtered(
            built,
            authorize,
            self.concurrency() + CONCURRENCY,
            max,
            left,
            jobs,
            move |req| owner.clone().fanout(req, peers.clone()),
        );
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

    async fn follow(
        self: &Arc<Self>,
        addr: Address,
        handled: &mut usize,
        max: Option<usize>,
        deadline: Option<Instant>,
    ) -> Result<()> {
        let mut s = timeout(LOCAL_TIMEOUT, connect(addr)).await??;
        s.write_u8(0).await?;
        write_json(&mut s, &self.filter).await?;
        let ready: Result<Ready, String> = read_json(&mut s).await?;
        ready.map_err(anyhow::Error::msg)?.announce(self.opts.ready_file.as_deref())?;
        let (mut read, write) = s.into_split();
        let write = Arc::new(tokio::sync::Mutex::new(write));
        let mut tasks = tokio::task::JoinSet::new();
        while max != Some(*handled) {
            let next = read_json(&mut read);
            let (seq, mut req, len): (u64, IncomingRequest, usize) = match deadline {
                Some(end) => match tokio::time::timeout_at(end, next).await {
                    Ok(result) => result?,
                    Err(_) => break,
                },
                None => next.await?,
            };
            req.body = read_body(&mut read, len, self.filter.max_bytes).await?;
            ensure!(self.filter.matches(&req), "unexpected local delivery");
            let receiver = self.clone();
            let writer = write.clone();
            let process = async move {
                let reply = receiver.deliver(&mut req).await;
                let mut writer = writer.lock().await;
                write_json(&mut *writer, &(seq, reply.header, reply.body.len())).await?;
                writer.write_all(&reply.body).await?;
                Ok::<_, anyhow::Error>(())
            };
            *handled += 1;
            if self.handler.is_some() {
                tasks.spawn(process);
                if tasks.len() >= self.concurrency() {
                    tasks.join_next().await.unwrap()??;
                }
            } else {
                process.await?;
            }
        }
        while let Some(result) = tasks.join_next().await {
            result??;
        }
        Ok(())
    }

    async fn join(
        self: &Arc<Self>,
        path: &Path,
        handled: &mut usize,
        max: Option<usize>,
        deadline: Option<Instant>,
    ) -> Result<Option<File>> {
        while max != Some(*handled) && deadline.is_none_or(|end| Instant::now() < end) {
            if let Some(owner) = lock(path)? {
                return Ok(Some(owner));
            }
            if let Some(addr) = rendezvous(path)? {
                if let Err(e) = self.follow(addr, handled, max, deadline).await {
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
        let receiver = Arc::new(self);
        let owner = receiver.join(&path, &mut handled, max, budget.map(|d| started + d)).await?;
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
        let left = budget.map(|b| b.saturating_sub(started.elapsed()));
        let built = build_endpoint(ident, relay, true, Duration::from_secs(20)).await?;
        file.write_all(&serde_json::to_vec(&Address { port: listener.local_addr()?.port(), key })?)?;
        let ready = Ready::new(ident, &built);
        ready.announce(receiver.opts.ready_file.as_deref())?;
        let remaining = max.map(|n| n - handled);
        if let Some(n) = remaining {
            receiver.slots.store(n, std::sync::atomic::Ordering::Relaxed);
        }
        handled += receiver.own(&built, ready, listener, key, remaining, left).await?;
        built.close(None).await;
        Ok(handled)
    }
}
