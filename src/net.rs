use crate::{
    identity::LocalIdentity,
    peers::{Allowlist, ResolvedTarget},
    wire::{
        ALPN, PROTOCOL_VERSION, RequestHeader, RequestKind, ResponseHeader, read_frame, write_frame,
    },
};
use anyhow::{Context, Result, bail, ensure};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayMap, RelayMode, RelayUrl, TransportAddr,
    endpoint::{Connection, presets},
};
use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;

#[derive(Debug, Clone)]
pub enum RelaySetting {
    DefaultN0,
    Disabled,
    Custom(RelayUrl),
}

impl RelaySetting {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "n0" | "default" => Ok(Self::DefaultN0),
            "none" | "disabled" | "off" => Ok(Self::Disabled),
            _ => {
                let url: RelayUrl = raw
                    .trim()
                    .parse()
                    .with_context(|| format!("invalid relay setting '{raw}' (expected URL, 'n0', or 'none')"))?;
                Ok(Self::Custom(url))
            }
        }
    }

    /// Return a peer-table relay URL only when the CLI override is an explicit URL (not 'n0'/'none').
    pub fn peer_relay_override(raw: Option<&str>) -> Option<&str> {
        raw.filter(|r| {
            !matches!(
                r.trim().to_ascii_lowercase().as_str(),
                "n0" | "default" | "none" | "disabled" | "off"
            )
        })
    }
}

#[derive(Debug, Clone)]
pub struct BuiltEndpoint {
    endpoint: Endpoint,
    online_ms: u128,
    home_relay: Option<RelayUrl>,
}

impl BuiltEndpoint {
    pub fn online_ms(&self) -> u128 {
        self.online_ms
    }

    pub fn home_relay(&self) -> Option<&RelayUrl> {
        self.home_relay.as_ref()
    }

    pub fn local_addrs(&self) -> Vec<String> {
        self.endpoint
            .addr()
            .ip_addrs()
            .map(|a| a.to_string())
            .collect()
    }

    pub async fn close(self, timeout: Option<Duration>) {
        match timeout {
            Some(dur) => {
                let _ = tokio::time::timeout(dur, self.endpoint.close()).await;
            }
            None => self.endpoint.close().await,
        }
    }
}

pub async fn build_endpoint(
    ident: &LocalIdentity,
    relay: &RelaySetting,
    accept_alpn: bool,
    online_timeout: Duration,
) -> Result<BuiltEndpoint> {
    let t0 = Instant::now();
    let secret = ident.secret().clone();
    let alpns = if accept_alpn {
        vec![ALPN.to_vec()]
    } else {
        Vec::new()
    };

    let endpoint = match relay {
        RelaySetting::Disabled => Endpoint::builder(presets::Minimal)
            .secret_key(secret)
            .alpns(alpns)
            .relay_mode(RelayMode::Disabled)
            .bind()
            .await
            .context("bind local-only Iroh endpoint")?,
        RelaySetting::DefaultN0 => Endpoint::builder(presets::N0)
            .secret_key(secret)
            .alpns(alpns)
            .relay_mode(RelayMode::Default)
            .bind()
            .await
            .context("bind Iroh endpoint (default n0 relays)")?,
        RelaySetting::Custom(url) => Endpoint::builder(presets::N0)
            .secret_key(secret)
            .alpns(alpns)
            .relay_mode(RelayMode::Custom(RelayMap::from(url.clone())))
            .bind()
            .await
            .context("bind Iroh endpoint (custom relay)")?,
    };

    if accept_alpn && !matches!(relay, RelaySetting::Disabled) {
        tokio::time::timeout(online_timeout, endpoint.online())
            .await
            .context("timed out waiting for Iroh relay to come online")?;
    }

    let addr = endpoint.addr();
    let home_relay = addr.relay_urls().next().cloned();
    Ok(BuiltEndpoint {
        endpoint,
        online_ms: t0.elapsed().as_millis(),
        home_relay,
    })
}

fn make_target_addr(target: &ResolvedTarget, direct_addrs: &[SocketAddr]) -> EndpointAddr {
    let mut transport: Vec<TransportAddr> = Vec::new();
    if let Some(ref relay) = target.relay {
        transport.push(TransportAddr::Relay(relay.clone()));
    }
    for sock in direct_addrs {
        transport.push(TransportAddr::Ip(*sock));
    }
    if transport.is_empty() {
        EndpointAddr::new(target.id)
    } else {
        EndpointAddr::from_parts(target.id, transport)
    }
}

async fn dial_peer(
    endpoint: &Endpoint,
    addr: EndpointAddr,
    timeout: Duration,
    retry: Duration,
) -> Result<(Connection, u128)> {
    let deadline = Instant::now() + timeout.max(retry);
    let mut backoff = Duration::from_millis(250);
    let mut last_err = None;

    loop {
        let now = Instant::now();
        if now >= deadline {
            if let Some(err) = last_err {
                return Err(err);
            }
            bail!("timed out dialing {}", addr.id);
        }
        let attempt_budget = (deadline - now).min(timeout);
        let t0 = Instant::now();
        match tokio::time::timeout(attempt_budget, endpoint.connect(addr.clone(), ALPN)).await {
            Ok(Ok(conn)) => return Ok((conn, t0.elapsed().as_millis())),
            Ok(Err(err)) => {
                last_err = Some(anyhow::Error::new(err).context(format!("connect to {}", addr.id)));
            }
            Err(_) => {
                last_err = Some(anyhow::anyhow!("timed out connecting to {}", addr.id));
            }
        }
        if retry.is_zero() || Instant::now() >= deadline {
            return Err(last_err.unwrap());
        }
        let sleep_for = backoff.min(deadline.saturating_duration_since(Instant::now()));
        if sleep_for.is_zero() {
            return Err(last_err.unwrap());
        }
        tokio::time::sleep(sleep_for).await;
        backoff = (backoff * 2).min(Duration::from_secs(3));
    }
}

fn describe_paths(conn: &Connection) -> Vec<String> {
    conn.paths()
        .iter()
        .map(|p| {
            let sel = if p.is_selected() { "*" } else { "" };
            let rtt = p.rtt().as_secs_f64() * 1000.0;
            format!("{sel}{:?}({rtt:.1}ms)", p.remote_addr())
        })
        .collect()
}

#[derive(Debug, Clone)]
pub struct PingResult {
    pub target_id: EndpointId,
    pub target_name: Option<String>,
    pub online_ms: u128,
    pub connect_ms: u128,
    pub rtt_ms: Vec<u128>,
    pub my_relay: Option<String>,
    pub paths: Vec<String>,
}

pub async fn run_ping(
    built: &BuiltEndpoint,
    target: &ResolvedTarget,
    direct_addrs: &[SocketAddr],
    count: usize,
    timeout: Duration,
    retry: Duration,
) -> Result<PingResult> {
    let addr = make_target_addr(target, direct_addrs);
    let (conn, connect_ms) = dial_peer(&built.endpoint, addr, timeout, retry).await?;
    let mut rtts = Vec::with_capacity(count);

    for i in 0..count {
        let t0 = Instant::now();
        let (mut send, mut recv) = tokio::time::timeout(timeout, conn.open_bi())
            .await
            .context("timed out opening ping stream")??;
        let req = RequestHeader::new(RequestKind::Ping, None, None)?;
        let payload = format!("ping:{i}");
        write_frame(&mut send, &req, payload.as_bytes()).await?;
        let (resp, body): (ResponseHeader, Vec<u8>) =
            tokio::time::timeout(timeout, read_frame(&mut recv, 4096))
                .await
                .context("timed out waiting for pong")??;
        ensure!(resp.v == PROTOCOL_VERSION, "unexpected protocol version {}", resp.v);
        ensure!(
            resp.ok,
            "peer rejected ping: {}",
            resp.error.as_deref().unwrap_or("unknown")
        );
        ensure!(body == payload.as_bytes(), "ping echo mismatch");
        rtts.push(t0.elapsed().as_millis());
    }

    let paths = describe_paths(&conn);
    conn.close(0u32.into(), b"ping done");
    Ok(PingResult {
        target_id: target.id,
        target_name: target.name.clone(),
        online_ms: built.online_ms,
        connect_ms,
        rtt_ms: rtts,
        my_relay: built.home_relay.as_ref().map(ToString::to_string),
        paths,
    })
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ExchangeResult {
    pub id: String,
    pub response: ResponseHeader,
    pub body: Vec<u8>,
    pub connect_ms: u128,
    pub paths: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ExchangeOpts<'a> {
    pub direct_addrs: &'a [SocketAddr],
    pub max_response_bytes: usize,
    pub timeout: Duration,
    pub retry: Duration,
}

pub async fn run_exchange(
    built: &BuiltEndpoint,
    target: &ResolvedTarget,
    header: RequestHeader,
    body: &[u8],
    opts: ExchangeOpts<'_>,
) -> Result<ExchangeResult> {
    let addr = make_target_addr(target, opts.direct_addrs);
    let (conn, connect_ms) = dial_peer(&built.endpoint, addr, opts.timeout, opts.retry).await?;

    let (mut send, mut recv) = tokio::time::timeout(opts.timeout, conn.open_bi())
        .await
        .context("timed out opening stream")??;
    let id = header.id.clone();
    write_frame(&mut send, &header, body).await?;
    let (resp, resp_body): (ResponseHeader, Vec<u8>) =
        tokio::time::timeout(opts.timeout, read_frame(&mut recv, opts.max_response_bytes))
            .await
            .context("timed out waiting for peer response")??;
    ensure!(
        resp.v == PROTOCOL_VERSION,
        "unexpected response protocol version {}",
        resp.v
    );

    let paths = describe_paths(&conn);
    conn.close(0u32.into(), b"done");
    Ok(ExchangeResult {
        id,
        response: resp,
        body: resp_body,
        connect_ms,
        paths,
    })
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct IncomingRequest {
    pub from_id: EndpointId,
    pub from_name: Option<String>,
    pub header: RequestHeader,
    #[serde(skip)]
    pub body: Vec<u8>,
    pub paths: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct OutgoingResponse {
    pub header: ResponseHeader,
    pub body: Vec<u8>,
}

pub async fn accept_and_handle<F, Fut>(
    built: &BuiltEndpoint,
    allowlist: Arc<Allowlist>,
    max_bytes: usize,
    concurrency: usize,
    max_requests: Option<usize>,
    idle_timeout: Option<Duration>,
    handler: Arc<F>,
) -> Result<usize>
where
    F: Fn(IncomingRequest) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = OutgoingResponse> + Send + 'static,
{
    accept_filtered(
        built, move |id| Some((allowlist.is_allowed(id)?, max_bytes)), concurrency, max_requests,
        idle_timeout, tokio::sync::mpsc::channel(1).1, move |req| {
            let reply = handler(req);
            async move { (reply.await, true) }
        },
    ).await
}

/// An in-process delivery returns whether it consumed one receive slot.
pub type LocalDelivery = std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send>>;

/// A shared listener can authorize additional subscribers and handle a message
/// for them without counting it toward its own receive limit.
pub async fn accept_filtered<F, Fut>(
    built: &BuiltEndpoint,
    authorize: impl Fn(&EndpointId) -> Option<(Option<String>, usize)>,
    concurrency: usize,
    max_requests: Option<usize>,
    idle_timeout: Option<Duration>,
    mut local: tokio::sync::mpsc::Receiver<LocalDelivery>,
    handler: F,
) -> Result<usize>
where
    F: Fn(IncomingRequest) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = (OutgoingResponse, bool)> + Send + 'static,
{
    let handler = Arc::new(handler);
    let endpoint = &built.endpoint;
    let sem = Arc::new(Semaphore::new(concurrency.max(1)));
    let mut handled: usize = 0;
    let deadline = idle_timeout.map(|d| Instant::now() + d);
    let mut tasks = tokio::task::JoinSet::new();

    loop {
        if let Some(limit) = max_requests
            && handled >= limit
        {
            break;
        }

        let expired = async {
            match deadline {
                Some(dl) => tokio::time::sleep_until(dl.into()).await,
                None => std::future::pending().await,
            }
        };
        let incoming_opt = tokio::select! {
            _ = expired => break,
            _ = tokio::signal::ctrl_c() => break,
            Some(deliver) = local.recv() => {
                handled += usize::from(deliver.await);
                continue;
            }
            incoming = endpoint.accept() => incoming,
        };

        let Some(incoming) = incoming_opt else {
            break;
        };

        let connecting = match incoming.accept() {
            Ok(c) => c,
            Err(_) => continue,
        };
        let conn = match connecting.await {
            Ok(c) => c,
            Err(_) => continue,
        };

        let remote_id = conn.remote_id();
        let Some((from_name, max_bytes)) = authorize(&remote_id) else {
            conn.close(403u32.into(), b"unauthorized peer");
            continue;
        };

        if let Some(limit) = max_requests {
            let paths = describe_paths(&conn);
            while handled < limit {
                let bi = if let Some(dl) = deadline {
                    let rem = dl.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    match tokio::time::timeout(rem, conn.accept_bi()).await {
                        Ok(Ok(pair)) => pair,
                        _ => break,
                    }
                } else {
                    match conn.accept_bi().await {
                        Ok(pair) => pair,
                        Err(_) => break,
                    }
                };
                let (mut send, mut recv) = bi;
                let (req_hdr, body): (RequestHeader, Vec<u8>) =
                    match read_frame(&mut recv, max_bytes).await {
                        Ok(v) => v,
                        Err(_) => break,
                    };
                if req_hdr.v != PROTOCOL_VERSION {
                    let resp = ResponseHeader::err(req_hdr.id, "unsupported protocol version");
                    let _ = write_frame(&mut send, &resp, &[]).await;
                    let _ = tokio::time::timeout(Duration::from_secs(2), send.stopped()).await;
                    continue;
                }
                if req_hdr.kind == RequestKind::Ping {
                    let resp = ResponseHeader::ok(req_hdr.id);
                    let _ = write_frame(&mut send, &resp, &body).await;
                    let _ = tokio::time::timeout(Duration::from_secs(2), send.stopped()).await;
                    continue;
                }
                let (out, counted) = handler(IncomingRequest {
                    from_id: remote_id,
                    from_name: from_name.clone(),
                    header: req_hdr,
                    body,
                    paths: paths.clone(),
                })
                .await;
                let _ = write_frame(&mut send, &out.header, &out.body).await;
                let _ = tokio::time::timeout(Duration::from_secs(2), send.stopped()).await;
                handled += usize::from(counted);
            }
            let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
            continue;
        }

        // Unbounded server mode: reap finished connection tasks so long-running `serve` never leaks.
        while tasks.try_join_next().is_some() {}
        let sem_c = sem.clone();
        let handler_c = handler.clone();
        tasks.spawn(async move {
            let paths = describe_paths(&conn);
            while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                let permit = match sem_c.clone().acquire_owned().await {
                    Ok(p) => p,
                    Err(_) => break,
                };
                let handler_s = handler_c.clone();
                let from_name_s = from_name.clone();
                let paths_s = paths.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let (req_hdr, body): (RequestHeader, Vec<u8>) =
                        match read_frame(&mut recv, max_bytes).await {
                            Ok(v) => v,
                            Err(_) => return,
                        };
                    if req_hdr.v != PROTOCOL_VERSION {
                        let resp = ResponseHeader::err(req_hdr.id, "unsupported protocol version");
                        let _ = write_frame(&mut send, &resp, &[]).await;
                        let _ = tokio::time::timeout(Duration::from_secs(2), send.stopped()).await;
                        return;
                    }
                    if req_hdr.kind == RequestKind::Ping {
                        let resp = ResponseHeader::ok(req_hdr.id);
                        let _ = write_frame(&mut send, &resp, &body).await;
                        let _ = tokio::time::timeout(Duration::from_secs(2), send.stopped()).await;
                        return;
                    }
                    let (out, _) = handler_s(IncomingRequest {
                        from_id: remote_id,
                        from_name: from_name_s,
                        header: req_hdr,
                        body,
                        paths: paths_s,
                    })
                    .await;
                    let _ = write_frame(&mut send, &out.header, &out.body).await;
                    let _ = tokio::time::timeout(Duration::from_secs(2), send.stopped()).await;
                });
            }
        });
    }

    while tasks.try_join_next().is_some() {}
    Ok(handled)
}
