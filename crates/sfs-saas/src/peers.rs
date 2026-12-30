//! The other replicas of a channel, and the connections to them: the client's
//! side of [`crate::mediation`].
//!
//! [`Peers`] runs on threads of its own.  It keeps the connection to the relay,
//! tells it where this replica stands, takes in the connections of others and
//! hands their questions to whoever holds the engine.  [`Peers::connect`] opens a
//! connection to one of them: directly, when the two meet within [`DIRECT`], else
//! through the relay.  It blocks, like the rest of the client.

use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use quinn::{Connection, Endpoint, EndpointConfig, TransportConfig};
use rustls::pki_types::{CertificateDer, ServerName};
use sfs_core::crypto::channel::ChannelKeys;
use sfs_sync::replica::{AskReplica, Standing, BUSY, MAX_QUESTION, STANDING_LEN};
use sfs_sync::SyncError;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::runtime::{Handle, Runtime};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinSet;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::mediation::{
    self, decode_addrs, read_frame, within, write_frame, ClientId, Hello, MAX_FRAME, REPLICA_ALPN,
};
use crate::net::LiveToken;
use crate::tls::ReplicaTls;

/// How long two replicas try to meet directly.
const DIRECT: Duration = Duration::from_secs(3);
/// Longest wait for the relay, and for a handshake.
const PATIENCE: Duration = Duration::from_secs(5);
/// Longest wait for the end of the connections.
const GOODBYE: Duration = Duration::from_millis(500);
/// How often a replica says again that it is there.
const AGAIN: Duration = Duration::from_secs(60);
/// Longest pause before the connection to the relay is tried again.
const MAX_PAUSE: Duration = Duration::from_secs(60);
/// Longest wait for the beginning of an answer: a replica answers between its
/// rounds.
const ANSWER: Duration = Duration::from_secs(60);
/// Longest wait for the next part of an answer.
const IDLE: Duration = Duration::from_secs(30);
/// Longest wait for the next question.
const QUESTION: Duration = Duration::from_secs(300);
/// Longest answer: the unit list of a container with millions of units.
const MAX_ANSWER: usize = 256 << 20;
/// Name in the TLS handshake between replicas; their key counts, not it.
const REPLICA_NAME: &str = "replica";
/// Opens a NAT: the first bit of a QUIC packet it lacks, so it is passed over.
const PUNCH: [u8; 8] = [0; 8];

/// A question of another replica, for whoever holds the engine.  Without an
/// answer the connection ends.
pub(crate) struct Question {
    pub(crate) bytes: Vec<u8>,
    pub(crate) answer: oneshot::Sender<Vec<u8>>,
}

/// Takes the questions of other replicas; `false`: nobody answers any more.
pub(crate) type Questions = Box<dyn Fn(Question) -> bool + Send + Sync>;

/// Where the relay is and how this replica shows itself there.
pub(crate) struct Relay<'a> {
    pub(crate) base_url: &'a str,
    pub(crate) cert_der: &'a [u8],
    pub(crate) token: LiveToken,
    pub(crate) keys: Arc<ChannelKeys>,
    pub(crate) client_id: ClientId,
}

/// The connections of one replica to the others of its channel.
pub(crate) struct Peers {
    /// `Some` until it is dropped.
    runtime: Option<Runtime>,
    shared: Arc<Shared>,
}

struct Shared {
    relay: SocketAddr,
    relay_name: String,
    token: LiveToken,
    channel: [u8; 32],
    client_id: ClientId,
    endpoint: Endpoint,
    /// The endpoint's socket, for [`PUNCH`].
    socket: UdpSocket,
    /// The endpoint's address in the own network.
    local: SocketAddr,
    to_relay: quinn::ClientConfig,
    to_replica: quinn::ClientConfig,
    tls: ReplicaTls,
    questions: Option<Questions>,
    /// This replica takes something from another one ([`BUSY`]).
    busy: AtomicBool,
    /// Streams of other replicas that are served now.
    asking: AtomicUsize,
    note: watch::Sender<[u8; STANDING_LEN]>,
    link: watch::Sender<Link>,
    /// Try to meet directly; tests switch it off.
    direct: AtomicBool,
}

/// The connection to the relay.
#[derive(Clone)]
enum Link {
    Down(Option<String>),
    Up(Connection),
}

impl Peers {
    /// Begin to connect to `relay`.  With `questions` the relay names this replica
    /// to the others, and they are answered.
    pub(crate) fn new(relay: Relay<'_>, standing: &Standing, questions: Option<Questions>) -> Result<Peers, String> {
        let url = reqwest::Url::parse(relay.base_url).map_err(|e| format!("{}: {e}", relay.base_url))?;
        let relay_name = url.host_str().unwrap_or_default().trim_matches(['[', ']']).to_owned();
        let port = url.port_or_known_default().unwrap_or(443);
        let (relay_addr, local_ip) = route(&relay_name, port)?;

        let tls = ReplicaTls::new(&relay.keys.replica_seed, REPLICA_ALPN).map_err(|e| format!("TLS: {e}"))?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("sfs-peers")
            .enable_all()
            .build()
            .map_err(|e| format!("a thread for the other replicas: {e}"))?;
        let bind = SocketAddr::new(if relay_addr.is_ipv4() { [0; 4].into() } else { [0; 16].into() }, 0);
        let failed = |e: std::io::Error| format!("a UDP socket: {e}");
        let socket = UdpSocket::bind(bind).map_err(failed)?;
        let endpoint = {
            let _runtime = runtime.enter();
            let own = socket.try_clone().map_err(failed)?;
            let quic = quinn::default_runtime().ok_or("QUIC: no async runtime")?;
            let server = match &questions {
                Some(_) => Some(replica_server(&tls)?),
                None => None,
            };
            Endpoint::new(EndpointConfig::default(), server, own, quic).map_err(failed)?
        };
        let local = SocketAddr::new(local_ip, socket.local_addr().map_err(failed)?.port());
        let shared = Arc::new(Shared {
            relay: relay_addr,
            relay_name,
            token: relay.token,
            channel: relay.keys.id,
            client_id: relay.client_id,
            endpoint,
            socket,
            local,
            to_relay: relay_client(relay.cert_der)?,
            to_replica: replica_client(&tls)?,
            tls,
            questions,
            busy: AtomicBool::new(false),
            asking: AtomicUsize::new(0),
            note: watch::Sender::new(note_of(standing)),
            link: watch::Sender::new(Link::Down(None)),
            direct: AtomicBool::new(true),
        });
        runtime.spawn(Arc::clone(&shared).keep_link());
        if shared.questions.is_some() {
            runtime.spawn(Arc::clone(&shared).accept());
        }
        Ok(Peers { runtime: Some(runtime), shared })
    }

    fn handle(&self) -> &Handle {
        self.runtime.as_ref().expect("there until the drop").handle()
    }

    /// Why there is no connection to the relay, if that is known.
    pub(crate) fn trouble(&self) -> Option<String> {
        match &*self.shared.link.borrow() {
            Link::Down(why) => why.clone(),
            Link::Up(_) => None,
        }
    }

    /// Tell the relay where this replica stands now.
    pub(crate) fn tell(&self, standing: &Standing) {
        let note = note_of(standing);
        self.shared.note.send_if_modified(|told| std::mem::replace(told, note) != note);
    }

    /// Whether another replica is connected and may ask (again).
    pub(crate) fn asked(&self) -> bool {
        self.shared.asking.load(Ordering::SeqCst) > 0
    }

    /// Answer the others with [`BUSY`] while `true`.
    pub(crate) fn set_busy(&self, busy: bool) {
        self.shared.busy.store(busy, Ordering::SeqCst);
    }

    /// Connect to the replica `id`.
    pub(crate) fn connect(&self, id: ClientId) -> Result<Partner, String> {
        let handle = self.handle().clone();
        let (stream, direct) = handle.block_on(self.shared.reach(id))?;
        Ok(Partner { handle, stream, direct, busy: false })
    }
}

impl Drop for Peers {
    /// Blocks until the relay and the other replicas are told, [`GOODBYE`] at
    /// most.
    fn drop(&mut self) {
        self.shared.endpoint.close(0u32.into(), b"done");
        if let Some(runtime) = self.runtime.take() {
            let told = self.shared.endpoint.wait_idle();
            let _ = runtime.block_on(async { tokio::time::timeout(GOODBYE, told).await });
            runtime.shutdown_background();
        }
    }
}

/// What the relay tells the others: without the cursor, which changes with every
/// entry and which they ask for themselves.
fn note_of(standing: &Standing) -> [u8; STANDING_LEN] {
    Standing { cursor: 0, ..*standing }.encode()
}

/// An address of the relay this machine has a route to, and its own address on
/// that route.
fn route(host: &str, port: u16) -> Result<(SocketAddr, std::net::IpAddr), String> {
    let addrs = (host, port).to_socket_addrs().map_err(|e| format!("the address of {host}: {e}"))?;
    let mut error = format!("{host} has no address");
    for addr in addrs {
        let any = SocketAddr::new(if addr.is_ipv4() { [0; 4].into() } else { [0; 16].into() }, 0);
        // Connecting a UDP socket sends nothing; it looks up the route.
        let tried = UdpSocket::bind(any).and_then(|s| s.connect(addr).and_then(|()| s.local_addr()));
        match tried {
            Ok(local) => return Ok((addr, local.ip())),
            Err(e) => error = format!("no route to {addr}: {e}"),
        }
    }
    Err(error)
}

// ── Configurations ───────────────────────────────────────────────────────────

fn relay_client(cert_der: &[u8]) -> Result<quinn::ClientConfig, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(cert_der.to_vec())).map_err(|e| format!("the relay's certificate: {e}"))?;
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("TLS: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![mediation::ALPN.to_vec()];
    let mut transport = transport();
    // Under the shortest usual lifetime of a UDP binding in a NAT (30 s).
    transport.keep_alive_interval(Some(Duration::from_secs(10)));
    client_config(Arc::new(tls), transport)
}

fn replica_client(tls: &ReplicaTls) -> Result<quinn::ClientConfig, String> {
    let mut transport = transport();
    transport.keep_alive_interval(Some(Duration::from_secs(10)));
    // The first packets may be lost until both NATs are open.
    transport.initial_rtt(Duration::from_millis(100));
    client_config(Arc::clone(&tls.client), transport)
}

fn client_config(tls: Arc<rustls::ClientConfig>, transport: TransportConfig) -> Result<quinn::ClientConfig, String> {
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(|e| format!("QUIC: {e}"))?;
    let mut config = quinn::ClientConfig::new(Arc::new(quic));
    config.transport_config(Arc::new(transport));
    Ok(config)
}

fn replica_server(tls: &ReplicaTls) -> Result<quinn::ServerConfig, String> {
    let quic = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::clone(&tls.server)).map_err(|e| format!("QUIC: {e}"))?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(quic));
    config.transport_config(Arc::new(transport()));
    Ok(config)
}

/// Windows for a part of blocks on the way (8 MiB) over a long line.
fn transport() -> TransportConfig {
    let mut transport = TransportConfig::default();
    transport.stream_receive_window((8u32 << 20).into()).send_window(16 << 20);
    transport
}

// ── The connection to the relay ──────────────────────────────────────────────

impl Shared {
    /// Keep the connection to the relay, and tell it what changes.
    async fn keep_link(self: Arc<Self>) {
        let mut pause = Duration::from_secs(1);
        loop {
            match self.link_up().await {
                Ok(conn) => {
                    pause = Duration::from_secs(1);
                    self.link.send_replace(Link::Up(conn.clone()));
                    let ended = self.attend(conn).await;
                    self.link.send_replace(Link::Down(Some(ended)));
                }
                Err(e) => {
                    self.link.send_replace(Link::Down(Some(e)));
                }
            }
            tokio::time::sleep(pause).await;
            pause = (pause * 2).min(MAX_PAUSE);
        }
    }

    async fn link_up(&self) -> Result<Connection, String> {
        let connecting = self
            .endpoint
            .connect_with(self.to_relay.clone(), self.relay, &self.relay_name)
            .map_err(|e| format!("QUIC to the relay: {e}"))?;
        let conn = tokio::time::timeout(PATIENCE, connecting)
            .await
            .map_err(|_| format!("the relay does not answer over UDP ({})", self.relay))?
            .map_err(|e| format!("QUIC to the relay: {e}"))?;
        self.hello(&conn).await?;
        Ok(conn)
    }

    async fn hello(&self, conn: &Connection) -> Result<(), String> {
        let token = self.token.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let hello = mediation::Question::Hello(Hello {
            channel: self.channel,
            token,
            client_id: self.client_id,
            serves: self.questions.is_some(),
            note: self.note.borrow().to_vec(),
            addrs: vec![self.local],
        });
        ask_relay(conn, &hello).await.map(drop)
    }

    /// Serve the connection to the relay until it ends; returns why.
    async fn attend(self: &Arc<Self>, conn: Connection) -> String {
        let mut note = self.note.subscribe();
        let mut again = tokio::time::interval(AGAIN);
        again.reset();
        let mut refused = false;
        loop {
            tokio::select! {
                changed = note.changed() => {
                    if changed.is_err() {
                        return "done".into();
                    }
                }
                _ = again.tick() => {}
                meet = conn.accept_uni() => {
                    let Ok(mut meet) = meet else { break };
                    if let Ok(Some(bytes)) = read_frame(&mut meet, MAX_FRAME, PATIENCE, PATIENCE).await {
                        tokio::spawn(Arc::clone(self).open_nat(decode_addrs(&bytes).unwrap_or_default()));
                    }
                    continue;
                }
                stream = conn.accept_bi() => {
                    let Ok((send, recv)) = stream else { break };
                    tokio::spawn(Arc::clone(self).serve_passed(send, recv));
                    continue;
                }
            }
            match self.hello(&conn).await {
                Ok(()) => refused = false,
                // An expired channel token: the next request to the ring joins
                // again and brings a new one.
                Err(_) if !refused && conn.close_reason().is_none() => {
                    refused = true;
                    again.reset_after(AGAIN / 2);
                }
                Err(e) => {
                    conn.close(0u32.into(), b"");
                    return e;
                }
            }
        }
        conn.close_reason().map_or_else(|| "the relay ended the connection".into(), |e| format!("the relay: {e}"))
    }

    /// Send to a replica that is about to connect.  The packets may well be lost:
    /// then the two do not meet and use the relay.
    async fn open_nat(self: Arc<Self>, addrs: Vec<SocketAddr>) {
        for _ in 0..10 {
            for addr in self.usable(&addrs) {
                let _ = self.socket.send_to(&PUNCH, addr);
            }
            tokio::time::sleep(DIRECT / 10).await;
        }
    }

    /// The addresses this replica's socket can send to.
    fn usable<'a>(&self, addrs: &'a [SocketAddr]) -> impl Iterator<Item = SocketAddr> + 'a {
        let ipv4 = self.relay.is_ipv4();
        addrs.iter().copied().filter(move |a| a.is_ipv4() == ipv4)
    }

    // ── Answering ────────────────────────────────────────────────────────────

    /// Take in the direct connections of other replicas.
    async fn accept(self: Arc<Self>) {
        while let Some(incoming) = self.endpoint.accept().await {
            let own = Arc::clone(&self);
            tokio::spawn(async move {
                // One without the channel's key does not get past the handshake.
                let Ok(conn) = incoming.await else { return };
                while let Ok((send, recv)) = conn.accept_bi().await {
                    tokio::spawn(Arc::clone(&own).serve(tokio::io::join(recv, send)));
                }
            });
        }
    }

    /// A stream of another replica the relay passes on.
    async fn serve_passed(self: Arc<Self>, send: quinn::SendStream, mut recv: quinn::RecvStream) {
        // The frame before it holds the id of the other one; the key decides.
        let Ok(Some(_)) = read_frame(&mut recv, MAX_FRAME, PATIENCE, PATIENCE).await else { return };
        if self.questions.is_none() {
            return;
        }
        let accepting = TlsAcceptor::from(Arc::clone(&self.tls.server)).accept(tokio::io::join(recv, send));
        if let Ok(stream) = within(PATIENCE, accepting).await {
            self.serve(stream).await;
        }
    }

    async fn serve(self: Arc<Self>, mut stream: impl Stream) {
        let Some(questions) = &self.questions else { return };
        let _asking = Asking::new(&self.asking);
        while let Ok(Some(bytes)) = read_frame(&mut stream, MAX_QUESTION, QUESTION, IDLE).await {
            let answer = if self.busy.load(Ordering::SeqCst) {
                BUSY.to_vec()
            } else {
                let (send, answer) = oneshot::channel();
                if !questions(Question { bytes, answer: send }) {
                    return;
                }
                let Ok(answer) = answer.await else { return };
                answer
            };
            if write_frame(&mut stream, &answer).await.is_err() {
                return;
            }
        }
    }

    // ── Asking ───────────────────────────────────────────────────────────────

    /// The connection to the relay, as soon as it is there.
    async fn linked(&self) -> Result<Connection, String> {
        let mut link = self.link.subscribe();
        let up = async {
            loop {
                match &*link.borrow_and_update() {
                    Link::Up(conn) => return Ok(conn.clone()),
                    Link::Down(Some(e)) => return Err(e.clone()),
                    Link::Down(None) => {}
                }
                link.changed().await.map_err(|_| "done".to_owned())?;
            }
        };
        tokio::time::timeout(PATIENCE, up).await.unwrap_or_else(|_| Err("no connection to the relay over UDP".into()))
    }

    /// A stream to the replica `id`, and whether it is a direct one.
    async fn reach(&self, id: ClientId) -> Result<(Box<dyn Stream>, bool), String> {
        let link = self.linked().await?;
        let answer = ask_relay(&link, &mediation::Question::Reach(id)).await?;
        let addrs = decode_addrs(&answer).ok_or("malformed addresses from the relay")?;
        if self.direct.load(Ordering::Relaxed) {
            if let Some(stream) = self.meet(&addrs).await {
                return Ok((Box::new(stream), true));
            }
        }
        let (mut send, mut recv) = link.open_bi().await.map_err(|e| format!("the relay: {e}"))?;
        write_frame(&mut send, &mediation::Question::Through(id).encode()).await.map_err(|e| format!("the relay: {e}"))?;
        relay_answer(&mut recv).await?;
        let name = ServerName::try_from(REPLICA_NAME).expect("a DNS name");
        let connecting = TlsConnector::from(Arc::clone(&self.tls.client)).connect(name, tokio::io::join(recv, send));
        let stream = within(PATIENCE, connecting).await.map_err(|e| format!("TLS through the relay: {e}"))?;
        Ok((Box::new(stream), false))
    }

    /// Connect directly to one of `addrs`.
    async fn meet(&self, addrs: &[SocketAddr]) -> Option<Direct> {
        let mut tries = JoinSet::new();
        for addr in self.usable(addrs) {
            if let Ok(connecting) = self.endpoint.connect_with(self.to_replica.clone(), addr, REPLICA_NAME) {
                tries.spawn(connecting);
            }
        }
        let first = async {
            while let Some(tried) = tries.join_next().await {
                if let Ok(Ok(conn)) = tried {
                    let (send, recv) = conn.open_bi().await.ok()?;
                    return Some(Direct { io: tokio::io::join(recv, send), conn });
                }
            }
            None
        };
        tokio::time::timeout(DIRECT, first).await.ok().flatten()
    }
}

/// Ask the relay on a stream of its own; the content of its answer.
async fn ask_relay(conn: &Connection, question: &mediation::Question) -> Result<Vec<u8>, String> {
    let ask = async {
        let (mut send, mut recv) = conn.open_bi().await.map_err(|e| format!("the relay: {e}"))?;
        write_frame(&mut send, &question.encode()).await.map_err(|e| format!("the relay: {e}"))?;
        relay_answer(&mut recv).await
    };
    tokio::time::timeout(PATIENCE, ask).await.unwrap_or_else(|_| Err("the relay does not answer".into()))
}

async fn relay_answer(recv: &mut quinn::RecvStream) -> Result<Vec<u8>, String> {
    let answer = read_frame(recv, MAX_FRAME, PATIENCE, PATIENCE).await.map_err(|e| format!("the relay: {e}"))?;
    match answer.as_deref() {
        Some([mediation::OK, content @ ..]) => Ok(content.to_vec()),
        Some([mediation::REFUSED, ..]) => Err("the relay refuses the channel token".into()),
        Some([mediation::TOO_MANY, ..]) => Err("the relay: too many requests or replicas of this account".into()),
        Some([mediation::ABSENT, ..]) => Err("the replica is not there any more".into()),
        _ => Err("malformed answer of the relay".into()),
    }
}

/// Counts a stream of another replica while it is served.
struct Asking<'a>(&'a AtomicUsize);

impl<'a> Asking<'a> {
    fn new(count: &'a AtomicUsize) -> Asking<'a> {
        count.fetch_add(1, Ordering::SeqCst);
        Asking(count)
    }
}

impl Drop for Asking<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

// ── Streams between replicas ─────────────────────────────────────────────────

/// A stream between two replicas.
trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// A stream of a direct connection, which ends with it.
struct Direct {
    io: tokio::io::Join<quinn::RecvStream, quinn::SendStream>,
    conn: Connection,
}

impl Drop for Direct {
    fn drop(&mut self) {
        self.conn.close(0u32.into(), b"done");
    }
}

impl AsyncRead for Direct {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for Direct {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// A connection to another replica.
pub(crate) struct Partner {
    handle: Handle,
    stream: Box<dyn Stream>,
    /// Without the relay in between; for the tests.
    #[cfg_attr(not(test), allow(dead_code))]
    direct: bool,
    /// The last answer was [`BUSY`].
    pub(crate) busy: bool,
}

impl AskReplica for Partner {
    fn ask(&mut self, question: &[u8]) -> Result<Vec<u8>, SyncError> {
        let stream = &mut self.stream;
        let answer = self.handle.block_on(async {
            within(IDLE, write_frame(stream, question)).await?;
            read_frame(stream, MAX_ANSWER, ANSWER, IDLE).await
        });
        let answer = answer
            .map_err(|e| SyncError::Io(format!("the connection to the replica: {e}")))?
            .ok_or_else(|| SyncError::Io("the replica ended the connection".into()))?;
        self.busy = answer == BUSY;
        Ok(answer)
    }
}

#[cfg(all(test, feature = "server"))]
mod tests {
    use super::*;
    use crate::account::AccountStore;
    use crate::net::NetTransport;
    use crate::relay_client::RelayConnection;
    use crate::server::{self, CombinedHandle};
    use crate::srp;

    const ROOT: [u8; 32] = [0x5A; 32];

    /// A relay with HTTP/3, and so with mediation, and one account.
    struct Relayed {
        runtime: Runtime,
        handle: Option<CombinedHandle>,
        account_token: String,
    }

    impl Relayed {
        fn start() -> Relayed {
            let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
            let names = vec!["localhost".to_owned(), "127.0.0.1".to_owned()];
            let cert = rcgen::generate_simple_self_signed(names).unwrap();
            let (cert, key) = (cert.cert.der().to_vec(), cert.key_pair.serialize_der());
            let any = "127.0.0.1:0".parse().unwrap();
            let handle = runtime.block_on(server::serve(AccountStore::new_in_memory_tmp(), cert, key, any)).unwrap();
            let (url, cert) = (&handle.base_url, &handle.cert_der);
            let verifier = srp::compute_verifier(&srp::compute_x("a0a0a0a0", "acct", "password"));
            NetTransport::register(url, cert, "acct", "a0a0a0a0", &verifier, None).unwrap();
            let account_token = NetTransport::login(url, cert, "acct", "password").unwrap().token().to_owned();
            Relayed { runtime, handle: Some(handle), account_token }
        }

        fn handle(&self) -> &CombinedHandle {
            self.handle.as_ref().unwrap()
        }

        fn join(&self, keys: ChannelKeys) -> RelayConnection {
            let handle = self.handle();
            RelayConnection::join(&handle.base_url, &handle.cert_der, &self.account_token, Arc::new(keys)).unwrap()
        }

        /// The replica `id`; with `answers` it answers each question with itself and
        /// one byte more.
        fn peers(&self, conn: &RelayConnection, id: u8, answers: bool) -> Peers {
            let questions: Questions = Box::new(|q| {
                let _ = q.answer.send([&q.bytes[..], &[0xEE]].concat());
                true
            });
            let cert = &self.handle().cert_der;
            conn.peers(cert, [id; 16], &standing(id), answers.then_some(questions)).unwrap()
        }

        /// Wait until the relay names `n` replicas.
        fn named(&self, conn: &mut RelayConnection, n: usize) -> Vec<(ClientId, Standing)> {
            for _ in 0..100 {
                let there = conn.replicas().unwrap();
                if there.len() == n {
                    return there;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            panic!("the relay does not name {n} replicas");
        }
    }

    impl Drop for Relayed {
        fn drop(&mut self) {
            if let Some(handle) = self.handle.take() {
                self.runtime.block_on(handle.shutdown());
            }
        }
    }

    fn keys() -> ChannelKeys {
        ChannelKeys::derive(&ROOT, 0)
    }

    fn standing(base: u8) -> Standing {
        Standing { ring_id: Some([7; 16]), cursor: 9, base: [base; 16], f7_needed: false }
    }

    /// A question and its answer, short and longer than any window.
    fn talk(partner: &mut Partner) {
        for len in [0, 1, 700_000] {
            let question = vec![0x11; len];
            let answer = partner.ask(&question).unwrap();
            assert_eq!((answer.len(), answer.last()), (len + 1, Some(&0xEE)));
        }
    }

    /// The relay names the one that answers, not the one that only asks, with its
    /// newest standing.  The two meet directly, and through the relay when they do
    /// not.
    #[test]
    fn two_replicas_meet() {
        let relayed = Relayed::start();
        let mut conn = relayed.join(keys());
        let a = relayed.peers(&conn, 1, true);
        let b = relayed.peers(&conn, 2, false);
        let there = relayed.named(&mut conn, 1);
        assert_eq!(there, vec![([1; 16], Standing { cursor: 0, ..standing(1) })]);

        let mut partner = b.connect([1; 16]).unwrap();
        assert!(partner.direct);
        talk(&mut partner);
        b.shared.direct.store(false, Ordering::Relaxed);
        let mut partner = b.connect([1; 16]).unwrap();
        assert!(!partner.direct, "passed on");
        talk(&mut partner);

        a.set_busy(true);
        assert_eq!(partner.ask(&[1]).unwrap(), BUSY);
        assert!(partner.busy);
        a.set_busy(false);
        assert_eq!(partner.ask(&[1]).unwrap(), [1, 0xEE]);
        assert!(!partner.busy);

        let gone = a.connect([2; 16]).err().unwrap();
        assert!(gone.contains("not there"), "it does not answer: {gone}");

        a.tell(&Standing { f7_needed: true, ..standing(1) });
        for _ in 0..100 {
            if relayed.named(&mut conn, 1)[0].1.f7_needed {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(relayed.named(&mut conn, 1)[0].1.f7_needed, "the new note");
        drop(a);
        relayed.named(&mut conn, 0);
        assert!(partner.ask(&[1]).is_err(), "the other one is gone");
    }

    /// One that has the channel's access secret, as the relay does, and not the
    /// container's root key is not answered, on either way.
    #[test]
    fn the_replica_key_is_checked() {
        let relayed = Relayed::start();
        let mut conn = relayed.join(keys());
        let _a = relayed.peers(&conn, 1, true);
        relayed.named(&mut conn, 1);
        let other = relayed.join(ChannelKeys { replica_seed: [1; 32], ..keys() });
        let c = relayed.peers(&other, 3, false);
        for direct in [true, false] {
            c.shared.direct.store(direct, Ordering::Relaxed);
            // The client's side of the handshake fails first: A shows another key.
            assert!(c.connect([1; 16]).is_err(), "direct {direct}");
        }
    }

    /// Channels of one account do not see each other, and a revoked token ends the
    /// connection to the relay.
    #[test]
    fn a_channel_sees_only_its_own() {
        let relayed = Relayed::start();
        let mut conn = relayed.join(keys());
        let _a = relayed.peers(&conn, 1, true);
        relayed.named(&mut conn, 1);
        let mut other = relayed.join(ChannelKeys::derive(&[0x11; 32], 0));
        assert_eq!(other.replicas().unwrap(), vec![]);
        let c = relayed.peers(&other, 3, false);
        let refused = c.connect([1; 16]).err().unwrap();
        assert!(refused.contains("not there"), "{refused}");
        relayed.handle().state.mediator.close("acct");
        relayed.named(&mut conn, 0);
    }

    /// A read that waits at the ring ends when another replica comes.
    #[test]
    fn a_replica_that_comes_is_noticed() {
        use sfs_sync::RingTransport;
        let relayed = Relayed::start();
        let conn = relayed.join(keys());
        let mut waiting = conn.clone();
        let read = std::thread::spawn(move || {
            let began = std::time::Instant::now();
            waiting.read_from(None, 1, 30).unwrap();
            began.elapsed()
        });
        std::thread::sleep(Duration::from_secs(1));
        assert!(!read.is_finished(), "nothing to read");
        let _a = relayed.peers(&conn, 1, true);
        let waited = read.join().unwrap();
        assert!(waited < Duration::from_secs(15), "{waited:?}");
        // One that comes between the look at the list and the read is not missed.
        let mut late = conn.clone();
        late.replicas().unwrap();
        let _b = relayed.peers(&conn, 2, true);
        relayed.named(&mut conn.clone(), 2);
        let began = std::time::Instant::now();
        late.read_from(None, 1, 30).unwrap();
        assert!(began.elapsed() < Duration::from_secs(15), "{:?}", began.elapsed());
        // Nothing new since: the read waits.
        late.replicas().unwrap();
        let began = std::time::Instant::now();
        late.read_from(None, 1, 1).unwrap();
        assert!(began.elapsed() >= Duration::from_secs(1), "{:?}", began.elapsed());
    }

    /// Without a relay at the address there is an error, not a wait without end.
    #[test]
    fn a_relay_without_quic_is_reported() {
        let relayed = Relayed::start();
        let conn = relayed.join(keys());
        let closed = UdpSocket::bind("127.0.0.1:0").unwrap();
        let relay = Relay {
            base_url: &format!("https://{}", closed.local_addr().unwrap()),
            cert_der: &relayed.handle().cert_der,
            token: Arc::new(std::sync::Mutex::new(String::new())),
            keys: Arc::new(keys()),
            client_id: [1; 16],
        };
        let peers = Peers::new(relay, &standing(1), None).unwrap();
        assert!(peers.connect([2; 16]).is_err());
        drop(conn);
    }
}
