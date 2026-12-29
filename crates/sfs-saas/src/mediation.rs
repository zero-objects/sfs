//! SaaS peering — how the relay brings two replicas of a channel together.
//!
//! A replica that runs all the time (`sfsd --relay`, `sfs-sync run --follow`)
//! keeps a QUIC connection to the relay, at the UDP port of the relay's HTTP/3,
//! with the protocol `sfs-mediation/1`.  On it the client opens a stream per question: a
//! frame, answered by a frame that begins with a status byte.
//!
//! - **Hello**: the channel, its token, the client's id, addresses and note (its
//!   standing at the ring; the relay passes it on unread).  Said again for a new
//!   note and every minute.  From then on the relay names the replica to the
//!   others (`GET /v1/ch/<hex64>/replicas`).
//! - **Reach** a replica: the answer holds its addresses; the relay tells it those
//!   of the one that asks, on a stream of its own.  Both then send to each other
//!   from the socket they talk to the relay with: that opens their NATs.
//! - **Through** to a replica: when they do not meet.  The relay opens a stream to
//!   the other one, which begins with a frame that holds the id of the one that
//!   asks, and passes the bytes on in both directions, keeping none.
//!
//! Between the replicas, directly or passed on, runs TLS 1.3 with the channel's
//! own key (`tls::ReplicaTls`): the relay learns who talks to whom and how
//! much, not what.  All integers are little endian.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Protocol of the connection between a replica and the relay.
pub(crate) const ALPN: &[u8] = b"sfs-mediation/1";
/// Protocol between two replicas.
pub(crate) const REPLICA_ALPN: &[u8] = b"sfs-replica/1";

/// Longest frame between a client and the relay.
pub(crate) const MAX_FRAME: usize = 1024;
/// Most addresses of one replica.
pub(crate) const MAX_ADDRS: usize = 8;
/// Longest note of a replica.
pub(crate) const MAX_NOTE: usize = 128;

/// The random id of a ring client (`RingClient::client_id`).
pub type ClientId = [u8; 16];

/// Statuses of the relay's answers.
pub(crate) const OK: u8 = 0;
/// The channel token does not open the channel (any more).
pub(crate) const REFUSED: u8 = 1;
/// Too many requests, replicas or passed streams of the account.
pub(crate) const TOO_MANY: u8 = 2;
/// The replica is not there.
pub(crate) const ABSENT: u8 = 3;
/// The question does not decode.
pub(crate) const MALFORMED: u8 = 4;

/// What a client asks the relay.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Question {
    Hello(Hello),
    Reach(ClientId),
    Through(ClientId),
}

/// Who a client is, and where.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Hello {
    pub(crate) channel: [u8; 32],
    pub(crate) token: String,
    pub(crate) client_id: ClientId,
    /// It answers other replicas.
    pub(crate) serves: bool,
    pub(crate) note: Vec<u8>,
    /// Its addresses in its own network; the relay adds the one it sees.
    pub(crate) addrs: Vec<SocketAddr>,
}

impl Question {
    pub(crate) fn encode(&self) -> Vec<u8> {
        match self {
            Question::Hello(h) => {
                let mut out = vec![1];
                out.extend_from_slice(&h.channel);
                out.extend_from_slice(&h.client_id);
                out.push(u8::from(h.serves));
                push_short(&mut out, h.token.as_bytes());
                push_short(&mut out, &h.note);
                out.extend(encode_addrs(&h.addrs));
                out
            }
            Question::Reach(id) => [&[2][..], id].concat(),
            Question::Through(id) => [&[3][..], id].concat(),
        }
    }

    pub(crate) fn decode(mut bytes: &[u8]) -> Option<Question> {
        let b = &mut bytes;
        let question = match array::<1>(b)? {
            [1] => Question::Hello(Hello {
                channel: array(b)?,
                client_id: array(b)?,
                serves: match array::<1>(b)? {
                    [0] => false,
                    [1] => true,
                    _ => return None,
                },
                token: String::from_utf8(short(b)?.to_vec()).ok()?,
                note: Some(short(b)?.to_vec()).filter(|n| n.len() <= MAX_NOTE)?,
                addrs: take_addrs(b)?,
            }),
            [2] => Question::Reach(array(b)?),
            [3] => Question::Through(array(b)?),
            _ => return None,
        };
        b.is_empty().then_some(question)
    }
}

/// `n u8 | n × (4 or 6 u8 | ip | port u16)`.
pub(crate) fn encode_addrs(addrs: &[SocketAddr]) -> Vec<u8> {
    let addrs = &addrs[..addrs.len().min(MAX_ADDRS)];
    let mut out = vec![addrs.len() as u8];
    for addr in addrs {
        match addr.ip() {
            IpAddr::V4(ip) => {
                out.push(4);
                out.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                out.push(6);
                out.extend_from_slice(&ip.octets());
            }
        }
        out.extend_from_slice(&addr.port().to_le_bytes());
    }
    out
}

pub(crate) fn decode_addrs(mut bytes: &[u8]) -> Option<Vec<SocketAddr>> {
    let addrs = take_addrs(&mut bytes)?;
    bytes.is_empty().then_some(addrs)
}

fn take_addrs(b: &mut &[u8]) -> Option<Vec<SocketAddr>> {
    let [n] = array::<1>(b)?;
    if usize::from(n) > MAX_ADDRS {
        return None;
    }
    (0..n)
        .map(|_| {
            let ip = match array::<1>(b)? {
                [4] => IpAddr::from(array::<4>(b)?),
                [6] => IpAddr::from(array::<16>(b)?),
                _ => return None,
            };
            Some(SocketAddr::new(ip, u16::from_le_bytes(array(b)?)))
        })
        .collect()
}

/// The replicas of a channel that are there, each with its note, after how often
/// one came or had a new note: `calls u64 | n × (client id | len u8 | note)`.
pub(crate) fn encode_replicas(calls: u64, replicas: &[(ClientId, Vec<u8>)]) -> Vec<u8> {
    let mut out = calls.to_le_bytes().to_vec();
    for (id, note) in replicas {
        out.extend_from_slice(id);
        push_short(&mut out, note);
    }
    out
}

/// A list as [`encode_replicas`] writes it.
type Replicas = (u64, Vec<(ClientId, Vec<u8>)>);

pub(crate) fn decode_replicas(mut bytes: &[u8]) -> Option<Replicas> {
    let calls = u64::from_le_bytes(array(&mut bytes)?);
    let mut out = Vec::new();
    while !bytes.is_empty() {
        out.push((array(&mut bytes)?, short(&mut bytes)?.to_vec()));
    }
    Some((calls, out))
}

/// `len u8 | bytes`; what does not fit is cut (tokens and notes are shorter).
fn push_short(out: &mut Vec<u8>, bytes: &[u8]) {
    let bytes = &bytes[..bytes.len().min(255)];
    out.push(bytes.len() as u8);
    out.extend_from_slice(bytes);
}

fn short<'a>(b: &mut &'a [u8]) -> Option<&'a [u8]> {
    let [len] = array::<1>(b)?;
    take(b, usize::from(len))
}

fn take<'a>(b: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (head, rest) = b.split_at_checked(n)?;
    *b = rest;
    Some(head)
}

fn array<const N: usize>(b: &mut &[u8]) -> Option<[u8; N]> {
    take(b, N)?.try_into().ok()
}

// ── Frames ───────────────────────────────────────────────────────────────────

/// Writes `len u32 | bytes`.
pub(crate) async fn write_frame(io: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) -> io::Result<()> {
    let len = u32::try_from(bytes.len()).map_err(|_| io::Error::other("a frame over 4 GiB"))?;
    io.write_all(&len.to_le_bytes()).await?;
    io.write_all(bytes).await?;
    io.flush().await
}

/// Reads a frame of at most `most` bytes; `None` when the stream ends before it.
/// Waits `first` for its beginning and `idle` for each further part.
pub(crate) async fn read_frame(
    io: &mut (impl AsyncRead + Unpin),
    most: usize,
    first: Duration,
    idle: Duration,
) -> io::Result<Option<Vec<u8>>> {
    let mut head = [0; 4];
    let mut at = 0;
    while at < head.len() {
        match within(if at == 0 { first } else { idle }, io.read(&mut head[at..])).await? {
            0 if at == 0 => return Ok(None),
            0 => return Err(io::ErrorKind::UnexpectedEof.into()),
            n => at += n,
        }
    }
    let len = u32::from_le_bytes(head) as usize;
    if len > most {
        return Err(io::Error::other(format!("a frame of {len} bytes, over {most}")));
    }
    // Grows with what arrives, not with what is announced.
    let mut bytes = Vec::with_capacity(len.min(1 << 16));
    while bytes.len() < len {
        let rest = (len - bytes.len()) as u64;
        if within(idle, (&mut *io).take(rest).read_buf(&mut bytes)).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
    Ok(Some(bytes))
}

/// `done`, or `TimedOut` after `limit`.
pub(crate) async fn within<T>(limit: Duration, done: impl std::future::Future<Output = io::Result<T>>) -> io::Result<T> {
    tokio::time::timeout(limit, done).await.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello() -> Question {
        Question::Hello(Hello {
            channel: [1; 32],
            token: "ab".into(),
            client_id: [2; 16],
            serves: true,
            note: vec![3; 41],
            addrs: vec!["10.0.0.1:5".parse().unwrap(), "[2001:db8::1]:6".parse().unwrap()],
        })
    }

    #[test]
    fn questions_are_read_strictly() {
        for question in [hello(), Question::Reach([4; 16]), Question::Through([5; 16])] {
            let bytes = question.encode();
            assert!(bytes.len() <= MAX_FRAME);
            assert_eq!(Question::decode(&bytes).as_ref(), Some(&question));
            for cut in 0..bytes.len() {
                assert_eq!(Question::decode(&bytes[..cut]), None, "{cut} bytes");
            }
            assert_eq!(Question::decode(&[&bytes[..], &[0]].concat()), None, "a byte left over");
        }
        assert_eq!(Question::decode(&[9]), None);
        let Question::Hello(mut long) = hello() else { unreachable!() };
        long.note = vec![0; MAX_NOTE + 1];
        assert_eq!(Question::decode(&Question::Hello(long).encode()), None, "a note too long");
        let there = vec![([1; 16], vec![1, 2]), ([2; 16], vec![])];
        assert_eq!(decode_replicas(&encode_replicas(7, &there)), Some((7, there)));
        assert_eq!(decode_replicas(&encode_replicas(7, &[])), Some((7, vec![])));
        assert_eq!(decode_replicas(&[0; 5]), None);
        assert_eq!(decode_replicas(&[0; 13]), None);
    }

    #[tokio::test]
    async fn frames() {
        const SOON: Duration = Duration::from_millis(50);
        let (mut a, mut b) = tokio::io::duplex(16);
        let long = vec![7; 100];
        let (sent, got) = tokio::join!(write_frame(&mut a, &long), read_frame(&mut b, 100, SOON, SOON));
        sent.unwrap();
        assert_eq!(got.unwrap(), Some(long.clone()));
        assert!(read_frame(&mut b, 100, SOON, SOON).await.is_err(), "nothing comes");
        a.write_all(&101u32.to_le_bytes()).await.unwrap();
        assert!(read_frame(&mut b, 100, SOON, SOON).await.is_err(), "too long");
        a.write_all(&2u32.to_le_bytes()).await.unwrap();
        a.write_all(&[1]).await.unwrap();
        drop(a);
        assert!(read_frame(&mut b, 100, SOON, SOON).await.is_err(), "cut");
        assert_eq!(read_frame(&mut b, 100, SOON, SOON).await.unwrap(), None, "the end");
    }
}
