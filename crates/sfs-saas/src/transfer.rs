//! Request bodies and responses within the server's memory.
//!
//! A body is counted against a [`Budget`] as it arrives, a response while it is
//! being sent.  When the budget is used up, the request is answered 503.  A
//! sender or receiver that stops is given up after a while, and its memory is
//! free again.

use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::http::StatusCode;
use axum::response::Response;
use bytes::BytesMut;
use http_body::{Body as HttpBody, Frame, SizeHint};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::config::MAX_BODY_BYTES;
use crate::server::LockRecover;

/// Longest pause within a request body.
pub(crate) const BODY_IDLE: Duration = Duration::from_secs(30);

/// Longest pause of the receiver within a response.
pub(crate) const SEND_IDLE: Duration = Duration::from_secs(60);

/// Bytes of a response handed to the connection at once.
pub(crate) const CHUNK: usize = 64 * 1024;

/// What one permit stands for.
const UNIT: usize = 1024;

/// Memory shared by all requests.
pub(crate) struct Budget(Arc<Semaphore>);

impl Budget {
    pub(crate) fn new(bytes: usize) -> Self {
        Self(Arc::new(Semaphore::new(bytes / UNIT)))
    }

    /// Take `bytes`, rounded up; `None` when there are not that many left.
    pub(crate) fn take(&self, bytes: usize) -> Option<OwnedSemaphorePermit> {
        let units = u32::try_from(bytes.div_ceil(UNIT)).ok()?;
        Arc::clone(&self.0).try_acquire_many_owned(units).ok()
    }
}

/// A request body as it arrives.
///
/// A body that is refused is still read, without being kept, up to
/// [`MAX_BODY_BYTES`]: a client in the middle of sending gets the answer
/// instead of a broken connection.
pub(crate) struct BodyCollector<'a> {
    budget: &'a Budget,
    /// Longest body kept, and the answer to a longer one.
    limit: usize,
    over_limit: StatusCode,
    data: BytesMut,
    held: Option<OwnedSemaphorePermit>,
    received: usize,
    refused: Option<StatusCode>,
}

/// A body and its share of the budget.
struct HeldBody {
    data: BytesMut,
    _held: Option<OwnedSemaphorePermit>,
}

impl AsRef<[u8]> for HeldBody {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

impl<'a> BodyCollector<'a> {
    pub(crate) fn new(budget: &'a Budget, limit: usize, over_limit: StatusCode) -> Self {
        Self {
            budget,
            limit: limit.min(MAX_BODY_BYTES),
            over_limit,
            data: BytesMut::new(),
            held: None,
            received: 0,
            refused: None,
        }
    }

    fn refuse(&mut self, status: StatusCode) {
        self.refused.get_or_insert(status);
        self.data = BytesMut::new();
        self.held = None;
    }

    /// Take the next part; `false` when no more should be read.
    pub(crate) fn push(&mut self, part: &[u8]) -> bool {
        self.received = self.received.saturating_add(part.len());
        if self.received > MAX_BODY_BYTES {
            self.refuse(StatusCode::PAYLOAD_TOO_LARGE);
            return false;
        }
        if self.refused.is_some() {
            return true;
        }
        if self.received > self.limit {
            self.refuse(self.over_limit);
            return true;
        }
        let held = self.held.as_ref().map_or(0, OwnedSemaphorePermit::num_permits) * UNIT;
        if self.received > held {
            let Some(more) = self.budget.take(self.received - held) else {
                self.refuse(StatusCode::SERVICE_UNAVAILABLE);
                return true;
            };
            match &mut self.held {
                Some(held) => held.merge(more),
                None => self.held = Some(more),
            }
        }
        self.data.extend_from_slice(part);
        true
    }

    /// The body, or the answer to a refused one.  Its share of the budget is
    /// free when the last reference to it is gone.
    pub(crate) fn finish(self) -> Result<Bytes, StatusCode> {
        match self.refused {
            Some(status) => Err(status),
            None if self.data.is_empty() => Ok(Bytes::new()),
            None => Ok(Bytes::from_owner(HeldBody { data: self.data, _held: self.held })),
        }
    }
}

/// Read the body of an h1/h2 request; the error is the answer.
pub(crate) async fn read_body(mut body: Body, mut collector: BodyCollector<'_>) -> Result<Bytes, StatusCode> {
    loop {
        let next = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx));
        match tokio::time::timeout(BODY_IDLE, next).await {
            Err(_) => return Err(StatusCode::REQUEST_TIMEOUT),
            Ok(None) => return collector.finish(),
            Ok(Some(Err(_))) => return Err(StatusCode::BAD_REQUEST),
            Ok(Some(Ok(frame))) => {
                if frame.data_ref().is_some_and(|part| !collector.push(part)) {
                    return collector.finish();
                }
            }
        }
    }
}

/// The h1/h2 response with `body`, or 503 when there is no room to hold it
/// while it is sent.
pub(crate) fn respond(budget: &Budget, status: StatusCode, body: Vec<u8>) -> Response {
    let (status, body) = if body.len() <= CHUNK {
        (status, Body::from(body))
    } else if let Some(held) = budget.take(body.len()) {
        (status, Body::new(Outgoing::start(body, held, SEND_IDLE)))
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, Body::empty())
    };
    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    resp
}

/// What is left to send of a response.
struct Rest {
    data: Vec<u8>,
    sent: usize,
    _held: OwnedSemaphorePermit,
    /// When the receiver last took a part.
    taken: Instant,
}

/// A long response.  Its data go when it is sent, or when the receiver took
/// nothing for a while.
struct Outgoing {
    left: usize,
    rest: Arc<Mutex<Option<Rest>>>,
}

impl Outgoing {
    fn start(data: Vec<u8>, held: OwnedSemaphorePermit, idle: Duration) -> Self {
        let left = data.len();
        let rest = Arc::new(Mutex::new(Some(Rest { data, sent: 0, _held: held, taken: Instant::now() })));
        tokio::spawn(give_up_idle(Arc::downgrade(&rest), idle));
        Self { left, rest }
    }
}

/// Drop the data once the receiver took nothing for `idle`.
async fn give_up_idle(rest: Weak<Mutex<Option<Rest>>>, idle: Duration) {
    loop {
        let wait = {
            let Some(rest) = rest.upgrade() else { return };
            let mut rest = rest.lock_recover();
            let Some(paused) = rest.as_ref().map(|r| r.taken.elapsed()) else { return };
            if paused >= idle {
                *rest = None;
                return;
            }
            idle - paused
        };
        tokio::time::sleep(wait).await;
    }
}

impl HttpBody for Outgoing {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        let this = self.get_mut();
        if this.left == 0 {
            return Poll::Ready(None);
        }
        let mut held = this.rest.lock_recover();
        let Some(rest) = held.as_mut() else {
            this.left = 0;
            return Poll::Ready(Some(Err(io::Error::new(io::ErrorKind::TimedOut, "the receiver stopped reading"))));
        };
        // Copied: a part waiting in the connection must not keep the whole.
        let part = Bytes::copy_from_slice(&rest.data[rest.sent..][..this.left.min(CHUNK)]);
        rest.sent += part.len();
        rest.taken = Instant::now();
        this.left -= part.len();
        if this.left == 0 {
            *held = None;
        }
        Poll::Ready(Some(Ok(Frame::data(part))))
    }

    fn is_end_stream(&self) -> bool {
        self.left == 0
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.left as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: StatusCode = StatusCode::UNAUTHORIZED;

    fn free(budget: &Budget) -> usize {
        budget.0.available_permits() * UNIT
    }

    /// The body arrives whole, takes its size from the budget while it is held
    /// anywhere, and gives it back.
    #[test]
    fn a_body_holds_its_size() {
        let budget = Budget::new(10 * UNIT);
        let mut c = BodyCollector::new(&budget, MAX_BODY_BYTES, LIMIT);
        assert!(c.push(&[1; 100]));
        assert!(c.push(&[2; 3000]));
        assert_eq!(free(&budget), 6 * UNIT);
        let body = c.finish().unwrap();
        assert_eq!((body.len(), body[99], body[100]), (3100, 1, 2));
        let part = body.slice(0..10);
        drop(body);
        assert_eq!(free(&budget), 6 * UNIT);
        drop(part);
        assert_eq!(free(&budget), 10 * UNIT);
        assert!(BodyCollector::new(&budget, 0, LIMIT).finish().unwrap().is_empty());
    }

    /// Without room: 503, what was held is free at once, the rest is read and
    /// dropped.
    #[test]
    fn a_body_without_room_is_refused() {
        let budget = Budget::new(10 * UNIT);
        let other = budget.take(6 * UNIT).unwrap();
        let mut c = BodyCollector::new(&budget, MAX_BODY_BYTES, LIMIT);
        assert!(c.push(&[0; 4 * UNIT]));
        assert_eq!(free(&budget), 0);
        assert!(c.push(&[0; 1]));
        assert_eq!(free(&budget), 4 * UNIT);
        drop(other);
        assert!(c.push(&[0; UNIT]), "still read");
        assert_eq!(c.finish().unwrap_err(), StatusCode::SERVICE_UNAVAILABLE);
    }

    /// Past the limit: its answer, the rest is read and dropped up to
    /// [`MAX_BODY_BYTES`]; reading ends there.
    #[test]
    fn a_long_body_is_refused() {
        let budget = Budget::new(2 * MAX_BODY_BYTES);
        let mut c = BodyCollector::new(&budget, 1000, LIMIT);
        assert!(c.push(&[0; 1000]));
        assert!(c.push(&[0; 1]));
        assert_eq!(free(&budget), 2 * MAX_BODY_BYTES);
        assert!(!c.push(&vec![0; MAX_BODY_BYTES]));
        assert_eq!(c.finish().unwrap_err(), LIMIT);

        let mut c = BodyCollector::new(&budget, MAX_BODY_BYTES, LIMIT);
        assert!(c.push(&vec![0; MAX_BODY_BYTES]));
        assert!(!c.push(&[0]));
        assert_eq!(c.finish().unwrap_err(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(free(&budget), 2 * MAX_BODY_BYTES);
    }

    async fn next(body: &mut Outgoing) -> Option<Result<Bytes, io::ErrorKind>> {
        let frame = poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx)).await?;
        Some(frame.map(|f| f.into_data().expect("data")).map_err(|e| e.kind()))
    }

    /// A response goes out in parts and is free once the last one is taken.
    #[tokio::test]
    async fn a_response_goes_out_in_parts() {
        let budget = Budget::new(MAX_BODY_BYTES);
        let data: Vec<u8> = (0..CHUNK * 2 + 5).map(|i| i as u8).collect();
        let mut body = Outgoing::start(data.clone(), budget.take(data.len()).unwrap(), SEND_IDLE);
        assert_eq!(body.size_hint().exact(), Some(data.len() as u64));
        let mut got = Vec::new();
        while let Some(part) = next(&mut body).await {
            got.extend_from_slice(&part.unwrap());
        }
        assert_eq!(got, data);
        assert!(body.is_end_stream());
        assert_eq!(free(&budget), MAX_BODY_BYTES);
    }

    /// A receiver that stops loses the response, and its memory is free.
    #[tokio::test]
    async fn a_stopped_receiver_is_given_up() {
        let budget = Budget::new(MAX_BODY_BYTES);
        let idle = Duration::from_millis(50);
        let mut body = Outgoing::start(vec![0; CHUNK * 3], budget.take(CHUNK * 3).unwrap(), idle);
        assert!(next(&mut body).await.unwrap().is_ok());
        assert_eq!(free(&budget), MAX_BODY_BYTES - CHUNK * 3);
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(free(&budget), MAX_BODY_BYTES);
        assert_eq!(next(&mut body).await, Some(Err(io::ErrorKind::TimedOut)));
        assert_eq!(next(&mut body).await, None);
    }

    /// A response there is no room for is 503.
    #[tokio::test]
    async fn a_response_without_room_is_503() {
        let budget = Budget::new(CHUNK);
        assert_eq!(respond(&budget, StatusCode::OK, vec![0; CHUNK * 2]).status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(respond(&budget, StatusCode::GONE, vec![0; 28]).status(), StatusCode::GONE);
    }
}
