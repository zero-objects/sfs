//! The relay's side of [`crate::mediation`]: who is there, and the streams it
//! passes on.  In RAM only.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use quinn::{Connection, RecvStream, SendStream};
use tokio::sync::Semaphore;

use crate::mediation::{
    encode_addrs, encode_replicas, read_frame, write_frame, ClientId, Hello, Question, ABSENT, MALFORMED, MAX_FRAME, OK,
    REFUSED, TOO_MANY,
};
use crate::relay::Binding;
use crate::server::{AppState, LockRecover, Shared};

/// Most clients of one account at once.
const MAX_CLIENTS: usize = 64;
/// Most streams of one account passed on at once.
const MAX_PASSED: usize = 8;
/// How long a client may take for a question, and another one to take a stream.
const PATIENCE: Duration = Duration::from_secs(10);
/// Largest part of a passed stream taken over at once.
const PART: usize = 64 * 1024;

/// The clients that are there, per account.
#[derive(Default)]
pub(crate) struct Mediator {
    accounts: Mutex<HashMap<String, Account>>,
    numbers: AtomicU64,
}

struct Account {
    clients: Vec<Client>,
    passed: Arc<Semaphore>,
}

#[derive(Clone)]
struct Client {
    /// Tells this entry from a later one of the same client.
    number: u64,
    binding: Binding,
    hello: Arc<Hello>,
    /// Where the relay sees it.
    seen: SocketAddr,
    conn: Connection,
}

impl Client {
    /// Its addresses, the one the relay sees first.
    fn addrs(&self) -> Vec<SocketAddr> {
        std::iter::once(self.seen).chain(self.hello.addrs.iter().copied()).collect()
    }
}

impl Mediator {
    /// Take in `client`, in place of an earlier one with its id.  Returns whether
    /// that is news for the others; `None`: the account has too many.
    fn enter(&self, client: Client) -> Option<bool> {
        let mut accounts = self.accounts.lock_recover();
        let account = accounts
            .entry(client.binding.account().to_owned())
            .or_insert_with(|| Account { clients: Vec::new(), passed: Arc::new(Semaphore::new(MAX_PASSED)) });
        let same = |c: &Client| c.binding == client.binding && c.hello.client_id == client.hello.client_id;
        let before = account.clients.iter().position(same).map(|at| account.clients.swap_remove(at));
        if account.clients.len() >= MAX_CLIENTS {
            return None;
        }
        let news = client.hello.serves
            && before.is_none_or(|b| !b.hello.serves || b.hello.note != client.hello.note);
        account.clients.push(client);
        Some(news)
    }

    fn leave(&self, account: &str, number: u64) {
        let mut accounts = self.accounts.lock_recover();
        if let Some(there) = accounts.get_mut(account) {
            there.clients.retain(|c| c.number != number);
            if there.clients.is_empty() {
                accounts.remove(account);
            }
        }
    }

    /// The replicas of the channel that answer others, encoded with `calls`
    /// ([`encode_replicas`]).
    pub(crate) fn replicas(&self, binding: &Binding, calls: u64) -> Vec<u8> {
        let accounts = self.accounts.lock_recover();
        let clients = accounts.get(binding.account()).map_or(&[][..], |a| &a.clients);
        let there: Vec<(ClientId, Vec<u8>)> = clients
            .iter()
            .filter(|c| c.binding == *binding && c.hello.serves)
            .map(|c| (c.hello.client_id, c.hello.note.clone()))
            .collect();
        encode_replicas(calls, &there)
    }

    fn find(&self, binding: &Binding, id: &ClientId) -> Option<(Client, Arc<Semaphore>)> {
        let accounts = self.accounts.lock_recover();
        let account = accounts.get(binding.account())?;
        let client = account.clients.iter().find(|c| c.binding == *binding && c.hello.client_id == *id && c.hello.serves)?;
        Some((client.clone(), Arc::clone(&account.passed)))
    }

    /// End the connections of `account`, and with them the streams passed on: its
    /// tokens are revoked.
    pub(crate) fn close(&self, account: &str) {
        let gone = self.accounts.lock_recover().remove(account);
        for client in gone.into_iter().flat_map(|a| a.clients) {
            client.conn.close(u32::from(REFUSED).into(), b"token revoked");
        }
    }
}

/// A client that is there; it is not any more when this value goes.
struct Place {
    client: Client,
    state: Shared,
}

impl Drop for Place {
    fn drop(&mut self) {
        self.state.mediator.leave(self.client.binding.account(), self.client.number);
    }
}

/// Serve the connection of one client until it ends.
pub(crate) async fn attend(conn: Connection, state: Shared) {
    let mut place: Option<Place> = None;
    loop {
        // Before its hello a client is nobody: it does not stay.
        let limit = if place.is_none() { PATIENCE } else { Duration::MAX };
        let Ok(Ok((mut send, mut recv))) = tokio::time::timeout(limit, conn.accept_bi()).await else { return };
        let question = match read_frame(&mut recv, MAX_FRAME, PATIENCE, PATIENCE).await {
            Ok(Some(bytes)) => Question::decode(&bytes),
            _ => continue,
        };
        match (question, &place) {
            (Some(Question::Hello(hello)), _) => {
                let status = match enter(&conn, hello, &state) {
                    Ok(entered) => {
                        place = Some(entered);
                        OK
                    }
                    Err(status) => status,
                };
                reply(&mut send, status, &[]).await;
            }
            (Some(question), Some(place)) => {
                tokio::spawn(answer(question, place.client.clone(), Arc::clone(&state), send, recv));
            }
            (Some(_), None) => reply(&mut send, REFUSED, &[]).await,
            (None, _) => reply(&mut send, MALFORMED, &[]).await,
        }
    }
}

fn enter(conn: &Connection, hello: Hello, state: &Shared) -> Result<Place, u8> {
    let binding = state.channels.token(&hello.token).filter(|b| *b.id() == hello.channel).ok_or(REFUSED)?;
    check(state, &binding)?;
    let seen = conn.remote_address();
    let client = Client {
        number: state.mediator.numbers.fetch_add(1, Ordering::Relaxed),
        binding,
        // A dual-stack socket sees an IPv4 client under a mapped address.
        seen: SocketAddr::new(seen.ip().to_canonical(), seen.port()),
        hello: Arc::new(hello),
        conn: conn.clone(),
    };
    if state.mediator.enter(client.clone()).ok_or(TOO_MANY)? {
        // Who waits at the ring looks who is there.
        state.channels.call(&client.binding);
    }
    Ok(Place { client, state: Arc::clone(state) })
}

/// Whether the channel is still open to the client, within the account's rate.
fn check(state: &AppState, binding: &Binding) -> Result<(), u8> {
    if !state.check_account_rate(binding.account()) {
        return Err(TOO_MANY);
    }
    state.channels.touch(binding).map_err(|_| REFUSED)
}

async fn reply(send: &mut SendStream, status: u8, content: &[u8]) {
    // A client that is gone gets no answer.
    let _ = write_frame(send, &[&[status], content].concat()).await;
}

async fn answer(question: Question, from: Client, state: Shared, mut send: SendStream, recv: RecvStream) {
    let (id, through) = match question {
        Question::Reach(id) => (id, false),
        Question::Through(id) => (id, true),
        Question::Hello(_) => unreachable!("answered in `attend`"),
    };
    if let Err(status) = check(&state, &from.binding) {
        return reply(&mut send, status, &[]).await;
    }
    let Some((partner, passed)) = state.mediator.find(&from.binding, &id) else {
        return reply(&mut send, ABSENT, &[]).await;
    };
    if !through {
        // It sends to the one that asks, which opens its NAT for the answer.
        if let Ok(mut meet) = partner.conn.open_uni().await {
            let _ = write_frame(&mut meet, &encode_addrs(&from.addrs())).await;
        }
        return reply(&mut send, OK, &encode_addrs(&partner.addrs())).await;
    }
    let Ok(_passed) = passed.try_acquire_owned() else {
        return reply(&mut send, TOO_MANY, &[]).await;
    };
    let opened = tokio::time::timeout(PATIENCE, async {
        let (mut to, back) = partner.conn.open_bi().await.ok()?;
        write_frame(&mut to, &from.hello.client_id).await.ok()?;
        Some((to, back))
    });
    let Ok(Some((to, back))) = opened.await else {
        return reply(&mut send, ABSENT, &[]).await;
    };
    reply(&mut send, OK, &[]).await;
    tokio::join!(pass(recv, to), pass(back, send));
}

/// Pass the bytes of `from` on to `to` until one of them ends.
async fn pass(mut from: RecvStream, mut to: SendStream) {
    while let Ok(Some(part)) = from.read_chunk(PART, true).await {
        if to.write_chunk(part.bytes).await.is_err() {
            return;
        }
    }
    let _ = to.finish();
}
