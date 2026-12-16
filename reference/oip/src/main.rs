//! `oip` reference CLI: a dumb mailbox relay plus two "apps" that connect via an invite.
use axum::{
    Router,
    body::Bytes,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use clap::{Parser, Subcommand};
use oip_core::{Invite, Party, Result};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, sync::{Arc, Mutex}, time::Duration};
use tokio::io::{AsyncBufReadExt, BufReader};

#[derive(Parser)]
#[command(about = "OIP v0 reference: invite-based E2EE messaging between independent apps")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run a mailbox relay. It only ever stores ciphertext and opaque join requests.
    Relay { #[arg(long, default_value = "127.0.0.1:8787")] listen: String },
    /// Create an invite (prints link + QR), wait for the peer, then chat over stdin/stdout.
    Invite {
        #[arg(long, default_value = "http://127.0.0.1:8787")] relay: String,
        #[arg(long, default_value = "app1")] name: String,
        #[arg(long, default_value_t = 600)] ttl: u64,
    },
    /// Redeem an invite link, then chat over stdin/stdout.
    Join {
        uri: String,
        #[arg(long, default_value = "app2")] name: String,
        /// Your own relay for receiving. Default: the inviter's relay.
        #[arg(long)] relay: Option<String>,
    },
}

/// Content types this app understands; sent to the peer as `oip.caps`.
const CAPS: &[&str] = &["text/plain"];

#[tokio::main]
async fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Relay { listen } => relay(&listen).await,
        Cmd::Invite { relay, name, ttl } => {
            let mut me = Party::new(&name)?;
            let mailbox = me.random_id()?;
            let invite = me.create_invite(&relay, &mailbox, ttl)?;
            let uri = invite.to_uri();
            let qr = qrcode::QrCode::new(&uri)?.render::<qrcode::render::unicode::Dense1x2>().build();
            println!("{qr}\nShare this invite (QR above, or the link by SMS):\n{uri}\n\nwaiting for peer...");
            let mb = Mailbox::new(&relay);
            let peer = 'wait: loop {
                for req in mb.fetch(&mailbox).await? {
                    match me.accept_join(&req) {
                        Ok((welcome, reply, reply_relay)) => {
                            let out = Mailbox::new(reply_relay.as_deref().unwrap_or(&relay));
                            out.post(&reply, welcome).await?;
                            break 'wait (reply, out);
                        }
                        Err(e) => eprintln!("rejected join request: {e}"),
                    }
                }
                tokio::time::sleep(Duration::from_millis(300)).await;
            };
            let (peer, out) = peer;
            chat(me, mb, out, &name, &mailbox, &peer, vec![]).await
        }
        Cmd::Join { uri, name, relay } => {
            let invite = Invite::parse(&uri)?;
            let mut me = Party::new(&name)?;
            let (req, reply) = me.make_join(&invite, relay.as_deref())?;
            let out = Mailbox::new(&invite.relay);
            out.post(&invite.mailbox, req).await?;
            let mb = Mailbox::new(relay.as_deref().unwrap_or(&invite.relay));
            // The Welcome may arrive together with the peer's first messages: keep them.
            let mut items = loop {
                let items = mb.fetch(&reply).await?;
                if !items.is_empty() {
                    break items;
                }
                tokio::time::sleep(Duration::from_millis(300)).await;
            };
            let welcome = items.remove(0);
            me.process_welcome(&invite, &welcome)?;
            chat(me, mb, out, &name, &reply, &invite.mailbox, items).await
        }
    }
}

/// `mb` is our own relay (we fetch `inbox` there); `out` is the peer's relay (we post to `peer` there).
async fn chat(mut me: Party, mb: Mailbox, out: Mailbox, name: &str, inbox: &str, peer: &str, backlog: Vec<Vec<u8>>) -> Result<()> {
    println!("connected. safety number: {}  (compare with your peer)", me.safety_number()?);
    for ct in backlog {
        show(&mut me, &ct)?;
    }
    let caps = json!({"type": "oip.caps", "app": name, "caps": CAPS});
    out.post(peer, me.encrypt(caps.to_string().as_bytes())?).await?;

    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let mut stdin_open = true;
    // shortcut: after stdin closes we keep receiving for 3s then exit; a real app runs until quit.
    let mut grace = 10;
    loop {
        tokio::select! {
            line = lines.next_line(), if stdin_open => match line? {
                Some(text) => {
                    let msg = json!({"type": "text/plain", "body": text});
                    out.post(peer, me.encrypt(msg.to_string().as_bytes())?).await?;
                }
                None => stdin_open = false,
            },
            _ = tokio::time::sleep(Duration::from_millis(300)) => {
                for ct in mb.fetch(inbox).await? {
                    show(&mut me, &ct)?;
                }
                if !stdin_open {
                    grace -= 1;
                    if grace == 0 { return Ok(()); }
                }
            }
        }
    }
}

fn show(me: &mut Party, ct: &[u8]) -> Result<()> {
    let Some(pt) = me.decrypt(ct)? else { return Ok(()) };
    let v: Value = serde_json::from_slice(&pt).unwrap_or(Value::Null);
    match v["type"].as_str() {
        Some("oip.caps") => println!("peer '{}' supports: {}", v["app"].as_str().unwrap_or("?"), v["caps"]),
        Some("text/plain") => println!("peer: {}", v["body"].as_str().unwrap_or("")),
        // Capability fallback: never drop silently, never crash.
        other => println!("[unsupported content type {:?}]", other.unwrap_or("none")),
    }
    Ok(())
}

/// Client for the relay's mailbox API (spec/03-delivery.md).
struct Mailbox { http: reqwest::Client, base: String }

impl Mailbox {
    fn new(relay: &str) -> Self {
        Mailbox { http: reqwest::Client::new(), base: relay.trim_end_matches('/').to_string() }
    }
    async fn post(&self, id: &str, body: Vec<u8>) -> Result<()> {
        self.http.post(format!("{}/v0/mailbox/{id}", self.base)).body(body).send().await?.error_for_status()?;
        Ok(())
    }
    async fn fetch(&self, id: &str) -> Result<Vec<Vec<u8>>> {
        let items: Vec<String> = self.http.get(format!("{}/v0/mailbox/{id}", self.base)).send().await?.error_for_status()?.json().await?;
        Ok(items.iter().map(|s| B64.decode(s)).collect::<std::result::Result<_, _>>()?)
    }
}

/// One relay for both API versions: v0 drains, v1 keeps items until acked (spec/03, OIP-0001).
// shortcut: in-memory, no TTL janitor, no auth on mailbox ids (unguessable 128-bit randoms);
// a persistent relay must add both before running in public.
#[derive(Default)]
struct Relay {
    next_seq: Mutex<u64>,
    mailboxes: Mutex<HashMap<String, Mbx>>,
}

#[derive(Default)]
struct Mbx {
    items: Vec<Item>,
    notify: Arc<tokio::sync::Notify>,
}

struct Item {
    seq: u64,
    hash: [u8; 32],
    data: Vec<u8>,
}

type Store = Arc<Relay>;

const MAX_ITEM: usize = 64 * 1024;
const MAX_ITEMS: usize = 1000;
const MAX_WAIT_SECS: u64 = 30;

fn app() -> Router {
    Router::new()
        .route("/v0/mailbox/{id}", get(drain).post(push))
        .route("/v1/info", get(info))
        .route("/v1/mailbox/{id}", get(fetch_v1).post(post_v1))
        .route("/v1/mailbox/{id}/ack", post(ack_v1))
        .with_state(Store::default())
}

async fn relay(listen: &str) -> Result<()> {
    println!("relay listening on http://{listen}");
    axum::serve(tokio::net::TcpListener::bind(listen).await?, app()).await?;
    Ok(())
}

/// Store `data` once per mailbox (dedupe by SHA-256) and wake long-pollers. Returns its seq.
fn store(s: &Relay, id: &str, data: Vec<u8>) -> std::result::Result<u64, StatusCode> {
    if data.len() > MAX_ITEM {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let hash: [u8; 32] = Sha256::digest(&data).into();
    let mut boxes = s.mailboxes.lock().unwrap();
    let mbx = boxes.entry(id.to_string()).or_default();
    if let Some(it) = mbx.items.iter().find(|it| it.hash == hash) {
        return Ok(it.seq);
    }
    if mbx.items.len() >= MAX_ITEMS {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    let seq = {
        let mut n = s.next_seq.lock().unwrap();
        *n += 1;
        *n
    };
    mbx.items.push(Item { seq, hash, data });
    mbx.notify.notify_waiters();
    Ok(seq)
}

async fn push(State(s): State<Store>, Path(id): Path<String>, body: Bytes) -> StatusCode {
    match store(&s, &id, body.to_vec()) {
        Ok(_) => StatusCode::OK,
        Err(code) => code,
    }
}

async fn drain(State(s): State<Store>, Path(id): Path<String>) -> axum::Json<Vec<String>> {
    let items = s.mailboxes.lock().unwrap().remove(&id).map(|m| m.items).unwrap_or_default();
    axum::Json(items.iter().map(|it| B64.encode(&it.data)).collect())
}

async fn info() -> axum::Json<Value> {
    axum::Json(json!({"versions": ["v0", "v1"], "max_item": MAX_ITEM, "max_items": MAX_ITEMS, "max_wait": MAX_WAIT_SECS}))
}

async fn post_v1(State(s): State<Store>, Path(id): Path<String>, body: Bytes) -> std::result::Result<axum::Json<Value>, StatusCode> {
    Ok(axum::Json(json!({"seq": store(&s, &id, body.to_vec())?})))
}

#[derive(serde::Deserialize)]
struct FetchQuery {
    #[serde(default)]
    after: u64,
    #[serde(default)]
    wait: u64,
}

async fn fetch_v1(State(s): State<Store>, Path(id): Path<String>, Query(q): Query<FetchQuery>) -> axum::Json<Value> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(q.wait.min(MAX_WAIT_SECS));
    loop {
        let notify = {
            let mut boxes = s.mailboxes.lock().unwrap();
            let mbx = boxes.entry(id.clone()).or_default();
            let items: Vec<Value> = mbx
                .items
                .iter()
                .filter(|it| it.seq > q.after)
                .map(|it| json!({"seq": it.seq, "data": B64.encode(&it.data)}))
                .collect();
            if !items.is_empty() || tokio::time::Instant::now() >= deadline {
                return axum::Json(json!({"items": items}));
            }
            mbx.notify.clone()
        };
        // Wake on a new POST or at the deadline, then look again.
        let _ = tokio::time::timeout_at(deadline, notify.notified()).await;
    }
}

#[derive(serde::Deserialize)]
struct Ack {
    upto: u64,
}

async fn ack_v1(State(s): State<Store>, Path(id): Path<String>, axum::Json(a): axum::Json<Ack>) -> StatusCode {
    if let Some(mbx) = s.mailboxes.lock().unwrap().get_mut(&id) {
        mbx.items.retain(|it| it.seq > a.upto);
    }
    StatusCode::OK
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn serve() -> String {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app()).await.unwrap() });
        url
    }

    async fn get_json(c: &reqwest::Client, url: String) -> Value {
        c.get(url).send().await.unwrap().json().await.unwrap()
    }

    #[tokio::test]
    async fn v1_keeps_until_ack_and_dedupes() {
        let (url, c) = (serve().await, reqwest::Client::new());
        let post = |b: &'static str| c.post(format!("{url}/v1/mailbox/m")).body(b).send();
        let s1: Value = post("one").await.unwrap().json().await.unwrap();
        let s2: Value = post("two").await.unwrap().json().await.unwrap();
        let dup: Value = post("one").await.unwrap().json().await.unwrap();
        assert_eq!(dup["seq"], s1["seq"], "same bytes stored once");
        let got = get_json(&c, format!("{url}/v1/mailbox/m")).await;
        assert_eq!(got["items"].as_array().unwrap().len(), 2);
        let again = get_json(&c, format!("{url}/v1/mailbox/m")).await;
        assert_eq!(again, got, "fetch does not remove");
        let after = get_json(&c, format!("{url}/v1/mailbox/m?after={}", s1["seq"])).await;
        assert_eq!(after["items"][0]["seq"], s2["seq"]);
        c.post(format!("{url}/v1/mailbox/m/ack")).json(&json!({"upto": s1["seq"]})).send().await.unwrap();
        let left = get_json(&c, format!("{url}/v1/mailbox/m")).await;
        assert_eq!(left["items"].as_array().unwrap().len(), 1);
        assert_eq!(left["items"][0]["data"], B64.encode("two"));
    }

    #[tokio::test]
    async fn v1_long_poll_wakes_on_post() {
        let (url, c) = (serve().await, reqwest::Client::new());
        let start = std::time::Instant::now();
        let (c2, u2) = (c.clone(), format!("{url}/v1/mailbox/w?wait=10"));
        let waiter = tokio::spawn(async move { get_json(&c2, u2).await });
        tokio::time::sleep(Duration::from_millis(200)).await;
        c.post(format!("{url}/v1/mailbox/w")).body("hi").send().await.unwrap();
        let got = waiter.await.unwrap();
        assert_eq!(got["items"][0]["data"], B64.encode("hi"));
        assert!(start.elapsed() < Duration::from_secs(5), "woke early, not at the deadline");
    }

    // Gap scenarios for OIP-0002 (proposals/0002-signed-mailbox-reads.md). They pass today and
    // document the hole: a mailbox id is a bearer capability, and an invite link contains one.
    // OIP-0002 flips the read/ack asserts: unsigned GET and ack must get 401.

    #[tokio::test]
    async fn gap_invite_link_holder_can_read_inviters_queue() {
        let (url, c) = (serve().await, reqwest::Client::new());
        let mut alice = Party::new("alice").unwrap();
        let invite = alice.create_invite(&url, "alice-inbox-from-the-qr", 600).unwrap();
        // Bob joins normally; the join request sits in Alice's inbox.
        let (req, _) = Party::new("bob").unwrap().make_join(&invite, None).unwrap();
        c.post(format!("{url}/v1/mailbox/{}", invite.mailbox)).body(req).send().await.unwrap();
        // Eve only saw the QR/SMS. Invite::parse gives her the mailbox id.
        let eve_view = Invite::parse(&invite.to_uri()).unwrap();
        let seen = get_json(&c, format!("{url}/v1/mailbox/{}", eve_view.mailbox)).await;
        assert_eq!(seen["items"].as_array().unwrap().len(), 1, "OIP-0002 flips this: expect 401");
    }

    #[tokio::test]
    async fn gap_invite_link_holder_can_ack_away_messages() {
        let (url, c) = (serve().await, reqwest::Client::new());
        let inbox = "alice-inbox-from-the-qr";
        let posted: Value = c.post(format!("{url}/v1/mailbox/{inbox}")).body("ciphertext from bob").send().await.unwrap().json().await.unwrap();
        // Eve acks everything before Alice fetches: Bob's message is gone, nobody is told.
        let ack = c.post(format!("{url}/v1/mailbox/{inbox}/ack")).json(&json!({"upto": posted["seq"]})).send().await.unwrap();
        assert_eq!(ack.status(), StatusCode::OK, "OIP-0002 flips this: expect 401");
        let alice_sees = get_json(&c, format!("{url}/v1/mailbox/{inbox}")).await;
        assert!(alice_sees["items"].as_array().unwrap().is_empty(), "Alice lost the message");
    }

    #[tokio::test]
    async fn gap_v0_drain_needs_only_the_id() {
        let (url, c) = (serve().await, reqwest::Client::new());
        c.post(format!("{url}/v0/mailbox/leaked-id")).body("ciphertext").send().await.unwrap();
        let stolen: Vec<String> = c.get(format!("{url}/v0/mailbox/leaked-id")).send().await.unwrap().json().await.unwrap();
        assert_eq!(stolen.len(), 1, "OIP-0002: relays may disable v0 to close this");
    }

    #[tokio::test]
    async fn posting_stays_open() {
        // Stays true after OIP-0002: the peer must be able to post without the inbox key.
        let (url, c) = (serve().await, reqwest::Client::new());
        let r = c.post(format!("{url}/v1/mailbox/anyone")).body("hi").send().await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn limits_and_v0_compat() {
        let (url, c) = (serve().await, reqwest::Client::new());
        let big = c.post(format!("{url}/v1/mailbox/b")).body(vec![0u8; MAX_ITEM + 1]).send().await.unwrap();
        assert_eq!(big.status(), StatusCode::PAYLOAD_TOO_LARGE);
        c.post(format!("{url}/v0/mailbox/x")).body("v0 post").send().await.unwrap();
        let v1 = get_json(&c, format!("{url}/v1/mailbox/x")).await;
        assert_eq!(v1["items"][0]["data"], B64.encode("v0 post"), "v0 and v1 share mailboxes");
        let v0: Vec<String> = c.get(format!("{url}/v0/mailbox/x")).send().await.unwrap().json().await.unwrap();
        assert_eq!(v0, vec![B64.encode("v0 post")]);
        let empty = get_json(&c, format!("{url}/v1/mailbox/x")).await;
        assert!(empty["items"].as_array().unwrap().is_empty(), "v0 GET drains");
    }
}
