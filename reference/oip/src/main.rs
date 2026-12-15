//! `oip` reference CLI: a dumb mailbox relay plus two "apps" that connect via an invite.
use axum::{Router, body::Bytes, extract::{Path, State}, routing::get};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use clap::{Parser, Subcommand};
use oip_core::{Invite, Party, Result};
use serde_json::{Value, json};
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

type Store = Arc<Mutex<HashMap<String, Vec<Vec<u8>>>>>;

// shortcut: in-memory, no auth on mailbox ids (they are unguessable 128-bit randoms), no quotas;
// add persistence + per-mailbox limits before running a public relay.
async fn relay(listen: &str) -> Result<()> {
    let app = Router::new()
        .route("/v0/mailbox/{id}", get(drain).post(push))
        .with_state(Store::default());
    println!("relay listening on http://{listen}");
    axum::serve(tokio::net::TcpListener::bind(listen).await?, app).await?;
    Ok(())
}

async fn push(State(s): State<Store>, Path(id): Path<String>, body: Bytes) {
    s.lock().unwrap().entry(id).or_default().push(body.to_vec());
}

async fn drain(State(s): State<Store>, Path(id): Path<String>) -> axum::Json<Vec<String>> {
    let items = s.lock().unwrap().remove(&id).unwrap_or_default();
    axum::Json(items.iter().map(|b| B64.encode(b)).collect())
}
