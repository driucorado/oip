//! OIP (Open Invite Protocol) v0 reference core: invite tokens + MLS bootstrap.
//! Spec: ../../spec/01-invitation.md, ../../spec/02-handshake.md

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use hmac::{Hmac, KeyInit, Mac};
use openmls::prelude::{tls_codec::{DeserializeBytes as _, Serialize as _}, *};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::signatures::Signer as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
const JOIN_MAC_LABEL: &[u8] = b"oip-join-v0";
/// Most members in an OIP group (OIP-0009). Delivery fans out to each member's mailbox.
pub const MAX_MEMBERS: usize = 16;
/// Epochs whose keys are kept (OIP-0009), so a message sent just before a membership change still opens.
pub const PAST_EPOCHS: usize = 5;

/// A group member: their key's fingerprint (SHA-256 of the signature key) and their credential's name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub fingerprint: [u8; 32],
    pub name: String,
}

/// What [`Party::decrypt_from`] made of an incoming item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decrypted {
    /// An application message and who sent it, according to MLS (not to anything inside it).
    App { sender: [u8; 32], bytes: Vec<u8> },
    /// A membership change, already applied.
    Commit { by: [u8; 32], added: Vec<[u8; 32]>, removed: Vec<[u8; 32]>, removed_me: bool },
    /// From an epoch we haven't reached: a commit is still on its way. Keep it and try again later.
    Later,
    /// A commit from someone other than the `committer` we were told: **not applied**. Right after
    /// a hand-over, the new applier's first commit can arrive before the hand-over itself does:
    /// if `by` is an admin, keep the item and try again once the hand-over is in; otherwise drop it.
    Unauthorized { by: [u8; 32] },
    /// Anything else (e.g. a proposal); nothing to show.
    Other,
}

fn fingerprint_of(signature_key: &[u8]) -> [u8; 32] {
    Sha256::digest(signature_key).into()
}

fn err(msg: &str) -> Box<dyn std::error::Error + Send + Sync> {
    msg.into()
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

fn b64d(s: &str) -> Result<Vec<u8>> {
    Ok(B64.decode(s)?)
}

fn arr32(v: Vec<u8>) -> Result<[u8; 32]> {
    v.try_into().map_err(|_| err("expected 32 bytes"))
}

/// What travels out-of-band (QR / link / SMS). Holds no key material except a one-time secret.
#[derive(Debug, Clone, PartialEq)]
pub struct Invite {
    /// Base URL of the relay hosting the inviter's mailbox.
    pub relay: String,
    /// Inviter's mailbox id on that relay.
    pub mailbox: String,
    /// One-time secret authenticating the join request (HMAC key).
    pub secret: [u8; 32],
    /// SHA-256 of the inviter's MLS signature public key: pins the inviter against MITM.
    pub fingerprint: [u8; 32],
    /// Unix seconds after which the invite is invalid.
    pub expires: u64,
}

impl Invite {
    pub fn to_uri(&self) -> String {
        format!(
            "oip://invite?v=0&r={}&m={}&s={}&k={}&e={}",
            B64.encode(&self.relay),
            self.mailbox,
            B64.encode(self.secret),
            B64.encode(self.fingerprint),
            self.expires
        )
    }

    pub fn parse(uri: &str) -> Result<Self> {
        let query = uri.strip_prefix("oip://invite?").ok_or_else(|| err("not an oip invite"))?;
        let get = |key: &str| {
            query
                .split('&')
                .find_map(|kv| kv.strip_prefix(key)?.strip_prefix('='))
                .ok_or_else(|| err(&format!("invite missing '{key}'")))
        };
        if get("v")? != "0" {
            return Err(err("unsupported invite version"));
        }
        let invite = Invite {
            relay: String::from_utf8(b64d(get("r")?)?)?,
            mailbox: get("m")?.to_string(),
            secret: arr32(b64d(get("s")?)?)?,
            fingerprint: arr32(b64d(get("k")?)?)?,
            expires: get("e")?.parse()?,
        };
        if invite.expires < now() {
            return Err(err("invite expired"));
        }
        Ok(invite)
    }
}

/// Sent by the joiner to the inviter's mailbox.
#[derive(Serialize, Deserialize)]
pub struct JoinRequest {
    /// TLS-serialized MLS KeyPackage, base64url.
    pub kp: String,
    /// Joiner's mailbox id where the Welcome and later messages go.
    pub reply: String,
    /// Base URL of the relay hosting `reply`. Absent: the inviter's relay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<String>,
    /// HMAC-SHA256(secret, label || kp || reply [|| 0x00 || relay]), base64url.
    pub mac: String,
}

fn join_mac(secret: &[u8; 32], kp: &[u8], reply: &str, relay: Option<&str>) -> Hmac<Sha256> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret).expect("any key length");
    mac.update(JOIN_MAC_LABEL);
    mac.update(kp);
    mac.update(reply.as_bytes());
    // The 0x00 separator keeps (reply, relay) splits unambiguous; mailbox ids never contain it.
    if let Some(relay) = relay {
        mac.update(&[0]);
        mac.update(relay.as_bytes());
    }
    mac
}

/// OIP-0007: the bytes an invite card's signature covers. Every field is taken exactly as it
/// appears in the link (`r`, `m`, `k`, `e`, `c`), so nothing needs re-encoding to agree on.
fn card_bytes(invite: &Invite, card_b64: &str) -> Vec<u8> {
    format!(
        "oip-card-v0\n{}\n{}\n{}\n{}\n{}",
        B64.encode(&invite.relay),
        invite.mailbox,
        B64.encode(invite.fingerprint),
        invite.expires,
        card_b64
    )
    .into_bytes()
}

/// OIP-0007: is `cs` the signature of the invite's own key (`pk`, whose SHA-256 must be the
/// invite's `k`) over this card on this invite? False for anything malformed.
pub fn verify_card(invite: &Invite, card_b64: &str, pk: &str, cs: &str) -> bool {
    let (Ok(pk), Ok(cs)) = (b64d(pk), b64d(cs)) else { return false };
    if <[u8; 32]>::from(Sha256::digest(&pk)) != invite.fingerprint {
        return false;
    }
    OpenMlsRustCrypto::default()
        .crypto()
        .verify_signature(SignatureScheme::ED25519, &card_bytes(invite, card_b64), &pk, &cs)
        .is_ok()
}

/// A reusable endpoint identity: name + signature key pair. Holds a private key.
#[derive(Serialize, Deserialize)]
struct Identity {
    name: String,
    signer: SignatureKeyPair,
}

/// On-disk form of a [`Party`]: MLS storage map plus the ids needed to reopen it. All bytes base64url.
#[derive(Serialize, Deserialize)]
struct Snapshot {
    storage: Vec<(String, String)>,
    signer: String,
    name: String,
    group: Option<String>,
    pending_invite: Option<(String, u64)>,
    #[serde(default)]
    group_invites: Vec<(String, u64)>,
}

/// One endpoint (app or agent): MLS identity plus, once connected, the 1:1 group.
pub struct Party {
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    credential: CredentialWithKey,
    group: Option<MlsGroup>,
    /// Inviter side: the secret + expiry of the invite still open (single use).
    pending_invite: Option<([u8; 32], u64)>,
    /// Applier side (OIP-0009): open invites into the existing group, its own or made by admins.
    /// Each is single use. Kept apart from `pending_invite`, which two-person chats use as before.
    group_invites: Vec<([u8; 32], u64)>,
}

/// Most group invites open at once (OIP-0009); the oldest goes first.
pub const MAX_GROUP_INVITES: usize = 32;

impl Party {
    pub fn new(name: &str) -> Result<Self> {
        Self::with_signer(name, SignatureKeyPair::new(CIPHERSUITE.signature_algorithm())?)
    }

    /// Export this endpoint's name and signing key, to start later conversations as the same identity.
    /// The blob holds the private key: store it encrypted at rest.
    pub fn export_identity(&self) -> Result<Vec<u8>> {
        let name = String::from_utf8(BasicCredential::try_from(self.credential.credential.clone())?.identity().to_vec())?;
        Ok(serde_json::to_vec(&serde_json::json!({ "name": name, "signer": &self.signer }))?)
    }

    /// A fresh endpoint (no group, no invite) with an identity from [`Party::export_identity`]:
    /// same key, same fingerprint, in every conversation.
    pub fn from_identity(bytes: &[u8]) -> Result<Self> {
        let id: Identity = serde_json::from_slice(bytes)?;
        Self::with_signer(&id.name, id.signer)
    }

    fn with_signer(name: &str, signer: SignatureKeyPair) -> Result<Self> {
        let provider = OpenMlsRustCrypto::default();
        signer.store(provider.storage())?;
        let credential = CredentialWithKey {
            credential: BasicCredential::new(name.as_bytes().to_vec()).into(),
            signature_key: signer.to_public_vec().into(),
        };
        Ok(Party { provider, signer, credential, group: None, pending_invite: None, group_invites: vec![] })
    }

    /// OIP-0007: sign an invite card (`c`, base64url as it goes in the link) with this party's
    /// key, the one `invite.fingerprint` pins. Returns `(pk, cs)` for the link, both base64url.
    pub fn sign_card(&self, invite: &Invite, card_b64: &str) -> Result<(String, String)> {
        let pk = self.signer.to_public_vec();
        if <[u8; 32]>::from(Sha256::digest(&pk)) != invite.fingerprint {
            return Err(err("this invite was made by another key"));
        }
        let sig = self.signer.sign(&card_bytes(invite, card_b64)).map_err(|_| err("signing failed"))?;
        Ok((B64.encode(pk), B64.encode(sig)))
    }

    pub fn fingerprint(&self) -> [u8; 32] {
        Sha256::digest(self.signer.to_public_vec()).into()
    }

    pub fn random_id(&self) -> Result<String> {
        Ok(B64.encode(self.provider.rand().random_vec(16)?))
    }

    /// Inviter: create the MLS group and an invite for `relay`/`mailbox`, valid for `ttl_secs`.
    pub fn create_invite(&mut self, relay: &str, mailbox: &str, ttl_secs: u64) -> Result<Invite> {
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(CIPHERSUITE)
            .use_ratchet_tree_extension(true)
            .max_past_epochs(PAST_EPOCHS)
            .build();
        self.group = Some(MlsGroup::new(&self.provider, &self.signer, &config, self.credential.clone())?);
        self.open_invite(relay, mailbox, ttl_secs)
    }

    /// Group applier (OIP-0009): an invite to the group we already have. Single use, like any
    /// invite; several can be open at once.
    pub fn invite_to_group(&mut self, relay: &str, mailbox: &str, ttl_secs: u64) -> Result<Invite> {
        let invite = self.invite_for_applier(relay, mailbox, ttl_secs)?;
        self.add_group_invite(invite.secret, invite.expires);
        Ok(invite)
    }

    /// Group admin (OIP-0009): an invite whose join request goes to the applier's mailbox
    /// (`relay`, `mailbox`), pinned to *our* key, so the joiner checks we are in the group.
    /// Send `secret` and `expires` to the applier (inside MLS) so it can accept the join; nothing
    /// is stored here.
    pub fn invite_for_applier(&self, relay: &str, mailbox: &str, ttl_secs: u64) -> Result<Invite> {
        let group = self.group.as_ref().ok_or_else(|| err("no group"))?;
        if group.members().count() >= MAX_MEMBERS {
            return Err(err("group is full"));
        }
        Ok(Invite {
            relay: relay.to_string(),
            mailbox: mailbox.to_string(),
            secret: arr32(self.provider.rand().random_vec(32)?)?,
            fingerprint: self.fingerprint(),
            expires: now() + ttl_secs,
        })
    }

    /// Group applier (OIP-0009): accept joins for an invite an admin made (its secret and expiry,
    /// from the admin's request). Expired ones are dropped; past `MAX_GROUP_INVITES`, the oldest.
    pub fn add_group_invite(&mut self, secret: [u8; 32], expires: u64) {
        let t = now();
        self.group_invites.retain(|(_, e)| *e >= t);
        if self.group_invites.len() >= MAX_GROUP_INVITES {
            self.group_invites.remove(0);
        }
        self.group_invites.push((secret, expires));
    }

    fn open_invite(&mut self, relay: &str, mailbox: &str, ttl_secs: u64) -> Result<Invite> {
        let secret = arr32(self.provider.rand().random_vec(32)?)?;
        let expires = now() + ttl_secs;
        self.pending_invite = Some((secret, expires));
        Ok(Invite {
            relay: relay.to_string(),
            mailbox: mailbox.to_string(),
            secret,
            fingerprint: self.fingerprint(),
            expires,
        })
    }

    /// SHA-256 of the other member's signature key, once connected: stable across chats when the
    /// peer reuses its identity, so an app can recognise "the same person as before".
    pub fn peer_fingerprint(&self) -> Option<[u8; 32]> {
        let mine = self.signer.to_public_vec();
        let group = self.group.as_ref()?;
        group.members().find(|m| m.signature_key != mine).map(|m| Sha256::digest(&m.signature_key).into())
    }

    /// Joiner: build the join request for `invite`. Returns (request JSON bytes, reply mailbox).
    /// `reply_relay`: the joiner's own relay, if it is not the inviter's.
    pub fn make_join(&self, invite: &Invite, reply_relay: Option<&str>) -> Result<(Vec<u8>, String)> {
        let kp = KeyPackage::builder()
            .build(CIPHERSUITE, &self.provider, &self.signer, self.credential.clone())?
            .key_package()
            .tls_serialize_detached()?;
        let reply = self.random_id()?;
        let mac = join_mac(&invite.secret, &kp, &reply, reply_relay).finalize().into_bytes();
        let relay = reply_relay.map(str::to_string);
        let req = JoinRequest { kp: B64.encode(&kp), reply: reply.clone(), relay, mac: B64.encode(mac) };
        Ok((serde_json::to_vec(&req)?, reply))
    }

    /// Inviter: verify a join request, add the joiner.
    /// Returns (Welcome bytes, joiner's mailbox, joiner's relay or `None` for the inviter's own).
    /// The invite is consumed: a second join attempt fails.
    pub fn accept_join(&mut self, request: &[u8]) -> Result<(Vec<u8>, String, Option<String>)> {
        let (welcome, _commit, reply, relay) = self.accept_join_group(request)?;
        Ok((welcome, reply, relay))
    }

    /// Like [`Party::accept_join`], also returning the commit (OIP-0009): every *other* member must
    /// apply it, so send it to them. With two people there is nobody else, which is why
    /// `accept_join` can drop it. Returns (Welcome, commit, joiner's mailbox, joiner's relay).
    #[allow(clippy::type_complexity)]
    pub fn accept_join_group(&mut self, request: &[u8]) -> Result<(Vec<u8>, Vec<u8>, String, Option<String>)> {
        if self.pending_invite.is_none() && self.group_invites.is_empty() {
            return Err(err("no open invite"));
        }
        let req: JoinRequest = serde_json::from_slice(request)?;
        let kp_bytes = b64d(&req.kp)?;
        let mac = b64d(&req.mac)?;
        let opens = |secret: &[u8; 32]| join_mac(secret, &kp_bytes, &req.reply, req.relay.as_deref()).verify_slice(&mac).is_ok();
        // Which open invite is this for? The two-person one, or one of the group's.
        let from_group = self.group_invites.iter().position(|(s, _)| opens(s));
        let expires = match (self.pending_invite, from_group) {
            (_, Some(i)) => self.group_invites[i].1,
            (Some((s, e)), None) if opens(&s) => e,
            _ => return Err(err("join request MAC invalid")),
        };
        if expires < now() {
            return Err(err("invite expired"));
        }
        let kp = KeyPackageIn::tls_deserialize_exact_bytes(&kp_bytes)?
            .validate(self.provider.crypto(), ProtocolVersion::Mls10)?;
        let group = self.group.as_mut().ok_or_else(|| err("no group"))?;
        if group.members().count() >= MAX_MEMBERS {
            return Err(err("group is full"));
        }
        let (commit, welcome, _info) = group.add_members(&self.provider, &self.signer, &[kp])?;
        group.merge_pending_commit(&self.provider)?;
        match from_group {
            Some(i) => _ = self.group_invites.remove(i),
            None => self.pending_invite = None,
        }
        Ok((welcome.to_bytes()?, commit.to_bytes()?, req.reply, req.relay))
    }

    /// Group creator (OIP-0009): remove the member with this fingerprint. Returns the commit for
    /// the remaining members *and* the removed one (so their app knows). Already applied here.
    pub fn remove_member(&mut self, fingerprint: &[u8; 32]) -> Result<Vec<u8>> {
        let mine = fingerprint_of(&self.signer.to_public_vec());
        if *fingerprint == mine {
            return Err(err("can't remove yourself; leave instead"));
        }
        let group = self.group.as_mut().ok_or_else(|| err("no group"))?;
        let index = group
            .members()
            .find(|m| fingerprint_of(&m.signature_key) == *fingerprint)
            .ok_or_else(|| err("not a member"))?
            .index;
        let (commit, _welcome, _info) = group.remove_members(&self.provider, &self.signer, &[index])?;
        group.merge_pending_commit(&self.provider)?;
        Ok(commit.to_bytes()?)
    }

    /// Everyone in the group, us included.
    pub fn members(&self) -> Vec<Member> {
        let Some(group) = self.group.as_ref() else { return vec![] };
        group
            .members()
            .map(|m| Member {
                fingerprint: fingerprint_of(&m.signature_key),
                name: BasicCredential::try_from(m.credential)
                    .map(|c| String::from_utf8_lossy(c.identity()).into_owned())
                    .unwrap_or_default(),
            })
            .collect()
    }

    /// Joiner: process the Welcome and check the inviter's key matches the invite fingerprint.
    pub fn process_welcome(&mut self, invite: &Invite, welcome: &[u8]) -> Result<()> {
        let MlsMessageBodyIn::Welcome(welcome) = MlsMessageIn::tls_deserialize_exact_bytes(welcome)?.extract() else {
            return Err(err("expected a Welcome"));
        };
        let config = MlsGroupJoinConfig::builder().use_ratchet_tree_extension(true).max_past_epochs(PAST_EPOCHS).build();
        let group = StagedWelcome::new_from_welcome(&self.provider, &config, welcome, None)?
            .into_group(&self.provider)?;
        let pinned = group
            .members()
            .any(|m| <[u8; 32]>::from(Sha256::digest(&m.signature_key)) == invite.fingerprint);
        if !pinned {
            return Err(err("inviter key does not match invite fingerprint (possible MITM)"));
        }
        self.group = Some(group);
        Ok(())
    }

    /// Serialize the whole endpoint (keys, MLS group state, open invite) so an app can
    /// restore it after a restart. The blob holds private keys: store it encrypted at rest.
    pub fn save(&self) -> Result<Vec<u8>> {
        let values = self.provider.storage().values.read().map_err(|_| err("storage lock poisoned"))?;
        let snap = Snapshot {
            storage: values.iter().map(|(k, v)| (B64.encode(k), B64.encode(v))).collect(),
            signer: B64.encode(self.signer.to_public_vec()),
            name: B64.encode(BasicCredential::try_from(self.credential.credential.clone())?.identity()),
            group: self.group.as_ref().map(|g| B64.encode(g.group_id().as_slice())),
            pending_invite: self.pending_invite.map(|(s, e)| (B64.encode(s), e)),
            group_invites: self.group_invites.iter().map(|(s, e)| (B64.encode(s), *e)).collect(),
        };
        Ok(serde_json::to_vec(&snap)?)
    }

    /// Restore an endpoint written by [`Party::save`].
    pub fn load(bytes: &[u8]) -> Result<Self> {
        let snap: Snapshot = serde_json::from_slice(bytes)?;
        let provider = OpenMlsRustCrypto::default();
        {
            let mut values = provider.storage().values.write().map_err(|_| err("storage lock poisoned"))?;
            for (k, v) in &snap.storage {
                values.insert(b64d(k)?, b64d(v)?);
            }
        }
        let public = b64d(&snap.signer)?;
        let signer = SignatureKeyPair::read(provider.storage(), &public, CIPHERSUITE.signature_algorithm())
            .ok_or_else(|| err("signature key missing from snapshot"))?;
        let credential = CredentialWithKey {
            credential: BasicCredential::new(b64d(&snap.name)?).into(),
            signature_key: public.into(),
        };
        let group = match &snap.group {
            Some(id) => Some(
                MlsGroup::load(provider.storage(), &GroupId::from_slice(&b64d(id)?))?
                    .ok_or_else(|| err("group missing from snapshot"))?,
            ),
            None => None,
        };
        let pending_invite = match &snap.pending_invite {
            Some((s, e)) => Some((arr32(b64d(s)?)?, *e)),
            None => None,
        };
        let group_invites = snap.group_invites.iter().map(|(s, e)| Ok((arr32(b64d(s)?)?, *e))).collect::<Result<_>>()?;
        Ok(Party { provider, signer, credential, group, pending_invite, group_invites })
    }

    /// Safety number both users can compare out-of-band (Signal-style). Same on both sides.
    pub fn safety_number(&self) -> Result<String> {
        let group = self.group.as_ref().ok_or_else(|| err("not connected"))?;
        let mut keys: Vec<Vec<u8>> = group.members().map(|m| m.signature_key).collect();
        keys.sort();
        let digest = Sha256::digest(keys.concat());
        Ok(digest[..15]
            .chunks(3)
            .map(|c| format!("{:05}", u32::from_be_bytes([0, c[0], c[1], c[2]]) % 100_000))
            .collect::<Vec<_>>()
            .join(" "))
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let group = self.group.as_mut().ok_or_else(|| err("not connected"))?;
        Ok(group.create_message(&self.provider, &self.signer, plaintext)?.to_bytes()?)
    }

    /// Group-aware [`Party::decrypt`] (OIP-0009): says who sent a message, what a commit changed,
    /// and holds back items from a future epoch (`Later`) instead of failing on them.
    /// `committer`: the only member allowed to change membership (the group's applier: its creator,
    /// or whoever the creator handed over to). A commit from anyone else is returned as
    /// `Unauthorized`, *without* being applied, so the group's keys can't fork.
    /// `None` accepts any member's commit (a two-person chat, where nobody else can commit).
    pub fn decrypt_from(&mut self, ciphertext: &[u8], committer: Option<&[u8; 32]>) -> Result<Decrypted> {
        let group = self.group.as_mut().ok_or_else(|| err("not connected"))?;
        let msg = MlsMessageIn::tls_deserialize_exact_bytes(ciphertext)?
            .try_into_protocol_message()
            .map_err(|_| err("not a protocol message"))?;
        if msg.epoch().as_u64() > group.epoch().as_u64() {
            return Ok(Decrypted::Later);
        }
        // Decrypting uses up the message's one-time key. If this commit turns out to be from
        // someone other than `committer`, put everything back, so it can be read again once a
        // hand-over makes it valid. (The content type is in MLS's clear header.)
        let backup = (committer.is_some() && msg.content_type() == ContentType::Commit)
            .then(|| self.provider.storage().values.read().map(|v| v.clone()))
            .transpose()
            .map_err(|_| err("storage lock poisoned"))?;
        let processed = group.process_message(&self.provider, msg)?;
        // The sender's leaf, checked against the credential MLS verified (leaves are reused after a removal).
        let credential = processed.credential().clone();
        let sender = match processed.sender() {
            Sender::Member(i) => group.member_at(*i).filter(|m| m.credential == credential),
            _ => None,
        };
        let sender = sender.map(|m| fingerprint_of(&m.signature_key));
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(m) => {
                let sender = sender.ok_or_else(|| err("sender is no longer in the group"))?;
                Ok(Decrypted::App { sender, bytes: m.into_bytes() })
            }
            ProcessedMessageContent::StagedCommitMessage(c) => {
                let by = sender.ok_or_else(|| err("commit from outside the group"))?;
                if committer.is_some_and(|allowed| *allowed != by) {
                    let id = group.group_id().clone();
                    drop(c);
                    if let Some(backup) = backup {
                        *self.provider.storage().values.write().map_err(|_| err("storage lock poisoned"))? = backup;
                        self.group = Some(MlsGroup::load(self.provider.storage(), &id)?.ok_or_else(|| err("group missing after restore"))?);
                    }
                    return Ok(Decrypted::Unauthorized { by });
                }
                let added = c
                    .add_proposals()
                    .map(|p| fingerprint_of(p.add_proposal().key_package().leaf_node().signature_key().as_slice()))
                    .collect();
                let removed = c
                    .remove_proposals()
                    .filter_map(|p| group.member_at(p.remove_proposal().removed()))
                    .map(|m| fingerprint_of(&m.signature_key))
                    .collect();
                let removed_me = c.self_removed();
                group.merge_staged_commit(&self.provider, *c)?;
                Ok(Decrypted::Commit { by, added, removed, removed_me })
            }
            _ => Ok(Decrypted::Other),
        }
    }

    /// Returns the plaintext of an application message; `None` for handshake messages.
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Option<Vec<u8>>> {
        let group = self.group.as_mut().ok_or_else(|| err("not connected"))?;
        let msg = MlsMessageIn::tls_deserialize_exact_bytes(ciphertext)?
            .try_into_protocol_message()
            .map_err(|_| err("not a protocol message"))?;
        match group.process_message(&self.provider, msg)?.into_content() {
            ProcessedMessageContent::ApplicationMessage(m) => Ok(Some(m.into_bytes())),
            ProcessedMessageContent::StagedCommitMessage(c) => {
                group.merge_staged_commit(&self.provider, *c)?;
                Ok(None)
            }
            _ => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connect() -> (Party, Party, Invite) {
        let mut alice = Party::new("app1/alice").unwrap();
        let mut bob = Party::new("app2/bob").unwrap();
        let invite = alice.create_invite("http://relay.example", "mbx1", 600).unwrap();
        let parsed = Invite::parse(&invite.to_uri()).unwrap();
        assert_eq!(parsed, invite);
        let (req, _reply) = bob.make_join(&parsed, None).unwrap();
        let (welcome, _, _) = alice.accept_join(&req).unwrap();
        bob.process_welcome(&parsed, &welcome).unwrap();
        (alice, bob, parsed)
    }

    /// The creator adds someone (OIP-0009): returns the commit the existing members must apply.
    fn add(creator: &mut Party, newcomer: &mut Party) -> Vec<u8> {
        let invite = creator.invite_to_group("http://relay.example", "mbx", 600).unwrap();
        let (req, _) = newcomer.make_join(&invite, None).unwrap();
        let (welcome, commit, _, _) = creator.accept_join_group(&req).unwrap();
        newcomer.process_welcome(&invite, &welcome).unwrap();
        commit
    }

    fn app(d: Decrypted) -> ([u8; 32], Vec<u8>) {
        match d {
            Decrypted::App { sender, bytes } => (sender, bytes),
            other => panic!("expected an application message, got {other:?}"),
        }
    }

    #[test]
    fn three_people_talk_and_each_message_says_who_sent_it() {
        let (mut alice, mut bob, _) = connect();
        let two = alice.safety_number().unwrap();
        let mut carol = Party::new("carol").unwrap();
        let commit = add(&mut alice, &mut carol);
        let a = alice.fingerprint();
        match bob.decrypt_from(&commit, Some(&a)).unwrap() {
            Decrypted::Commit { by, added, removed, removed_me } => {
                assert_eq!((by, added, removed, removed_me), (a, vec![carol.fingerprint()], vec![], false));
            }
            other => panic!("{other:?}"),
        }
        let names = |p: &Party| {
            let mut n: Vec<String> = p.members().into_iter().map(|m| m.name).collect();
            n.sort();
            n
        };
        assert_eq!(names(&alice), ["app1/alice", "app2/bob", "carol"]);
        assert_eq!(names(&bob), names(&carol));
        // One safety number for the group, and it changed when someone joined.
        let three = alice.safety_number().unwrap();
        assert_ne!(two, three);
        assert_eq!(three, bob.safety_number().unwrap());
        assert_eq!(three, carol.safety_number().unwrap());
        // Everyone can read everyone, and knows who wrote it.
        let ct = carol.encrypt(b"hi all").unwrap();
        assert_eq!(app(alice.decrypt_from(&ct, Some(&a)).unwrap()), (carol.fingerprint(), b"hi all".to_vec()));
        assert_eq!(app(bob.decrypt_from(&ct, Some(&a)).unwrap()), (carol.fingerprint(), b"hi all".to_vec()));
        let ct = bob.encrypt(b"hey").unwrap();
        assert_eq!(app(carol.decrypt_from(&ct, Some(&a)).unwrap()).0, bob.fingerprint());
        // Survives a restart mid-group.
        let mut carol = Party::load(&carol.save().unwrap()).unwrap();
        let ct = alice.encrypt(b"still here").unwrap();
        assert_eq!(app(carol.decrypt_from(&ct, Some(&a)).unwrap()).1, b"still here");
    }

    #[test]
    fn a_removed_member_cant_read_what_comes_next() {
        let (mut alice, mut bob, _) = connect();
        let mut carol = Party::new("carol").unwrap();
        let commit = add(&mut alice, &mut carol);
        let a = alice.fingerprint();
        bob.decrypt_from(&commit, Some(&a)).unwrap();
        let commit = alice.remove_member(&carol.fingerprint()).unwrap();
        assert!(matches!(bob.decrypt_from(&commit, Some(&a)).unwrap(), Decrypted::Commit { ref removed, removed_me: false, .. } if removed == &vec![carol.fingerprint()]));
        assert!(matches!(carol.decrypt_from(&commit, Some(&a)).unwrap(), Decrypted::Commit { removed_me: true, .. }));
        assert_eq!(alice.members().len(), 2);
        let ct = alice.encrypt(b"secret plans").unwrap();
        // Her copy of the group is closed: nothing new opens.
        let err = carol.decrypt_from(&ct, Some(&a)).unwrap_err().to_string();
        assert!(err.contains("evicted"), "{err}");
        assert_eq!(app(bob.decrypt_from(&ct, Some(&a)).unwrap()).1, b"secret plans");
        assert!(alice.remove_member(&a).is_err(), "the creator leaves, not removes itself");
    }

    #[test]
    fn messages_crossing_a_membership_change_still_open() {
        let (mut alice, mut bob, _) = connect();
        let a = alice.fingerprint();
        // Bob writes, then Alice adds Carol before Bob's message reaches her: an older epoch, still fine.
        let old = bob.encrypt(b"sent before the change").unwrap();
        let mut carol = Party::new("carol").unwrap();
        let commit = add(&mut alice, &mut carol);
        assert_eq!(app(alice.decrypt_from(&old, Some(&a)).unwrap()).1, b"sent before the change");
        // Alice writes in the new epoch; it reaches Bob before the commit does: held, then opens.
        let new = alice.encrypt(b"welcome carol").unwrap();
        assert_eq!(bob.decrypt_from(&new, Some(&a)).unwrap(), Decrypted::Later);
        assert!(matches!(bob.decrypt_from(&commit, Some(&a)).unwrap(), Decrypted::Commit { .. }));
        assert_eq!(app(bob.decrypt_from(&new, Some(&a)).unwrap()).1, b"welcome carol");
    }

    #[test]
    fn only_the_creator_changes_membership() {
        let (mut alice, mut bob, _) = connect();
        let a = alice.fingerprint();
        let mut carol = Party::new("carol").unwrap();
        let commit = add(&mut alice, &mut carol);
        bob.decrypt_from(&commit, Some(&a)).unwrap();
        // Bob tries to remove Carol: the others refuse it before applying anything.
        let rogue = bob.remove_member(&carol.fingerprint()).unwrap();
        assert_eq!(alice.decrypt_from(&rogue, Some(&a)).unwrap(), Decrypted::Unauthorized { by: bob.fingerprint() });
        assert!(matches!(carol.decrypt_from(&rogue, Some(&a)), Ok(Decrypted::Unauthorized { .. })));
        assert_eq!(alice.members().len(), 3);
        assert_eq!(carol.members().len(), 3, "not applied: Carol is still in");
        // Alice and Carol still talk.
        let ct = alice.encrypt(b"ok").unwrap();
        assert_eq!(app(carol.decrypt_from(&ct, Some(&a)).unwrap()).1, b"ok");
    }

    #[test]
    fn an_admin_invites_and_the_applier_lets_them_in() {
        let (mut alice, mut bob, _) = connect();
        let a = alice.fingerprint();
        // Bob (an admin) makes the invite: join requests go to Alice's mailbox, pinned to Bob's key.
        let by_bob = bob.invite_for_applier("http://relay.example", "alice-mbx", 600).unwrap();
        assert_eq!(by_bob.fingerprint, bob.fingerprint());
        // Bob's request (inside MLS) hands Alice the secret; she also has an invite of her own open.
        alice.add_group_invite(by_bob.secret, by_bob.expires);
        let by_alice = alice.invite_to_group("http://relay.example", "alice-mbx", 600).unwrap();
        let mut alice = Party::load(&alice.save().unwrap()).unwrap(); // both survive a restart

        let mut dave = Party::new("dave").unwrap();
        let (req, _) = dave.make_join(&by_bob, None).unwrap();
        let (welcome, commit, _, _) = alice.accept_join_group(&req).unwrap();
        dave.process_welcome(&by_bob, &welcome).unwrap(); // Bob's key is in the group: accepted
        assert!(matches!(bob.decrypt_from(&commit, Some(&a)).unwrap(), Decrypted::Commit { .. }));
        // Single use: the same request again is refused; Alice's own invite still works.
        assert!(alice.accept_join_group(&req).is_err());
        let mut erin = Party::new("erin").unwrap();
        let (req, _) = erin.make_join(&by_alice, None).unwrap();
        let (welcome, commit, _, _) = alice.accept_join_group(&req).unwrap();
        erin.process_welcome(&by_alice, &welcome).unwrap();
        for p in [&mut bob, &mut dave] {
            assert!(matches!(p.decrypt_from(&commit, Some(&a)).unwrap(), Decrypted::Commit { .. }));
        }
        assert_eq!(alice.members().len(), 4);
        let ct = dave.encrypt(b"thanks bob").unwrap();
        assert_eq!(app(erin.decrypt_from(&ct, Some(&a)).unwrap()).0, dave.fingerprint());
        // An invite nobody registered with the applier opens nothing.
        let stray = bob.invite_for_applier("http://relay.example", "alice-mbx", 600).unwrap();
        let (req, _) = Party::new("x").unwrap().make_join(&stray, None).unwrap();
        assert!(alice.accept_join_group(&req).is_err());
    }

    #[test]
    fn after_a_hand_over_an_early_commit_waits_for_it() {
        let (mut alice, mut bob, _) = connect();
        let (a, b) = (alice.fingerprint(), bob.fingerprint());
        let mut carol = Party::new("carol").unwrap();
        let commit = add(&mut alice, &mut carol);
        bob.decrypt_from(&commit, Some(&a)).unwrap();
        // Alice hands the applier role to Bob (an app message; the app switches `committer`).
        // Bob removes nobody yet but adds Dave; Carol gets Bob's commit before Alice's hand-over.
        let mut dave = Party::new("dave").unwrap();
        let commit = add(&mut bob, &mut dave);
        assert_eq!(carol.decrypt_from(&commit, Some(&a)).unwrap(), Decrypted::Unauthorized { by: b });
        assert_eq!(carol.members().len(), 3, "held, not applied");
        // The hand-over arrives; Carol retries the held commit with Bob as committer.
        assert!(matches!(carol.decrypt_from(&commit, Some(&b)).unwrap(), Decrypted::Commit { .. }));
        assert!(matches!(alice.decrypt_from(&commit, Some(&b)).unwrap(), Decrypted::Commit { .. }));
        assert_eq!(carol.members().len(), 4);
        let ct = dave.encrypt(b"hi").unwrap();
        assert_eq!(app(carol.decrypt_from(&ct, Some(&b)).unwrap()).1, b"hi");
    }

    #[test]
    fn groups_stop_at_the_member_cap() {
        let (mut alice, _bob, _) = connect();
        for n in 2..MAX_MEMBERS {
            let mut p = Party::new(&format!("p{n}")).unwrap();
            add(&mut alice, &mut p);
        }
        assert_eq!(alice.members().len(), MAX_MEMBERS);
        assert!(alice.invite_to_group("http://r", "m", 600).is_err());
    }

    #[test]
    fn full_handshake_and_both_directions() {
        let (mut alice, mut bob, _) = connect();
        assert_eq!(alice.safety_number().unwrap(), bob.safety_number().unwrap());
        let ct = alice.encrypt(b"hi bob").unwrap();
        assert_eq!(bob.decrypt(&ct).unwrap().unwrap(), b"hi bob");
        let ct = bob.encrypt(b"hi alice").unwrap();
        assert_eq!(alice.decrypt(&ct).unwrap().unwrap(), b"hi alice");
    }

    #[test]
    fn save_load_round_trip() {
        let (alice, bob, _) = connect();
        let mut alice = Party::load(&alice.save().unwrap()).unwrap();
        let mut bob = Party::load(&bob.save().unwrap()).unwrap();
        assert_eq!(alice.safety_number().unwrap(), bob.safety_number().unwrap());
        let ct = alice.encrypt(b"after restart").unwrap();
        assert_eq!(bob.decrypt(&ct).unwrap().unwrap(), b"after restart");
        let ct = bob.encrypt(b"me too").unwrap();
        assert_eq!(alice.decrypt(&ct).unwrap().unwrap(), b"me too");
        // An open invite survives a restart and can still be redeemed.
        let mut carol = Party::new("carol").unwrap();
        let invite = carol.create_invite("http://r", "m", 600).unwrap();
        let mut carol = Party::load(&carol.save().unwrap()).unwrap();
        let mut dave = Party::new("dave").unwrap();
        let (req, _) = dave.make_join(&invite, None).unwrap();
        let (welcome, _, _) = carol.accept_join(&req).unwrap();
        dave.process_welcome(&invite, &welcome).unwrap();
        assert_eq!(carol.fingerprint(), invite.fingerprint);
    }

    #[test]
    fn joiner_relay_is_carried_and_authenticated() {
        let mut alice = Party::new("a").unwrap();
        let invite = alice.create_invite("http://relay-a", "m", 600).unwrap();
        let mut bob = Party::new("b").unwrap();
        let (req, reply) = bob.make_join(&invite, Some("http://relay-b")).unwrap();
        // A relay rewriting where the Welcome goes breaks the MAC.
        let mut forged: JoinRequest = serde_json::from_slice(&req).unwrap();
        forged.relay = Some("http://evil".into());
        assert!(alice.accept_join(&serde_json::to_vec(&forged).unwrap()).is_err());
        forged.relay = None;
        assert!(alice.accept_join(&serde_json::to_vec(&forged).unwrap()).is_err());
        let (welcome, got_reply, got_relay) = alice.accept_join(&req).unwrap();
        assert_eq!((got_reply, got_relay.as_deref()), (reply, Some("http://relay-b")));
        bob.process_welcome(&invite, &welcome).unwrap();
    }

    #[test]
    fn identity_is_reusable_and_peer_fingerprint_matches() {
        let alice = Party::new("alice").unwrap();
        let id = alice.export_identity().unwrap();
        let (mut a1, mut a2) = (Party::from_identity(&id).unwrap(), Party::from_identity(&id).unwrap());
        assert_eq!(a1.fingerprint(), alice.fingerprint());
        assert_eq!(a2.fingerprint(), alice.fingerprint());
        // Two separate chats from the same identity: both peers see the same fingerprint.
        for (a, peer_name) in [(&mut a1, "bob"), (&mut a2, "carol")] {
            let invite = a.create_invite("http://r", "m", 600).unwrap();
            let mut peer = Party::new(peer_name).unwrap();
            assert_eq!(a.peer_fingerprint(), None);
            let (req, _) = peer.make_join(&invite, None).unwrap();
            let (welcome, _, _) = a.accept_join(&req).unwrap();
            peer.process_welcome(&invite, &welcome).unwrap();
            assert_eq!(peer.peer_fingerprint(), Some(alice.fingerprint()));
            assert_eq!(a.peer_fingerprint(), Some(peer.fingerprint()));
            let ct = a.encrypt(b"same me").unwrap();
            assert_eq!(peer.decrypt(&ct).unwrap().unwrap(), b"same me");
        }
        assert_ne!(Party::new("alice").unwrap().fingerprint(), alice.fingerprint(), "a new Party is anonymous");
    }

    #[test]
    fn invite_is_single_use() {
        let mut alice = Party::new("a").unwrap();
        let invite = alice.create_invite("http://r", "m", 600).unwrap();
        let (req, _) = Party::new("b").unwrap().make_join(&invite, None).unwrap();
        alice.accept_join(&req).unwrap();
        let (req2, _) = Party::new("c").unwrap().make_join(&invite, None).unwrap();
        assert!(alice.accept_join(&req2).is_err());
    }

    #[test]
    fn wrong_secret_rejected() {
        let mut alice = Party::new("a").unwrap();
        let mut invite = alice.create_invite("http://r", "m", 600).unwrap();
        invite.secret[0] ^= 1;
        let (req, _) = Party::new("mallory").unwrap().make_join(&invite, None).unwrap();
        assert!(alice.accept_join(&req).is_err());
    }

    #[test]
    fn mitm_inviter_rejected() {
        // Mallory swaps in their own group but the invite pins Alice's key.
        let mut alice = Party::new("a").unwrap();
        let invite = alice.create_invite("http://r", "m", 600).unwrap();
        let mut mallory = Party::new("mallory").unwrap();
        mallory.create_invite("http://r", "m", 600).unwrap();
        mallory.pending_invite = Some((invite.secret, invite.expires));
        let mut bob = Party::new("b").unwrap();
        let (req, _) = bob.make_join(&invite, None).unwrap();
        let (welcome, _, _) = mallory.accept_join(&req).unwrap();
        assert!(bob.process_welcome(&invite, &welcome).is_err());
    }

    #[test]
    fn expired_and_malformed_invites_rejected() {
        let mut alice = Party::new("a").unwrap();
        let mut invite = alice.create_invite("http://r", "m", 600).unwrap();
        invite.expires = 1;
        assert!(Invite::parse(&invite.to_uri()).is_err());
        assert!(Invite::parse("https://evil").is_err());
        assert!(Invite::parse("oip://invite?v=0&r=xx").is_err());
    }

    // Conformance: shared test vectors in /test-vectors (any implementation must pass these).
    fn vectors(name: &str) -> serde_json::Value {
        let path = format!("{}/../../test-vectors/{name}", env!("CARGO_MANIFEST_DIR"));
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn signed_cards_verify_and_any_change_breaks_them() {
        let mut alice = Party::new("alice").unwrap();
        let invite = alice.create_invite("https://relay.example", "mbx1", 600).unwrap();
        let card = B64.encode(br#"{"n":"Ana","e":"\xF0\x9F\x8C\xBB"}"#);
        let (pk, cs) = alice.sign_card(&invite, &card).unwrap();
        assert!(verify_card(&invite, &card, &pk, &cs));
        // The signature also survives a link round trip and a restart of the signer.
        let parsed = Invite::parse(&invite.to_uri()).unwrap();
        assert!(verify_card(&parsed, &card, &pk, &cs));
        let alice = Party::load(&alice.save().unwrap()).unwrap();
        assert_eq!(alice.sign_card(&invite, &card).unwrap(), (pk.clone(), cs.clone()), "Ed25519 is deterministic");

        // Any change in transit breaks it.
        let other_card = B64.encode(br#"{"n":"Bank support"}"#);
        assert!(!verify_card(&invite, &other_card, &pk, &cs), "card edited");
        let moved = Invite { mailbox: "mbx2".into(), ..invite.clone() };
        assert!(!verify_card(&moved, &card, &pk, &cs), "card moved to another invite");
        let renewed = Invite { expires: invite.expires + 1, ..invite.clone() };
        assert!(!verify_card(&renewed, &card, &pk, &cs), "expiry changed");
        let mut bad = B64.decode(&cs).unwrap();
        bad[0] ^= 1;
        assert!(!verify_card(&invite, &card, &pk, &B64.encode(bad)), "signature garbled");
        assert!(!verify_card(&invite, &card, &pk, "not base64!"), "malformed");

        // Someone else's key: their signature is valid, but it isn't the key the invite pins.
        let mut mallory = Party::new("mallory").unwrap();
        let theirs = mallory.create_invite("https://relay.example", "mbx1", 600).unwrap();
        let fake = Invite { fingerprint: theirs.fingerprint, ..invite.clone() };
        let (mpk, mcs) = mallory.sign_card(&fake, &other_card).unwrap();
        assert!(!verify_card(&invite, &other_card, &mpk, &mcs), "pk's hash isn't the invite's k");
        assert!(mallory.sign_card(&invite, &card).is_err(), "can't sign someone else's invite");
    }

    #[test]
    fn vectors_invite_card_signature() {
        let v = vectors("invite-card-sig.json");
        for case in v["vectors"].as_array().unwrap() {
            let s = |k: &str| case[k].as_str().unwrap().to_string();
            let invite = Invite {
                relay: s("relay"),
                mailbox: s("mailbox"),
                secret: [0; 32],
                fingerprint: B64.decode(s("k")).unwrap().try_into().unwrap(),
                expires: case["expires"].as_u64().unwrap(),
            };
            assert_eq!(B64.encode(card_bytes(&invite, &s("c"))), s("signed_bytes"));
            // Sign with the vector's key and get the published signature (Ed25519 is deterministic).
            let signer = SignatureKeyPair::from_raw(SignatureScheme::ED25519, B64.decode(s("seed")).unwrap(), B64.decode(s("pk")).unwrap());
            assert_eq!(B64.encode(signer.sign(&card_bytes(&invite, &s("c"))).unwrap()), s("cs"));
            assert!(verify_card(&invite, &s("c"), &s("pk"), &s("cs")));
        }
    }

    #[test]
    fn vectors_invite() {
        let v = vectors("invite.json");
        for case in v["valid"].as_array().unwrap() {
            let inv = Invite::parse(case["uri"].as_str().unwrap()).unwrap();
            let e = &case["expect"];
            assert_eq!(inv.relay, e["relay"].as_str().unwrap());
            assert_eq!(inv.mailbox, e["mailbox"].as_str().unwrap());
            assert_eq!(hex(&inv.secret), e["secret_hex"].as_str().unwrap());
            assert_eq!(hex(&inv.fingerprint), e["fingerprint_hex"].as_str().unwrap());
            assert_eq!(inv.expires, e["expires"].as_u64().unwrap());
            assert_eq!(inv.to_uri(), case["uri"].as_str().unwrap());
        }
        for case in v["invalid"].as_array().unwrap() {
            assert!(Invite::parse(case["uri"].as_str().unwrap()).is_err(), "{}", case["reason"]);
        }
    }

    #[test]
    fn vectors_join_mac() {
        for case in vectors("join-mac.json")["vectors"].as_array().unwrap() {
            let f = |k: &str| b64d(case[k].as_str().unwrap()).unwrap();
            let secret = arr32(f("secret")).unwrap();
            let relay = case["relay"].as_str();
            let mac = join_mac(&secret, &f("kp"), case["reply"].as_str().unwrap(), relay).finalize().into_bytes();
            assert_eq!(mac.as_slice(), f("mac").as_slice());
        }
    }
}
