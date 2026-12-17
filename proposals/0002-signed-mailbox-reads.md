# OIP-0002: Signed mailbox reads

- **Author(s):** @driucorado
- **Status:** Draft (not implemented; this documents the gap and the planned change)
- **Created:** 2026-12-15

## Summary
Make a mailbox id the hash of a per-mailbox public key. Reading and acking then require a signature from that key, while posting stays open. Seeing a mailbox id, for example in an invite link, a relay log or a backup, is then no longer enough to read or delete what is queued there.

## Motivation
Today a mailbox id is a bearer capability: whoever knows it can read it, and with [OIP-0001](0001-acked-delivery.md) can also ack, which deletes. Mailbox ids leak in normal use:
- **Invite links contain the inviter's mailbox id** (`m=` in spec/01). They travel by SMS, QR codes, screenshots and chat apps.
- Relay operators, proxies and log pipelines see mailbox ids in URLs.

Messages are MLS ciphertext, so confidentiality holds. **Availability does not:** an attacker can silently delete messages before the owner reads them. They can also watch queue activity.

### Scenarios that change
Each one is a test in `reference/oip/src/main.rs`. It passes today and is marked `OIP-0002 flips this`.

| Scenario (test) | Today | After OIP-0002 |
|---|---|---|
| `gap_invite_link_holder_can_read_inviters_queue`: Eve saw the QR and fetches Alice's inbox | 200, Eve sees the queued items (ciphertext and join requests) | 401 without Alice's mailbox key |
| `gap_invite_link_holder_can_ack_away_messages`: Eve acks before Alice fetches | 200, Bob's message is deleted and nobody is told | 401, Alice still receives it |
| `gap_v0_drain_needs_only_the_id`: v0 GET with a leaked id | 200, drained | The relay MAY disable v0 (operator flag) |
| `posting_stays_open`: anyone may POST | 200 | 200, unchanged (peers must be able to write) |

## Specification (sketch, to be finalised)
**Mailbox ids:** `id = base64url(SHA-256(pk))[..22]`, where `pk` is a fresh Ed25519 public key created **for that one mailbox**. It is never the MLS identity key, so mailboxes can't be linked to each other or to a person. That is about 132 bits, which keeps the ≥128-bit rule.

**Signed requests:** `GET /v1/mailbox/{id}` and `POST /v1/mailbox/{id}/ack` carry these headers:
- `OIP-Key`: base64url(pk)
- `OIP-Time`: unix seconds
- `OIP-Sig`: base64url(Ed25519(sk, `"oip-read-v1" || method || 0x00 || path || 0x00 || query || 0x00 || time || 0x00 || SHA-256(body)`))

**Relay checks:** `id == base64url(SHA-256(pk))[..22]`, `|now − time| ≤ 300`, and that the signature verifies. Otherwise it answers `401`. The relay needs no accounts and stores no keys.

**Replay:** a replayed GET only re-reads the same ciphertext within 5 minutes, and an ack is idempotent. So a time window is enough and no nonce store is needed.

**Changes elsewhere in OIP:**
- spec/01: no change to the invite format. The inviter's `m` is now key-derived instead of random.
- spec/02: the joiner's `reply` is key-derived. The reference API needs `make_join` to accept a reply mailbox chosen by the caller, because today it generates one internally.
- spec/03: add the signed-request section, and let relays advertise `"signed_reads": true` in `/v1/info`.
- Test vectors: a fixed keypair, request and signature.
- Relays MAY refuse v0 entirely (`"versions":["v1"]`), since v0 can't be signed.

## Backwards compatibility
- A relay can accept unsigned reads for mailbox ids that are not key-derived (a transition mode), and advertise when it stops.
- Clients that support 0002 create key-derived ids, which work on old relays too: an old relay ignores the headers.
- A peer never needs to know whether the other side uses 0002, because posting is unchanged.

## Security considerations
- Losing the per-mailbox private key means losing read access to that mailbox. Apps store it with the MLS state.
- A clock skew beyond 5 minutes breaks reads. Clients can retry using the relay's `Date` header.
- The relay can still see which mailbox is active and when. That metadata is out of scope here.

## Test vectors
To be added when the proposal is accepted: `test-vectors/signed-read.json`.

## Prior art
- Self-certifying identifiers: SFS, IPNS, Tor onion addresses.
- HTTP Message Signatures: https://www.rfc-editor.org/rfc/rfc9421
- SimpleX SMP queue keys: recipient commands are signed with a per-queue key: https://github.com/simplex-chat/simplexmq
