# OIP-0003: Encrypted attachments (photos, short videos, view-once, stories)

- **Author(s):** @driucorado
- **Status:** Draft
- **Created:** 2026-12-16
- **Depends on:** OIP-0001 (v1 relay API, #4)

## Summary
Relays gain a small store for opaque blobs: `PUT/GET/DELETE /v1/blob/{id}`. A sender encrypts a
file (AES-256-GCM, fresh key), uploads the ciphertext under a random id, and sends the id, key
and ciphertext hash inside an ordinary MLS-encrypted message. The relay only ever holds
ciphertext. View-once and 24 h stories are client rules on top: forget the key after one view,
delete the blob, or let its TTL remove it.

## Motivation
A mailbox item is capped (64 KiB on the reference relay); a phone photo is 1–5 MB. Chunking
photos through mailboxes wastes queue slots and makes each recipient download a copy. A blob
store lets one upload serve many recipients, carry short videos (a 30 s 720p clip is ~5–20 MB), (a story to every friend) and lets the viewer of a
view-once photo delete it for everyone.

## Specification

### Relay (changes `spec/03-delivery.md`)
| Method | Path | Body / query | Response |
|---|---|---|---|
| `PUT` | `/v1/blob/{id}` | raw bytes, `?ttl=secs` (optional) | `201`. Same bytes again: `201` (idempotent). Different bytes under a taken id: `409`. |
| `GET` | `/v1/blob/{id}` | | the bytes, or `404` once deleted or expired |
| `DELETE` | `/v1/blob/{id}` | | `204`, or `404` if already gone |

- `id`: 16–64 chars of base64url. Clients MUST use at least 128 random bits; the id is a
  capability, like a mailbox id.
- The relay MUST delete a blob when its TTL passes. `ttl` is capped by the relay's own TTL.
- Limits: `413` over the per-blob limit, `507` when the relay's total blob storage is full.
  `/v1/info` adds `"max_blob": <bytes>`.
- The relay MUST NOT log ids or bodies (same rule as mailboxes).

### Attachment reference (inside an encrypted payload)
```json
{"relay": "https://relay.example", "id": "<base64url>", "key": "<base64url 32 bytes>",
 "hash": "<base64url SHA-256 of the uploaded ciphertext>", "size": 123456}
```
- Ciphertext = 12-byte random nonce ‖ AES-256-GCM(key, nonce, plaintext), no associated data.
- A receiver MUST check `hash` before decrypting, and MUST only fetch `http(s)` URLs.
- An empty `key` means "already opened"; receivers never send one.

### Payload types (app level, `spec/04-capabilities.md` rules)
Rooms uses:
- `x-rooms.image`: `{"photo": {"file": <ref>, "w", "h", "thumb", "once", "secs": 0}}`
- `x-rooms.video`: the same object with `"secs"` = length (≤ 60). The file is an MP4, `thumb` is
  the poster frame. It's a separate type so that apps without video show "unsupported" instead
  of failing to decode the file as an image.
- `x-rooms.story`: `{"photo": …, "expires": <unix secs>}`. A video story has `secs > 0` and is
  only shared with peers whose caps include `x-rooms.video`.

Other apps may define their own types around the same reference object. Recommended semantics:
- **View-once:** no `thumb`; the receiver decrypts once, then forgets the key (also on disk)
  and sends `DELETE`. The sender also forgets the key.
- **Story:** uploaded once with `ttl=86400`, shared to each conversation. Each receiver
  forgets the key after one view; nobody deletes the blob (others still need it), the TTL does.
  Receivers reject `expires` more than ~25 h ahead.

## Backwards compatibility
Relays without blobs answer `404` to `/v1/blob/*`; the upload fails and the sender's app says so
before anything is sent. Receivers without the payload type show "unsupported content" (spec/04).
Senders SHOULD NOT share stories with peers whose `oip.caps` lack the story type.

## Security considerations
- The relay sees sizes, timing, and which id is fetched from which IP; never content or keys.
- Anyone holding an id can fetch the ciphertext (useless without the key) and can `DELETE` it,
  as with mailboxes today. OIP-0002-style signed requests would close the delete gap.
- **View-once is a courtesy, not DRM.** A receiver can screenshot or photograph the screen; a
  modified client can keep the key. The guarantee is only that honest clients and the relay
  don't keep it.
- Clients SHOULD re-encode images and videos before encrypting, dropping EXIF/GPS and container
  metadata (location, recording date, device).
- Sizes leak roughly how long a video is; pad if that matters.

## Test vectors
To add: one plaintext, key, nonce → ciphertext and hash.

## Prior art
Signal attachments (encrypt-then-upload to CDN, key in the message); WhatsApp view-once;
MLS-based apps referencing external content.
