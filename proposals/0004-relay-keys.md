# OIP-0004: Relay keys (pin the relay, signed responses)

- **Author(s):** @driucorado
- **Status:** Draft
- **Created:** 2026-12-17
- **Depends on:** OIP-0001 (v1 relay API, #4). Complements OIP-0002 (signed mailbox reads), which
  authenticates the *client* to the relay; this one authenticates the *relay* to the client.

## Summary
Each relay has an Ed25519 key, published in `/v1/info`. An invite carries the inviter's relay key
(`rk`); the joiner's relay key travels inside the MLS-encrypted `oip.caps`. Clients pin both and
send a random nonce with every request; the relay signs nonce, request and exact response body.
A client then talks only to the relay a conversation was set up with, even if its domain, DNS or
server is taken over.

## Motivation
Anyone can run a relay. Confidentiality and integrity already don't depend on the relay: messages
are MLS, attachments (OIP-0003) are encrypted and hash-checked, replays fail. But a client can't
tell its relay from an impostor at the same URL (hijacked domain or DNS, expired domain re-registered,
a proxy that swaps in its own server). An impostor can then:
- read the traffic pattern a real relay would never have been trusted with (a different operator);
- silently drop messages, serve stale queues, or fake an empty inbox;
- with v0 fallback, answer 404 on `/v1/info` to downgrade a client to destructive v0 reads.

TLS alone ties the connection to *a* certificate for the domain, not to *the* relay chosen when the
chat was made, and doesn't help on plain-HTTP or LAN relays.

### What this does not do
It does not prove which code a relay runs (an operator can run modified software with their own
key), and it does not hide metadata. Only remote attestation could prove the code; see
Security considerations.

## Specification

### Relay key (changes `spec/03-delivery.md`)
- A v1 relay SHOULD have an Ed25519 key pair, kept across restarts.
- `GET /v1/info` adds `"key": <base64url, 32 bytes>` (the public key).

### Signed responses
- A client MAY send `oip-nonce: <base64url of exactly 16 random bytes>` with any v1 request.
- A relay with a key MUST then add `oip-relay-sig: <base64url Ed25519 signature>` to the response,
  over these bytes:
  ```
  "oip-relay-sig-v1\n" || nonce(16) || "\n" || method || "\n" || path || "\n" || status(u16, big-endian) || SHA-256(body)
  ```
  `method` is the HTTP method in upper case. `path` is the request path **relative to the relay's
  base URL**, with its query string exactly as sent (for example
  `/v1/mailbox/abc?after=0&wait=0`). `body` is the exact response body bytes.
- Without `oip-nonce` the relay answers as before (old clients, health checks).

### Pinning (client rules)
- When a conversation is created, a client SHOULD read its own relay's key from `/v1/info` once
  and pin it (trust on first use).
- For a pinned relay, a client MUST send a fresh nonce with every request and MUST reject any
  2xx response whose `oip-relay-sig` is missing or doesn't verify. The client SHOULD treat this as
  "relay unavailable": keep unsent items queued and retry later.
- For a pinned relay a client MUST NOT fall back to v0 (a pinned relay speaks v1 by definition).
- Error responses (4xx/5xx) need not be checked: an impostor could only fake failures, which it can
  do anyway by not answering.

### Invite (changes `spec/01-invitation.md`)
Optional param `rk`: base64url (no padding), 32 bytes, the inviter's relay key.
```
oip://invite?v=0&r=…&m=…&s=…&k=…&e=…&rk=<relay key>
```
Parsers that don't know `rk` ignore it (the reference parser already does). A joiner that finds
`rk` MUST pin it for the inviter's relay. A malformed `rk` (not 32 bytes) MUST reject the invite.

### Joiner's relay key (changes `spec/04-capabilities.md`)
`oip.caps` gains an optional field `relay_key` (same encoding): the sender's own relay key.
```json
{"type": "oip.caps", "caps": ["text/plain"], "relay_key": "6kpsY-KcUgq-9VB7Ey7F-ZVHdq6-vnuSQh7qaRRG0iw"}
```
It is end-to-end encrypted and authenticated by MLS, so the relay can't alter it. The receiver
pins it for the peer's relay if it has no pin yet. If a pin from the invite exists and differs, the
invite's pin wins (it came out of band) and the client SHOULD warn.

The Welcome and anything sent before the joiner's `oip.caps` arrives go to the joiner's relay
unpinned. They are MLS ciphertext, so the exposure is availability only.

### Key rotation
A relay replaces its key by having the old key vouch for the new one.
- A rotation link is `{"from": <old key>, "to": <new key>, "sig": <base64url Ed25519 by the old key>}`
  over these bytes:
  ```
  "oip-relay-rotate-v1\n" || old public key(32) || new public key(32)
  ```
- `GET /v1/info` adds `"rotations": [link, …]`, oldest first. A relay MUST keep every link it has
  ever published, because a client may have been offline through several rotations.
- When a pinned relay's signature check fails, a client MAY follow the rotation chain:
  1. Send `GET /v1/info` with a fresh `oip-nonce`.
  2. Verify that response's `oip-relay-sig` with the `key` it announces. This proves the server
     holds the new secret key, not just a copied chain.
  3. Starting from the pinned key, repeatedly find the link whose `from` is the current key, and
     verify its `sig` with that key, until reaching `key`.
  4. If every step verifies, the client MUST replace the pin with `key` (and persist it), then retry
     the request once. Otherwise the pin stays and the relay is treated as unavailable.
- Clients SHOULD cap the chain length they follow (the reference uses 32).

## Backwards compatibility
- Old clients don't send `oip-nonce`, so relays answer unsigned, as today.
- New clients with old relays (no `key` in `/v1/info`) don't pin, and behave as today.
- Old parsers ignore `rk` and old receivers ignore `relay_key`.
- Existing conversations have no pins and keep working; they can't be upgraded without re-inviting
  (by design: a pin learned later over the network would itself be unauthenticated).

## Security considerations
- **Trust on first use.** Your own relay's key is read over the network once. Apps SHOULD show a
  short form of it ("6kps-Y-Kc") so it can be compared with the operator's.
- **Rotation proves continuity, not innocence.** Whoever holds a pinned key can rotate it, including a
  thief. Rotation doesn't make a leaked key safe: the operator has to tell users to start new
  conversations (a future revision could add revocation, for example a signed "dead key" statement
  that clients refuse to rotate away from).
- **Key loss without rotation** still breaks every conversation that pinned the key.
- **Copied chains don't help an impostor:** step 2 requires a fresh signature by the new key.
- **Replay.** Each response is bound to the client's fresh nonce and to the exact request path and
  query (including `after=` cursors), so recorded answers can't be replayed.
- **Reverse proxies.** A proxy that rewrites the path breaks signatures. The signed path is the one
  relative to the base URL, so prefix-stripping proxies work if the relay sees `/v1/...`.
- **Cost.** One Ed25519 signature and a SHA-256 of the body per response; the relay must buffer the
  body to sign it (bodies are already bounded by `max_item` / `max_blob`).
- **Proving the code a relay runs** would need remote attestation (a TEE such as AMD SEV-SNP, Intel
  TDX or AWS Nitro signing a measurement of the relay binary). That is out of scope: heavy, tied to
  cloud vendors, and E2EE already makes the relay's code matter only for metadata and availability.
  Reproducible, signed relay builds help operators verify what *they* run.

## Test vectors
`test-vectors/relay-sig.json`: one response signature and one rotation link, from fixed seeds.

## Implementation
The reference implementation is in the Rooms app (relay, client and tests).
Its tests cover:
- a pinned chat over two real relays;
- a server answering at a pinned address with the wrong key, which is refused, including a real
  blob that it holds;
- an old chat and old relays, which keep working;
- a malformed `rk`, which is rejected;
- rotation over real HTTP: a chain of two links is followed and the new pin is kept, while a
  server with a copied chain and the wrong key, or with a forged link, is refused;
- two rotations while both phones were offline, after which both sides re-pin.

## Prior art
- **Signal:** pins the TLS certificate for its own servers and uses SGX/SEV attestation for contact
  discovery.
- **Certificate pinning:** RFC 7469 (HPKP, deprecated: hard to rotate). The same lesson applies to
  key rotation here.
- **Message signatures:** HTTP Message Signatures, RFC 9421. This proposal uses a simpler, fixed
  layout because it only needs one direction and one key.
