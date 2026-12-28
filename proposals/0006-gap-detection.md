# OIP-0006: Gap detection (notice dropped messages)

- **Author(s):** @driucorado
- **Status:** Draft
- **Created:** 2026-12-18

## Summary
Every application message carries `n`, a per-sender counter starting at 1. It is inside the
MLS-encrypted payload, so relays can't change it. A receiver that sees `n` jump knows that
messages were dropped on the way, and tells the user.

## Motivation
Relays can drop messages, and nothing tells either side. MLS protects content and rejects
replays, but a dropped message simply never arrives. In 1:1 chats with two relays, either relay
(or anything in between) can silently drop a message. A counter turns that into something the
user sees.

MLS has its own per-sender generation counter. But it isn't exposed by every library, and it
resets per epoch. An app-level counter is simple and portable, and is independent of MLS
internals.

## Specification (changes `spec/04-capabilities.md`, payload envelope)
- Every JSON payload an endpoint encrypts MAY carry `"n": <u64>`. If present, it MUST be
  1 for the endpoint's first message in the conversation and grow by 1 for each message after.
  This includes control messages such as `oip.caps`.
- The receiver keeps `received`, the highest `n` seen so far. For a message with `n`:
  - `n > received + 1`: `n - received - 1` messages are missing. The client SHOULD show this
    where it happened, for example "2 messages from Alice never arrived".
  - Then `received = max(received, n)`.
  - `n <= received`: a late or reordered message. Show it; don't report a gap.
- **Upgrades:** a receiver that only starts counting in the middle of a conversation MUST
  start from the first numbered message it sees, without reporting a gap before it. Only
  conversations that numbered from their start report gaps from 1.

## Backwards compatibility
Messages without `n` are handled as before, and receivers that don't know `n` ignore it.

## Security considerations
- **Detects drops in the middle, not at the end.** If a relay drops everything from some point
  on, the receiver sees silence, not a gap. Delivery receipts, a later proposal, would cover that.
- **Can't be forged by relays:** `n` is inside MLS. A peer could skip numbers on purpose, which
  only produces a warning on the other side.
- **Leaks nothing new to relays:** they only see ciphertext.
- **Sender-side resets:** an endpoint that restores an old backup may reuse numbers. Receivers then
  see `n <= received`, which is treated as late and isn't reported.

## Implementation
The reference implementation is in Rooms (`rooms-core`). Tests cover a message dropped by the
relay (reported once, in place) and an upgraded conversation (no false alarm).
