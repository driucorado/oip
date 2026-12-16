# OIP-0001: Acknowledged delivery

- **Author(s):** @driucorado
- **Status:** Draft
- **Created:** 2026-12-15

## Summary
Add a `v1` mailbox API where the relay keeps every item until the receiver **acknowledges** it, instead of deleting it on read. It also adds idempotent posting, long-polling and advertised limits. `v0` stays unchanged.

## Motivation
In `v0` a `GET` drains the mailbox. That causes three problems:
- **A crash loses messages.** If the receiving app crashes or is killed after the `GET` and before it saves its state, those messages are gone for good. The sender has no way to know.
- **Retries break.** If a sender crashes after posting and before saving, it can't know whether the post landed. A retry may then deliver a duplicate, or the sender's MLS state falls out of step.
- **Polling is wasteful.** Endpoints poll in a loop, which costs requests and delays delivery.

Mobile apps get killed by the OS all the time, so these are normal events, not edge cases.

## Specification
Changes `spec/03-delivery.md` (new section "v1: acknowledged delivery").

| Method | Path | Body / query | Response |
|---|---|---|---|
| `GET` | `/v1/info` | | `{"versions":["v0","v1"],"max_item":n,"max_items":n,"max_wait":s}` |
| `POST` | `/v1/mailbox/{id}` | raw bytes | `200 {"seq": n}` |
| `GET` | `/v1/mailbox/{id}?after=n&wait=s` | | `200 {"items":[{"seq": n, "data": "<base64>"}]}` |
| `POST` | `/v1/mailbox/{id}/ack` | `{"upto": n}` | `200` |

**Relays MUST:**
1. Keep an item until it is acked or its TTL (chosen by the relay) expires.
2. Give each stored item a `seq` that increases strictly within a mailbox.
3. Store a body that is byte-identical to an item already in the same mailbox **only once**, and answer that POST with the existing `seq`. This makes POST safe to retry.
4. Return only items with `seq > after`, oldest first, and never remove anything on `GET`.
5. Hold a `GET` that has `wait` > 0 and nothing to return until an item arrives or `wait` seconds pass, whichever comes first, capped at `max_wait`.
6. On `ack`, remove every item in that mailbox with `seq <= upto`. Acking is idempotent.
7. Answer `413` when an item exceeds `max_item`, and `429` when the mailbox already holds `max_items`.
8. Share mailboxes between v0 and v1: a v0 `GET` returns all items and removes them.

**Clients SHOULD:**
1. **Save their state before acking.** Fetch → process → save → ack. After a crash, unacked items are simply delivered again.
2. **Save outgoing ciphertext before posting** (an outbox), and post it again after a crash. Rule 3 makes this harmless.
3. Keep the last processed `seq` as a cursor and fetch with `after=cursor`.
4. Fall back to v0 when `/v1/info` answers 404.

```mermaid
sequenceDiagram
    participant S as Sender
    participant R as Relay
    participant Rc as Receiver
    S->>S: encrypt, save to outbox
    S->>R: POST /v1/mailbox/x (bytes)
    R-->>S: {"seq": 7}
    S->>S: drop from outbox, save
    Note over S: crash before saving? The same POST again → {"seq": 7}, stored once
    Rc->>R: GET /v1/mailbox/x?after=6&wait=25
    R-->>Rc: items [7]  (kept on the relay)
    Rc->>Rc: decrypt, apply, cursor = 7, save
    Note over Rc: crash before saving? The next GET returns 7 again
    Rc->>R: POST /v1/mailbox/x/ack {"upto": 7}
    Note over R: item 7 removed
```

## Backwards compatibility
- v0 endpoints are unchanged. A v0 client talking to a v1 relay sees the same behaviour as before.
- A v1 client talking to a v0-only relay gets 404 from `/v1/info` and falls back to v0. It then has no ack, so it keeps the v0 crash window.
- One mailbox can be served to a v0 peer and a v1 peer at the same time.

## Security considerations
- **Dedupe reveals equal ciphertext.** It only tells the relay that two posts are byte-identical. MLS ciphertexts are never identical except on a retry, so this leaks nothing new.
- **Items live longer on the relay** (until ack or TTL instead of the first read). Relays SHOULD pick a TTL of days, not months, and MUST NOT log message bodies.
- **Anyone who knows a mailbox id can ack, and so delete, its items.** In v0 they could drain them, so the capability model is unchanged. Acks make the gap easier to abuse, though, and invite links carry the inviter's mailbox id. [OIP-0002](0002-signed-mailbox-reads.md) closes it.
- **Long-polling holds connections open.** Relays SHOULD cap concurrent waits for each client.

## Test vectors
No new byte formats. Behaviour is covered by the reference relay tests in `reference/oip/src/main.rs`:
- `v1_keeps_until_ack_and_dedupes`
- `v1_long_poll_wakes_on_post`
- `limits_and_v0_compat`

## Prior art
- At-least-once delivery with acknowledgements: MQTT QoS 1, AMQP manual ack, SQS visibility timeouts.
- SimpleX SMP keeps messages until the receiver ACKs them: https://github.com/simplex-chat/simplexmq/blob/stable/protocol/simplex-messaging.md
- Idempotency keys: https://datatracker.ietf.org/doc/draft-ietf-httpapi-idempotency-key-header/
