# OIP v0: Mailbox delivery API

A relay is a store-and-forward service keyed by mailbox id. It never sees plaintext.

| Method | Path | Body | Response |
|---|---|---|---|
| `POST` | `/v0/mailbox/{id}` | raw bytes (a JoinRequest JSON or a TLS-serialized MLS message) | `200` |
| `GET` | `/v0/mailbox/{id}` | none | `200` with a JSON array of base64 (standard alphabet) items, oldest first. The items are **removed** (drain). |

## How mailboxes work
Each side reads from its own inbox and writes to the peer's inbox. The inviter's inbox is `m` from the invite. The joiner's inbox is `reply`, the mailbox it chose in the JoinRequest.

```mermaid
flowchart LR
    A["App1"] -- "POST /v0/mailbox/reply" --> MB2[("mailbox reply<br/>App2 inbox")]
    MB2 -- "GET (drain)" --> B["App2"]
    B -- "POST /v0/mailbox/m" --> MB1[("mailbox m<br/>App1 inbox")]
    MB1 -- "GET (drain)" --> A
```

## Post and drain
```mermaid
sequenceDiagram
    participant S as Sender
    participant R as Relay
    participant Rc as Receiver
    S->>R: POST /v0/mailbox/x  (bytes 1)
    R-->>S: 200
    S->>R: POST /v0/mailbox/x  (bytes 2)
    R-->>S: 200
    Rc->>R: GET /v0/mailbox/x
    R-->>Rc: ["b64(bytes 1)", "b64(bytes 2)"]  oldest first
    Note over R: mailbox x is now empty
    Rc->>R: GET /v0/mailbox/x
    R-->>Rc: []
```

Receivers MUST process **every** item in a response, not only the first. A Welcome and the peer's first messages often arrive together.

## v1: acknowledged delivery
Defined in [OIP-0001](../proposals/0001-acked-delivery.md). In v1 the relay keeps items until the receiver acks them, so a crash between fetching and saving loses nothing. Re-posting the same bytes is safe, and `wait` long-polls instead of looping.

| Method | Path | Body / query | Response |
|---|---|---|---|
| `GET` | `/v1/info` | | `{"versions":["v0","v1"],"max_item":n,"max_items":n,"max_wait":s}` (404 means v0 only) |
| `POST` | `/v1/mailbox/{id}` | raw bytes | `{"seq": n}`. Identical bytes posted again to the same mailbox are stored once and return the same `seq`. `413` if too large, `429` if the mailbox is full. |
| `GET` | `/v1/mailbox/{id}?after=n&wait=s` | | `{"items":[{"seq","data"}]}`: items with `seq > after`, oldest first, **not removed**. Waits up to `wait` seconds for the first item. |
| `POST` | `/v1/mailbox/{id}/ack` | `{"upto": n}` | `200`. Removes items with `seq <= n`. Idempotent. |

Client loop: **fetch → process → save state (with the cursor) → ack**. Outgoing messages: **encrypt → save to outbox → post → drop from outbox**. v0 and v1 share mailboxes.

## Rules
- Mailbox ids are capabilities. Whoever knows one can read it (and, in v1, ack it away), so ids MUST carry at least 128 bits of randomness. Invite links contain the inviter's id. [OIP-0002](../proposals/0002-signed-mailbox-reads.md) (draft) makes reads require a per-mailbox signature.
- Relays SHOULD enforce size limits, quotas, TTLs and rate limits. The reference relay is in-memory with only size and count limits, so it is for demos only.
- Relays MUST serve over HTTPS in production.
- v0 endpoints poll. v1 adds long-polling (`wait`). Push (WebSocket or SSE) is open for a [proposal](../proposals/).

## Groups
Group chats ([OIP-0009](../proposals/0009-groups.md), draft) need no relay changes. The sender posts the
same ciphertext to each member's mailbox ("fan-out"), and each post is an ordinary post as above.

## Relationship to MIMI
MIMI defines provider-to-provider transport over mutually authenticated TLS. An OIP relay is the minimal piece a standalone app needs when it has no federation agreement with anyone. A provider that later joins MIMI federation can map an OIP 1:1 group onto a MIMI room.

- https://datatracker.ietf.org/doc/draft-ietf-mimi-protocol/ · https://github.com/ietf-wg-mimi
- Comparable relay designs: SimpleX SMP servers (https://github.com/simplex-chat/simplexmq), chatmail relays (https://github.com/chatmail/core), XMTP nodes (https://github.com/xmtp/libxmtp)
