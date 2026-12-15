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

## Rules
- Mailbox ids are capabilities. Whoever knows one can read it, so ids MUST carry at least 128 bits of randomness.
- Relays SHOULD enforce size limits, quotas, TTLs and rate limits. The reference relay is in-memory and does none of this, so it is for demos only.
- Relays MUST serve over HTTPS in production.
- Endpoints poll today. Push (WebSocket or SSE) is open for a [proposal](../proposals/).

## Relationship to MIMI
MIMI defines provider-to-provider transport over mutually authenticated TLS. An OIP relay is the minimal piece a standalone app needs when it has no federation agreement with anyone. A provider that later joins MIMI federation can map an OIP 1:1 group onto a MIMI room.

- https://datatracker.ietf.org/doc/draft-ietf-mimi-protocol/ · https://github.com/ietf-wg-mimi
- Comparable relay designs: SimpleX SMP servers (https://github.com/simplex-chat/simplexmq), chatmail relays (https://github.com/chatmail/core), XMTP nodes (https://github.com/xmtp/libxmtp)
