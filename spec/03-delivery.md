# OIP v0: Mailbox delivery API

A relay is a store-and-forward service keyed by mailbox id. It never sees plaintext.

| Method | Path | Body | Response |
|---|---|---|---|
| `POST` | `/v0/mailbox/{id}` | raw bytes (a JoinRequest JSON or a TLS-serialized MLS message) | `200` |
| `GET` | `/v0/mailbox/{id}` | none | `200` with a JSON array of base64 (standard alphabet) items, oldest first. The items are **removed** (drain). |

## Rules
- Mailbox ids are capabilities. Whoever knows one can read it, so ids MUST carry at least 128 bits of randomness.
- Relays SHOULD enforce size limits, quotas, TTLs and rate limits. The reference relay is in-memory and does none of this, so it is for demos only.
- Relays MUST serve over HTTPS in production.
- Endpoints poll today. Push (WebSocket or SSE) is open for a [proposal](../proposals/).

## Relationship to MIMI
MIMI defines provider-to-provider transport over mutually authenticated TLS. An OIP relay is the minimal piece a standalone app needs when it has no federation agreement with anyone. A provider that later joins MIMI federation can map an OIP 1:1 group onto a MIMI room.

- https://datatracker.ietf.org/doc/draft-ietf-mimi-protocol/ · https://github.com/ietf-wg-mimi
- Comparable relay designs: SimpleX SMP servers (https://github.com/simplex-chat/simplexmq), chatmail relays (https://github.com/chatmail/core), XMTP nodes (https://github.com/xmtp/libxmtp)
