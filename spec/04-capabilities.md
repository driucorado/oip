# OIP v0: Capabilities and payloads

The plaintext of every MLS application message is a UTF-8 JSON object with a `type` field ([schema](../schemas/payload.schema.json), [examples](../test-vectors/payloads.json)).

## Built-in types
| `type` | Fields | Meaning |
|---|---|---|
| `oip.caps` | `caps: [string]`, `app?: string` | Sent first by each side after joining. Lists the payload types it understands. |
| `text/plain` | `body: string` | A text message. Every endpoint MUST support it. |

## The interoperability rule
- An endpoint SHOULD only send types the peer listed in `oip.caps`, except `text/plain`.
- An endpoint MUST NOT crash or silently drop an unknown type. It MUST tell the user that unsupported content arrived.
- If a sender has a richer type (a poll, a payment request, an agent tool call), it SHOULD also send a `text/plain` fallback to peers that do not support that type.

This is how "App1 has a cool feature" still works with App2. App2 either supports it, or its user sees a fallback.

## Negotiation example
App1 supports polls and App2 doesn't. Both stay usable.

```mermaid
sequenceDiagram
    participant A as App1 (text, poll)
    participant B as App2 (text only)
    A->>B: oip.caps ["text/plain", "x-app1.poll"]
    B->>A: oip.caps ["text/plain"]
    Note over A: App2 lacks x-app1.poll
    A->>B: text/plain "Poll: lunch? reply yes/no"
    Note over A,B: fallback instead of a feature App2 can't show
    B->>A: text/plain "yes"
```

## Receiving a payload
```mermaid
flowchart TD
    M["MLS application message"] --> D["decrypt"] --> J{"valid JSON<br/>with type?"}
    J -- no --> U["show: unsupported content"]
    J -- yes --> T{"type"}
    T -- "oip.caps" --> C["remember the peer's capabilities"]
    T -- "text/plain" --> TXT["show the text"]
    T -- "type in my caps" --> F["render the feature"]
    T -- "unknown" --> U
```

## Extension types
- Use a reverse-DNS or `x-` prefix for private types, for example `com.example.poll` or `x-myapp.sticker`.
- Promote a type to the shared registry through a [proposal](../proposals/).

## Future (proposals welcome)
- Align payloads with the MIMI content format: https://datatracker.ietf.org/doc/draft-ietf-mimi-content/
- Files and attachments, reactions, edits and read receipts.
