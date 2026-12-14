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

## Extension types
- Use a reverse-DNS or `x-` prefix for private types, for example `com.example.poll` or `x-myapp.sticker`.
- Promote a type to the shared registry through a [proposal](../proposals/).

## Future (proposals welcome)
- Align payloads with the MIMI content format: https://datatracker.ietf.org/doc/draft-ietf-mimi-content/
- Files and attachments, reactions, edits and read receipts.
