# OIP v0: Invitation

An invite is a short URI that can be carried over any out-of-band channel: a QR code, SMS, email, chat or NFC.

## Format
```
oip://invite?v=0&r=<relay>&m=<mailbox>&s=<secret>&k=<fingerprint>&e=<expires>
```

| Param | Encoding | Meaning |
|---|---|---|
| `v` | decimal | Protocol version. MUST be `0` for this spec. |
| `r` | base64url (no padding) of a UTF-8 URL | Base URL of the relay that hosts the inviter's mailbox. |
| `m` | opaque string `[A-Za-z0-9_-]` | Inviter's mailbox id. SHOULD be at least 128 random bits. |
| `s` | base64url, 32 bytes | One-time secret. It authenticates the join request ([02](02-handshake.md)). |
| `k` | base64url, 32 bytes | SHA-256 of the inviter's MLS signature public key (the key pin). |
| `e` | decimal Unix seconds | Expiry. Implementations MUST reject expired invites. |

Base64url follows [RFC 4648 §5](https://www.rfc-editor.org/rfc/rfc4648#section-5) without padding. The typical length is about 250 characters, which fits in a QR code or two SMS segments.

## Rules
- A parser MUST reject unknown schemes, unknown `v`, missing parameters, wrong lengths and expired invites.
- Parameter order is not significant. Unknown parameters MUST be ignored, so future minor additions stay compatible.
- An invite is **single use**. After the first valid join, the inviter MUST reject further joins.
- An invite contains a secret, so treat it like a password. Inviters SHOULD use short expiries (the reference implementation uses 10 minutes).

## Test vectors
[`/test-vectors/invite.json`](../test-vectors/invite.json)

## Prior art
- Delta Chat SecureJoin QR invites: https://securejoin.readthedocs.io · https://github.com/chatmail/core
- SimpleX one-time invitation links: https://github.com/simplex-chat/simplexmq
- Matrix QR login: https://github.com/matrix-org/matrix-rust-sdk
