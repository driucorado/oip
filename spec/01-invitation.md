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

## Anatomy of an invite
```mermaid
flowchart LR
    URI["oip://invite?..."]
    URI --> V["v = 0<br/>version"]
    URI --> R["r = relay URL<br/>where to send the join"]
    URI --> M["m = mailbox id<br/>inviter's inbox"]
    URI --> S["s = one-time secret<br/>proves you hold the invite"]
    URI --> K["k = key fingerprint<br/>pins the inviter (anti-MITM)"]
    URI --> E["e = expiry<br/>Unix seconds"]
    classDef secret fill:#ffe8e8,stroke:#d33,color:#000
    classDef pin fill:#e8ffe8,stroke:#3a3,color:#000
    class S secret
    class K pin
```

Only `s` is secret. The relay never sees it, because it travels only inside the invite. `k` is public, but it lets the joiner detect anyone who impersonates the inviter.

## Invite lifecycle (inviter side)
```mermaid
stateDiagram-v2
    [*] --> Open: create_invite (new MLS group, random secret)
    Open --> Open: join request with bad MAC (rejected, invite stays open)
    Open --> Used: first valid join (invite burned)
    Open --> Expired: now > e
    Used --> [*]
    Expired --> [*]
```

## Parsing (joiner side)
```mermaid
flowchart TD
    A["Receive text (QR scan / link tap)"] --> B{"starts with<br/>oip://invite?"}
    B -- no --> X["reject: not an invite"]
    B -- yes --> C{"v = 0?"}
    C -- no --> X2["reject: unsupported version"]
    C -- yes --> D{"r, m, s, k, e present<br/>and s, k are 32 bytes?"}
    D -- no --> X3["reject: malformed"]
    D -- yes --> F{"e > now?"}
    F -- no --> X4["reject: expired"]
    F -- yes --> OK["valid invite → start handshake"]
```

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
