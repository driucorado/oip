# OIP v0: Bootstrap handshake

The handshake turns an invite into a two-member MLS group ([RFC 9420](https://www.rfc-editor.org/rfc/rfc9420)).

> Groups of up to 16, where the creator adds more people to the same MLS group, are proposed in
> [OIP-0009](../proposals/0009-groups.md) (draft). The two-member handshake below is unchanged by it.

**Ciphersuite:** `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519` (0x0001). Endpoints MUST support it. Negotiating other suites is future work.

## The whole handshake
```mermaid
sequenceDiagram
    autonumber
    actor U1 as User 1
    participant A as App1 (inviter)
    participant R as Relay
    participant B as App2 (joiner)
    actor U2 as User 2

    rect rgb(235, 242, 255)
    Note over A: Phase 1: Invite
    A->>A: create 1-member MLS group
    A->>A: generate secret s, set expiry e, k = SHA-256(my signature key)
    A->>U1: show QR / link
    U1-->>U2: share out-of-band (QR scan, SMS, chat...)
    U2->>B: open link / scan QR
    end

    rect rgb(240, 255, 240)
    Note over B: Phase 2: Join request
    B->>B: parse invite, check expiry
    B->>B: create MLS KeyPackage, random reply mailbox (optionally on B's own relay)
    B->>B: mac = HMAC(s, "oip-join-v0" + kp + reply [+ 0x00 + relay])
    B->>R: POST /v0/mailbox/m  JoinRequest {kp, reply, relay?, mac}
    end

    rect rgb(255, 248, 230)
    Note over A: Phase 3: Accept
    A->>R: GET /v0/mailbox/m
    R-->>A: [JoinRequest]
    alt MAC invalid, invite used or expired
        A->>A: reject and keep waiting (invite stays open if unused)
    else valid
        A->>A: validate KeyPackage, add member, merge commit
        A->>A: burn invite (single use)
        A->>R: POST /v0/mailbox/reply  MLS Welcome (on B's relay if given)
    end
    end

    rect rgb(255, 240, 245)
    Note over B: Phase 4: Verify inviter
    B->>R: GET /v0/mailbox/reply
    R-->>B: [Welcome, ...]
    B->>B: join group from Welcome
    alt no member key hashes to k
        B->>U2: abort: possible man-in-the-middle
    else key pin matches
        B->>U2: connected
    end
    end

    rect rgb(245, 240, 255)
    Note over A,B: Phase 5: Negotiate and talk (all MLS-encrypted)
    A->>R: oip.caps to mailbox reply
    B->>R: oip.caps to mailbox m
    R-->>B: App1 caps
    R-->>A: App2 caps
    A->>U1: safety number 96571 50421 ...
    B->>U2: safety number 96571 50421 ...
    U1-->>U2: optional: compare numbers in person or by call
    end
```

## Who proves what to whom
```mermaid
flowchart LR
    subgraph Invite["Invite (out-of-band)"]
        S["secret s"]
        K["fingerprint k"]
    end
    S -- "HMAC on JoinRequest proves<br/>'I hold the invite'" --> AJ["App1 trusts the joiner"]
    K -- "member key hash = k proves<br/>'this group is really App1'" --> BJ["App2 trusts the inviter"]
    SN["safety number"] -- "humans compare:<br/>catches a leaked or swapped invite" --> Both["both trust each other"]
```

## What the relay sees
```mermaid
flowchart LR
    subgraph Sees["Relay sees"]
        direction TB
        v1["mailbox ids (random)"]
        v2["KeyPackage (public key material)"]
        v3["MAC value"]
        v4["Welcome + messages (ciphertext)"]
        v5["timing and sizes"]
    end
    subgraph Never["Relay never sees"]
        direction TB
        n1["invite secret s"]
        n2["message plaintext"]
        n3["MLS private keys"]
    end
    classDef bad fill:#fff3e0,stroke:#e65100,color:#000
    classDef good fill:#e8f5e9,stroke:#2e7d32,color:#000
    class v1,v2,v3,v4,v5 bad
    class n1,n2,n3 good
```

## JoinRequest
A JSON object ([schema](../schemas/join-request.schema.json)):

```json
{ "kp": "<base64url KeyPackage>", "reply": "<mailbox id>", "relay": "<optional joiner relay URL>", "mac": "<base64url>" }
```

- `relay` (optional): base URL of the relay that hosts `reply`. Each app can then receive on its own relay: the joiner posts to the inviter's relay, and the inviter posts to the joiner's. If `relay` is absent, `reply` is on the inviter's relay.
- `mac = HMAC-SHA256(secret, "oip-join-v0" || kp_bytes || utf8(reply))` when `relay` is absent.
- `mac = HMAC-SHA256(secret, "oip-join-v0" || kp_bytes || utf8(reply) || 0x00 || utf8(relay))` when it is present. The MAC covers the relay, so a relay cannot redirect the Welcome elsewhere. Mailbox ids never contain 0x00, so the split is unambiguous.

Test vectors: [join-mac.json](../test-vectors/join-mac.json).

## Each app on its own relay
When the JoinRequest carries `relay`, each app receives only on its own relay and posts to the peer's. Below, App1 receives on Relay A (from the invite) and App2 on Relay B (from `relay`).

```mermaid
sequenceDiagram
    autonumber
    participant A as App1 (inviter)
    participant RA as Relay A
    participant RB as Relay B
    participant B as App2 (joiner)

    rect rgb(235, 242, 255)
    Note over A,B: Handshake
    A-->>B: invite out-of-band: relay A, mailbox m, secret s, fingerprint k
    B->>B: reply mailbox r on Relay B
    B->>B: mac = HMAC(s, "oip-join-v0" + kp + r + 0x00 + "https://relay-b")
    B->>RA: POST /v0/mailbox/m  JoinRequest {kp, reply: r, relay: "https://relay-b", mac}
    A->>RA: GET /v0/mailbox/m
    RA-->>A: [JoinRequest]
    A->>A: verify MAC (covers relay B), add App2, burn invite
    A->>RB: POST /v0/mailbox/r  MLS Welcome
    B->>RB: GET /v0/mailbox/r
    RB-->>B: [Welcome]
    B->>B: join group, check fingerprint k
    end

    rect rgb(245, 240, 255)
    Note over A,B: Conversation (all MLS-encrypted)
    A->>RB: POST r  oip.caps
    B->>RA: POST m  oip.caps
    A->>RB: POST r  "hi from A"
    B->>RB: GET r
    RB-->>B: [caps, "hi from A"]
    B->>RA: POST m  "hi from B"
    A->>RA: GET m
    RA-->>A: [caps, "hi from B"]
    end
```

| | Receives (GET) | Sends to (POST) |
|---|---|---|
| App1 (inviter) | mailbox `m` on Relay A | mailbox `r` on Relay B |
| App2 (joiner) | mailbox `r` on Relay B | mailbox `m` on Relay A |

- Each relay only holds the inbox of its own user, and it only ever sees ciphertext. The JoinRequest is the one exception: it lands on Relay A, and Relay A sees Relay B's URL in it.
- A relay can't redirect the Welcome to a server it controls. Changing `relay` breaks the MAC, and the inviter rejects the request.
- Both relays must be reachable by both apps, because each app posts directly to the peer's relay. The relays never talk to each other.
- Without `relay`, both mailboxes are on Relay A, as in the diagram above.

## Inviter MUST
1. Reject the request if the invite has expired or was already used.
2. Verify `mac` in constant time.
3. Validate the KeyPackage as RFC 9420 §10 requires.
4. Add the joiner, merge the commit and send the Welcome with the ratchet tree extension to `reply`, on `relay` if one was given.
5. Burn the invite.

## Joiner MUST
1. Verify that the group contains a member whose signature public key hashes (SHA-256) to the invite's `k`. Otherwise, abort: this is the MITM protection.
2. Keep any messages that arrive in the same fetch as the Welcome, and process them after joining.

## Safety number
```mermaid
flowchart LR
    KA["App1 signature public key"] --> SORT["sort keys"]
    KB["App2 signature public key"] --> SORT
    SORT --> CAT["concatenate"] --> H["SHA-256"] --> T["first 15 bytes"]
    T --> G["5 chunks of 3 bytes<br/>each mod 100000"] --> OUT["96571 50421 60786 22035 42311"]
```

Both sides compute `SHA-256(concat(sort(member signature public keys)))`. They render the first 15 bytes as 5 groups of 5 decimal digits (each 3-byte chunk taken mod 100000). If the numbers match, no key substitution happened, even if the invite channel was compromised.

## After the handshake
Each side sends MLS application messages to the other's mailbox. The inviter's inbox is `m` on the invite's relay. The joiner's inbox is `reply`, on `relay` if one was given and on the invite's relay otherwise. Payloads are defined in [04-capabilities.md](04-capabilities.md).

## Prior art
- MLS: https://github.com/mlswg/mls-protocol · implementation used: https://github.com/openmls/openmls
- Signal safety numbers: https://github.com/signalapp/libsignal
- MIMI room join flows: https://datatracker.ietf.org/doc/draft-ietf-mimi-protocol/
