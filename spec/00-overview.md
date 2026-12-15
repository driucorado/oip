# OIP v0: Overview

**Status:** Draft, work in progress. Breaking changes are expected until v1.

## Problem
Every secure messenger is a silo. If you build an app with a new feature, your users can only talk to other users of that app. AI agents have the same problem. Existing work covers parts of this:

- **MLS** ([RFC 9420](https://www.rfc-editor.org/rfc/rfc9420)) standardizes group end-to-end encryption.
- **MIMI** ([draft-ietf-mimi-protocol](https://datatracker.ietf.org/doc/draft-ietf-mimi-protocol/)) connects *providers* that already federate, server to server.
- **DMA Art. 7** ([EU](https://digital-markets-act.ec.europa.eu/developer-portal/messaging-interoperability_en)) forces gatekeepers to open up, but only under bilateral contracts.

None of them standardizes the user-driven step: **"I give you a QR code or link, and our two unrelated apps connect securely, with no prior agreement between the apps."**

## What OIP defines
| Part | Spec | Status |
|---|---|---|
| Invitation URI / QR | [01-invitation.md](01-invitation.md) | v0 implemented |
| Bootstrap handshake | [02-handshake.md](02-handshake.md) | v0 implemented |
| Mailbox delivery API | [03-delivery.md](03-delivery.md) | v0 implemented |
| Capability negotiation | [04-capabilities.md](04-capabilities.md) | v0 minimal |
| AI agent identity | [05-agents.md](05-agents.md) | outline |
| Security considerations | [security-considerations.md](security-considerations.md) | living |

## The big picture
Two apps from different developers connect. The only thing they share is the invite and the OIP standard.

```mermaid
flowchart LR
    subgraph U1["User 1"]
        A["App1<br/>(any developer)"]
    end
    subgraph U2["User 2"]
        B["App2<br/>(another developer)"]
    end
    R[("Relay<br/>mailboxes<br/>sees only ciphertext")]

    A -- "1. invite: QR / link / SMS<br/>(out-of-band)" --> B
    B -- "2. join request" --> R
    R -- "3. fetch" --> A
    A -- "4. Welcome" --> R
    R -- "5. fetch" --> B
    A -. "6. E2EE messages (MLS)<br/>both ways via the relay" .- B
```

## The layers
OIP adds the three middle layers. It reuses MLS for the cryptography and plain HTTPS for transport.

```mermaid
flowchart TB
    L5["App features<br/>text, polls, files, agent tasks"]
    L4["OIP capabilities<br/>oip.caps negotiation + fallback (04)"]
    L3["OIP bootstrap<br/>invite + join + key pin (01, 02)"]
    L2["MLS (RFC 9420)<br/>encryption, forward secrecy, PCS"]
    L1["OIP delivery<br/>HTTP mailbox relay (03)"]
    L5 --> L4 --> L3 --> L2 --> L1
    classDef oip fill:#e8f0ff,stroke:#3367d6,color:#000
    classDef reuse fill:#eee,stroke:#888,color:#000
    class L4,L3,L1 oip
    class L5,L2 reuse
```

## Lifecycle of a connection
```mermaid
stateDiagram-v2
    [*] --> Invited: App1 creates invite
    Invited --> Joining: App2 scans QR or opens link
    Invited --> Expired: expiry time passes
    Joining --> Connected: Welcome received and key pin matches
    Joining --> Aborted: key pin mismatch (MITM)
    Connected --> Negotiated: both sides exchange oip.caps
    Negotiated --> Negotiated: E2EE messages
    Expired --> [*]
    Aborted --> [*]
```

## Design principles
1. **No new cryptography.** OIP is a profile of MLS (RFC 9420): it adds invitation, bootstrap and capabilities on top.
2. **The invite is the trust anchor.** It pins the inviter's key, so a malicious relay cannot man-in-the-middle the connection.
3. **Relays are dumb.** They see opaque blobs and random mailbox ids. Anyone can run one, and an app may run its own.
4. **Upgrade path to MIMI.** Payloads and framing stay close to MIMI, so a provider can graduate to full MIMI federation later.
5. **Humans and agents are equal peers.** The handshake is the same for both.

## Terminology
The key words MUST, SHOULD and MAY are used as described in [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119).

- **Inviter**: the endpoint that creates an invite (App1).
- **Joiner**: the endpoint that redeems it (App2).
- **Relay**: an HTTP mailbox service ([03-delivery.md](03-delivery.md)).
- **Endpoint**: an app instance or agent that holds an MLS signature key.
