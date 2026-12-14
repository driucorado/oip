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
