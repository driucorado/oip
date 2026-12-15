# OIP: Open Invite Protocol

**Any two secure messaging apps (or AI agents) can talk end-to-end encrypted after one QR code or link.**

App1 creates an invite. It reaches App2 as a QR code or as a link in an SMS. The two apps, built by different people, set up an [MLS](https://www.rfc-editor.org/rfc/rfc9420) encrypted channel and agree on what features they share. There is no single app you must use and no partnership contract between the apps.

> **Status: v0 draft.** Not audited. Do not use it for sensitive communication yet. Breaking changes are expected.

## Try it (about 30 seconds)
```sh
./examples/two-apps/run.sh
```
The script starts a relay and two separate app processes. App1 prints an invite (QR and link) and App2 redeems it. Both exchange E2EE messages and show the same safety number. Manual version:

```sh
cd reference
cargo run -p oip -- relay                 # terminal 1
cargo run -p oip -- invite --name app1    # terminal 2: prints QR + oip://invite?... link
cargo run -p oip -- join 'oip://invite?...' --name app2   # terminal 3, then type messages
# Each app on its own relay: start a second relay and join with --relay
cargo run -p oip -- relay --listen 127.0.0.1:8788
cargo run -p oip -- join 'oip://invite?...' --name app2 --relay http://127.0.0.1:8788
```

## What's in this repo
| Path | What |
|---|---|
| [`spec/`](spec/00-overview.md) | The standard: invitation, handshake, delivery, capabilities, agents, security |
| [`schemas/`](schemas/) | JSON Schemas for wire objects |
| [`test-vectors/`](test-vectors/) | Vectors every implementation must pass |
| [`reference/`](reference/) | Rust reference implementation (`oip-core` library + `oip` CLI and relay) on [OpenMLS](https://github.com/openmls/openmls) |
| [`examples/two-apps/`](examples/two-apps/run.sh) | End-to-end demo |
| [`conformance/`](conformance/README.md) | How to prove your app is OIP-compatible |
| [`proposals/`](proposals/) | How the standard evolves. Anyone can propose a change. |

## How it works
```mermaid
sequenceDiagram
    participant A as App1 (inviter)
    participant R as Relay (sees only ciphertext)
    participant B as App2 (joiner)
    A-->>B: invite: QR / link / SMS (secret s + key pin k)
    B->>R: JoinRequest (KeyPackage + HMAC with s)
    R->>A: JoinRequest
    A->>R: MLS Welcome
    R->>B: Welcome
    B->>B: check App1's key matches k
    A->>B: oip.caps (E2EE)
    B->>A: oip.caps (E2EE)
    Note over A,B: E2EE chat + same safety number on both screens
```
More diagrams (layers, lifecycle, failure paths, attacks) are in [spec/](spec/00-overview.md).

The invite carries a relay address, a mailbox id, a one-time secret and a **hash of the inviter's key**. The joiner posts an MLS KeyPackage, authenticated with the secret. The inviter adds the joiner to a 2-member MLS group and returns a Welcome. The joiner checks that the inviter's key matches the hash in the invite. A relay therefore cannot read messages or impersonate either side. Each app then announces its capabilities (`oip.caps`), and any content a peer doesn't understand degrades to a visible fallback. Details are in [spec/02-handshake.md](spec/02-handshake.md).

## Why not just use X?
| | What it gives | Why OIP still exists |
|---|---|---|
| [MLS / RFC 9420](https://www.rfc-editor.org/rfc/rfc9420) | Group E2EE crypto | It is crypto only. OIP **uses** MLS. |
| [IETF MIMI](https://datatracker.ietf.org/doc/draft-ietf-mimi-protocol/) | Provider-to-provider interop | It is server-to-server between providers that already federate. OIP is the user-driven invite between *any* two apps, and it is designed to upgrade to MIMI. |
| [EU DMA Art. 7](https://digital-markets-act.ec.europa.eu/developer-portal/messaging-interoperability_en) | Access to WhatsApp and Messenger | It covers gatekeepers only and requires a contract with each one. |
| [Delta Chat SecureJoin](https://securejoin.readthedocs.io) | QR invites, then E2EE | It is OpenPGP over email, not MLS, and has no capability negotiation. |
| [Matrix](https://github.com/matrix-org/matrix-spec) | Open federation | Each app has to join the Matrix ecosystem. |
| [XMTP](https://github.com/xmtp/libxmtp) | MLS between apps and agents | It is tied to the XMTP network and its identity model. |
| [SimpleX](https://github.com/simplex-chat/simplexmq) | Invite-only and private | It is one protocol family, not a cross-app standard. |

## Contributing
Read [CONTRIBUTING.md](CONTRIBUTING.md). The quickest ways to help:
- Implement OIP in another language and make it pass [`test-vectors/`](test-vectors/).
- Write a [proposal](proposals/0000-template.md), for example push delivery, attachments or MIMI content alignment.
- Review [security-considerations.md](spec/security-considerations.md) and try to break the handshake.

Apps that pass conformance are listed under **Works with OIP** below.

### Works with OIP
- `oip` reference CLI (this repo)

## Prior art & related repos
OIP builds on, and learns from, these projects:

| Topic | Repo / spec |
|---|---|
| MLS spec | [RFC 9420](https://www.rfc-editor.org/rfc/rfc9420) · [RFC 9750 (architecture)](https://www.rfc-editor.org/rfc/rfc9750) · [mlswg/mls-protocol](https://github.com/mlswg/mls-protocol) |
| MLS Rust implementation (our dependency) | [openmls/openmls](https://github.com/openmls/openmls) |
| Alternative MLS Rust implementation | [awslabs/mls-rs](https://github.com/awslabs/mls-rs) |
| MIMI (provider interop) | [draft-ietf-mimi-protocol](https://datatracker.ietf.org/doc/draft-ietf-mimi-protocol/) · [ietf-wg-mimi](https://github.com/ietf-wg-mimi) |
| MIMI content format | [draft-ietf-mimi-content](https://datatracker.ietf.org/doc/draft-ietf-mimi-content/) |
| Signal protocol | [signalapp/libsignal](https://github.com/signalapp/libsignal) |
| Delta Chat / chatmail (QR invites) | [chatmail/core](https://github.com/chatmail/core) · [SecureJoin docs](https://securejoin.readthedocs.io) · [Cryptographic Analysis of Delta Chat](https://eprint.iacr.org/2024/918) |
| Matrix | [matrix-org/matrix-spec](https://github.com/matrix-org/matrix-spec) · [matrix-org/matrix-rust-sdk](https://github.com/matrix-org/matrix-rust-sdk) |
| XMTP | [xmtp/libxmtp](https://github.com/xmtp/libxmtp) |
| SimpleX | [simplex-chat/simplexmq](https://github.com/simplex-chat/simplexmq) |
| OpenMLS infrastructure (NGI) | [phnx-im/infra](https://github.com/phnx-im/infra) |
| A2A agent protocol | [a2aproject/A2A](https://github.com/a2aproject/A2A) |
| A2A + MLS draft | [draft-chapman-a2a-mls](https://datatracker.ietf.org/doc/draft-chapman-a2a-mls/) |
| SADP agent E2EE draft | [draft-atakora-sadp-protocol](https://datatracker.ietf.org/doc/draft-atakora-sadp-protocol/) |
| AGNTCY SLIM | [agntcy/slim](https://github.com/agntcy/slim) |
| EU DMA messaging interop | [Commission developer portal](https://digital-markets-act.ec.europa.eu/developer-portal/messaging-interoperability_en) |

Missing one? Open a PR that adds it here.

## License
Code is licensed under [Apache-2.0](LICENSE). The specification text (`spec/`, `proposals/`) is licensed under [CC-BY-4.0](LICENSE-SPEC.md).
