# OIP v0: AI agents (outline)

**Status:** Outline. Not implemented. Help wanted.

An AI agent is an ordinary OIP endpoint. It creates and redeems invites and holds an MLS key exactly like a human's app. Three things are agent-specific:

1. **Identity binding.** An agent SHOULD publish its key fingerprint in its A2A Agent Card. Then a human can verify that the invite really came from the agent they meant to reach. See https://github.com/a2aproject/A2A, and draft-chapman-a2a-mls for MLS key binding in A2A: https://datatracker.ietf.org/doc/draft-chapman-a2a-mls/
2. **Disclosure.** An agent's `oip.caps` MUST include `"oip.agent"`, so the peer's UI can show that it is talking to an AI.
3. **Tool calls as payloads.** A capability such as `a2a.task` can carry A2A task objects inside the E2EE channel. The relay then sees nothing.

## Sketch: human talks to an agent
```mermaid
sequenceDiagram
    actor H as Human
    participant HA as Human's app
    participant AG as AI agent
    participant AC as Agent Card (A2A)
    AG->>AC: publish OIP key fingerprint
    AG->>HA: invite (link or QR on a website)
    HA->>AC: fetch Agent Card
    HA->>HA: check card fingerprint = invite k
    HA->>AG: OIP handshake (02)
    AG->>HA: oip.caps ["text/plain", "oip.agent", "a2a.task"]
    HA->>H: show "you are talking to an AI agent"
    HA->>AG: a2a.task (E2EE)
    AG->>HA: task result (E2EE)
```

## Agent to agent
```mermaid
flowchart LR
    A1["Agent A<br/>(vendor 1)"] -- "OIP invite<br/>via API / A2A" --> A2["Agent B<br/>(vendor 2)"]
    A1 -. "MLS E2EE, both ways<br/>a2a.task payloads" .- A2
    R[("any OIP relay")] --- A1
    R --- A2
```

## Related work
- AGNTCY SLIM (MLS transport for A2A): https://github.com/agntcy/slim
- SADP (E2EE for user↔agent): https://datatracker.ietf.org/doc/draft-atakora-sadp-protocol/
- XMTP agents: https://github.com/xmtp/libxmtp
