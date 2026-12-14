# OIP v0: AI agents (outline)

**Status:** Outline. Not implemented. Help wanted.

An AI agent is an ordinary OIP endpoint. It creates and redeems invites and holds an MLS key exactly like a human's app. Three things are agent-specific:

1. **Identity binding.** An agent SHOULD publish its key fingerprint in its A2A Agent Card. Then a human can verify that the invite really came from the agent they meant to reach. See https://github.com/a2aproject/A2A, and draft-chapman-a2a-mls for MLS key binding in A2A: https://datatracker.ietf.org/doc/draft-chapman-a2a-mls/
2. **Disclosure.** An agent's `oip.caps` MUST include `"oip.agent"`, so the peer's UI can show that it is talking to an AI.
3. **Tool calls as payloads.** A capability such as `a2a.task` can carry A2A task objects inside the E2EE channel. The relay then sees nothing.

## Related work
- AGNTCY SLIM (MLS transport for A2A): https://github.com/agntcy/slim
- SADP (E2EE for user↔agent): https://datatracker.ietf.org/doc/draft-atakora-sadp-protocol/
- XMTP agents: https://github.com/xmtp/libxmtp
