# OIP v0: Security considerations

| Threat | Mitigation in v0 |
|---|---|
| Relay reads messages | All messages after the Welcome are MLS-encrypted. The relay sees only ciphertext. |
| Relay substitutes the inviter (MITM) | The invite pins the inviter's key hash (`k`). The joiner aborts on mismatch. |
| Relay or a stranger joins in place of the intended joiner | The join request needs an HMAC under the invite's secret. The relay never sees that secret. |
| Invite replay | Invites are single use and expire. |
| Compromised invite channel (for example, an SMS that was read by someone else) | Whoever gets the invite first can join. Users who need assurance SHOULD compare safety numbers. |
| Mailbox id guessing | Ids carry 128 random bits. |
| Key compromise | MLS gives forward secrecy and post-compromise security. v0 does **not yet** do periodic self-updates. |
| Metadata | The relay learns timing, sizes and mailbox pairs. v0 has no metadata protection. Compare SimpleX and Signal sealed sender. |

## Attack: a malicious relay tries a man-in-the-middle
```mermaid
sequenceDiagram
    participant A as App1
    participant M as Malicious relay
    participant B as App2
    A-->>B: invite (k = hash of App1's key), out-of-band
    B->>M: JoinRequest (MAC under s)
    Note over M: M doesn't know s, so it can't forge a JoinRequest to App1
    M->>B: Welcome from M's own group
    B->>B: no member key hashes to k
    B->>B: abort: MITM detected
```

## Attack: someone intercepts the invite
```mermaid
sequenceDiagram
    participant A as App1
    participant E as Eve (read the SMS)
    participant B as App2
    E->>A: joins first with a valid MAC
    A->>A: invite burned, connected to Eve
    B->>A: joins later
    A->>B: rejected (invite used)
    Note over A,B: User 2 says "it failed" and User 1 sees an unexpected peer.<br/>Comparing safety numbers exposes Eve.
```

## Known gaps (tracked as issues)
- No relay authentication or quotas. The reference relay is a demo.
- No periodic MLS key updates and no multi-device support.
- No independent audit yet. **Do not use v0 for sensitive communication.**

## References
- MLS architecture and security: https://www.rfc-editor.org/rfc/rfc9750
- Analysis of SecureJoin and Autocrypt flaws (lessons for invite protocols): https://eprint.iacr.org/2024/918
