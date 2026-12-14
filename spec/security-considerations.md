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

## Known gaps (tracked as issues)
- No relay authentication or quotas. The reference relay is a demo.
- No periodic MLS key updates and no multi-device support.
- No independent audit yet. **Do not use v0 for sensitive communication.**

## References
- MLS architecture and security: https://www.rfc-editor.org/rfc/rfc9750
- Analysis of SecureJoin and Autocrypt flaws (lessons for invite protocols): https://eprint.iacr.org/2024/918
