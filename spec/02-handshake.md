# OIP v0: Bootstrap handshake

The handshake turns an invite into a two-member MLS group ([RFC 9420](https://www.rfc-editor.org/rfc/rfc9420)).

**Ciphersuite:** `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519` (0x0001). Endpoints MUST support it. Negotiating other suites is future work.

```mermaid
sequenceDiagram
    participant A as App1 (inviter)
    participant R as Relay
    participant B as App2 (joiner)
    A->>A: create MLS group, secret, invite
    A-->>B: invite URI (QR / SMS, out-of-band)
    B->>B: parse + check expiry, create KeyPackage, pick reply mailbox
    B->>R: POST /v0/mailbox/{m}  JoinRequest{kp, reply, mac}
    A->>R: GET /v0/mailbox/{m}
    A->>A: verify mac with secret, validate KeyPackage, add_members, burn invite
    A->>R: POST /v0/mailbox/{reply}  MLS Welcome
    B->>R: GET /v0/mailbox/{reply}
    B->>B: join from Welcome, check a member key hashes to k
    A->>R: oip.caps (MLS application message)
    B->>R: oip.caps (MLS application message)
    Note over A,B: both show the safety number for optional verification
```

## JoinRequest
A JSON object ([schema](../schemas/join-request.schema.json)):

```json
{ "kp": "<base64url KeyPackage>", "reply": "<mailbox id>", "mac": "<base64url>" }
```

`mac = HMAC-SHA256(secret, "oip-join-v0" || kp_bytes || utf8(reply))` ([vectors](../test-vectors/join-mac.json)).

## Inviter MUST
1. Reject the request if the invite has expired or was already used.
2. Verify `mac` in constant time.
3. Validate the KeyPackage as RFC 9420 §10 requires.
4. Add the joiner, merge the commit and send the Welcome with the ratchet tree extension to `reply`.
5. Burn the invite.

## Joiner MUST
1. Verify that the group contains a member whose signature public key hashes (SHA-256) to the invite's `k`. Otherwise, abort: this is the MITM protection.
2. Keep any messages that arrive in the same fetch as the Welcome, and process them after joining.

## Safety number
Both sides compute `SHA-256(concat(sort(member signature public keys)))`. They render the first 15 bytes as 5 groups of 5 decimal digits (each 3-byte chunk taken mod 100000). If the numbers match, no key substitution happened, even if the invite channel was compromised.

## After the handshake
Each side sends MLS application messages to the other's mailbox. The inviter's inbox is `m` and the joiner's inbox is `reply`. Payloads are defined in [04-capabilities.md](04-capabilities.md).

## Prior art
- MLS: https://github.com/mlswg/mls-protocol · implementation used: https://github.com/openmls/openmls
- Signal safety numbers: https://github.com/signalapp/libsignal
- MIMI room join flows: https://datatracker.ietf.org/doc/draft-ietf-mimi-protocol/
