# OIP-0007: Invite cards (who is inviting you)

- **Author(s):** @driucorado
- **Status:** Draft
- **Created:** 2026-12-18

## Summary
An invite may carry a small, self-described card: name, emoji, color and a short line. The joiner's
app shows it before joining, so people know which invite is which and who claims to have sent it.
After the handshake, both sides send their card inside MLS (`oip.caps`), so each side can label
the conversation with the peer's own name.

## Motivation
Today an invite link says nothing about who sent it. That's awkward when several invites arrive,
and risky, because people join links they can't place. A card answers "who is this from?" in
one glance, before any keys are exchanged.

## Specification

### Card
A JSON object with short keys, to keep links small:
```json
{"n": "Ana", "e": "🌻", "c": "#f4a261", "l": "plants, bikes, bad puns"}
```
| Key | Meaning | Limit (after cleaning) |
|---|---|---|
| `n` | Name. Required: a card without a name is ignored. | 24 characters |
| `e` | Emoji (optional) | 8 characters |
| `c` | Color, `#rrggbb` (optional; anything else is dropped) | |
| `l` | One line about the person (optional) | 60 characters |

Before showing a card, receivers MUST:
- remove control characters and bidirectional overrides (U+200E, U+200F, U+202A–U+202E,
  U+2066–U+2069), while keeping U+200D for joined emoji;
- trim each field to its limit;
- drop an invalid color.

### In the invite (changes `spec/01-invitation.md`)
Optional param `c`: base64url (no padding) of the card's JSON.
```
oip://invite?v=0&r=…&m=…&s=…&k=…&e=…&c=eyJuIjoiQW5hIiwiZSI6IvCfjLsifQ
```
Parsers that don't know `c` ignore it. An unreadable `c` MUST NOT make the invite fail: the card
is simply absent.

### Signature (params `pk`, `cs`)
Without a signature, anyone who handles the link on its way can change the card ("Ana" becomes
"Bank support") and leave everything else alone. The joiner would then really connect to Ana,
but see a fake name until Ana's own card arrives inside MLS.

To stop that, the inviter signs the card with the same key the invite already pins:
- `k` is the SHA-256 of that key;
- spec/02 checks on join that the group really contains it.

The link carries two more params:
- `pk`: the inviter's Ed25519 signature public key (32 bytes, base64url);
- `cs`: Ed25519(sk, bytes) (64 bytes, base64url), where the signed bytes are
  ```
  "oip-card-v0\n" r "\n" m "\n" k "\n" e "\n" c
  ```
  and each field is taken exactly as it appears in the link. So nothing is re-encoded, and the
  card can't be moved to another invite, or to a copy with a different expiry.

The joiner checks, in order:
1. `SHA-256(pk) == k`;
2. `cs` verifies over the bytes above with `pk`.

The result is one of three states:
| State | When | Show |
|---|---|---|
| signed | both checks pass | the card, e.g. with "signed by the inviter" |
| unsigned | no `pk`/`cs` (older apps) | the card, self-asserted as before |
| invalid | `pk`/`cs` present but a check fails | no card; e.g. "This invite's card was changed. Ask the sender for a new link." |

An invalid card MUST NOT block joining: the handshake's own check of `k` still protects the keys.
The two params add about 130 characters, and the QR still fits. Test vector:
`test-vectors/invite-card-sig.json`.

### After joining (changes `spec/04-capabilities.md`)
`oip.caps` gains an optional `card` (the same object). An endpoint MAY send `oip.caps` again
when its card changes. The receiver replaces any card it had (including one from the link) with
the one from `oip.caps`, because that one is authenticated by MLS.

## Backwards compatibility
Unknown params and fields are ignored. Apps that don't show cards behave as before.

## Security considerations
- **Self-asserted.** Anyone can make a card that says "Mom". A signature proves who *made* the
  card (the key you are about to talk to), not that the name is true. Apps MUST NOT present a
  card as a verified identity, and SHOULD point to the safety number for that. The card is a
  label, not a proof.
- **What the signature stops, and what it doesn't.** It stops editing the card in transit, and
  moving a card to another invite. It does not stop someone who controls the link from
  replacing *all* of it: their own key, mailbox and signed card. That is the invite-channel limit
  spec/02 already describes, and only comparing safety numbers catches it.
- **`pk` is public in the link.** It reveals nothing new: `k` is its hash, and the Welcome
  reveals the key itself to the joiner anyway.
- **Public within the link.** Whoever sees the link or QR sees the card. Apps SHOULD say so where
  the card is edited, and MUST NOT add a card to conversations the user started as anonymous.
- **Relays never see it**: links travel out of band, and `oip.caps` is encrypted.
- **Display spoofing:** the cleaning rules above (bidi overrides, control characters, length) stop
  names that render as something else or overflow the UI.
- **Size:** a full card adds about 150 characters to the link, which still fits a QR code easily.

## Implementation
The reference implementation is in Rooms (`rooms-core` and the iOS app). Tests cover:
- a card read from the link before joining;
- cards swapped inside MLS;
- a card update reaching the peer;
- hostile cards (overlong fields, a direction override, control characters, a bad color), which
  are cleaned;
- an unreadable `c`, which doesn't break joining.

`reference/oip-core` signs and checks cards (`Party::sign_card`, `verify_card`). Its tests cover:
- a signed card that verifies, including after a link round trip and a restart;
- each of these failing: an edited card, a different mailbox or expiry, a garbled or malformed
  signature, and a key whose hash isn't `k`;
- the test vector, whose signature was computed independently with OpenSSL.

## Possible extension
A photo background: upload it as an OIP-0003 encrypted blob and put its id and key in the card.
It's then readable by whoever has the link, and gone when the blob expires.
