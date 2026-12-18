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

### After joining (changes `spec/04-capabilities.md`)
`oip.caps` gains an optional `card` (the same object). An endpoint MAY send `oip.caps` again
when its card changes. The receiver replaces any card it had (including one from the link) with
the one from `oip.caps`, because that one is authenticated by MLS.

## Backwards compatibility
Unknown params and fields are ignored. Apps that don't show cards behave as before.

## Security considerations
- **Self-asserted.** Anyone can make a card that says "Mom". Apps MUST NOT present a card as
  verified, and SHOULD point to the safety number for that. The card is a label, not a proof.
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

## Possible extension
A photo background: upload it as an OIP-0003 encrypted blob and put its id and key in the card.
It's then readable by whoever has the link, and gone when the blob expires.
