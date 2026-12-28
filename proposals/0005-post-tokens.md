# OIP-0005: Post tokens (who may write to a mailbox)

- **Author(s):** @driucorado
- **Status:** Draft
- **Created:** 2026-12-18
- **Depends on:** OIP-0001 (v1 relay API). Complements OIP-0002 (who may *read* a mailbox).

## Summary
A mailbox owner claims the mailbox on its relay with an owner secret and registers the SHA-256 of
post tokens it hands to peers inside MLS. A claimed mailbox accepts posts that carry a registered
token, each token at a rate limit. It accepts tokenless posts only while the owner keeps it
*open*, which is for the join handshake, at a strict rate. The relay marks fetched items that came
with a valid token, so the owner knows when the peer has its token and can close the mailbox.

## Motivation
Posting is open by design (spec/03), so anyone who knows a mailbox id can write to it. Ids
leak: the inviter's mailbox id is in the invite link (`m=`), so it's in every screenshot of a
QR code, and in relay and proxy logs. Today a stranger can:
- fill a mailbox to its item limit, so real messages get `429`;
- make the owner's device download and try to decrypt junk (battery, data);
- keep doing it forever, because IP limits are weak (botnets, CGNAT) and the relay can't tell
  junk from ciphertext.

The owner is the only one who knows who should be able to write. Post tokens let it tell the
relay without revealing *who* the peer is.

## Specification

### Claiming and guarding (changes `spec/03-delivery.md`)
`PUT /v1/mailbox/{id}/guard`
- Header `oip-owner: <base64url secret>`. The client SHOULD use 32 random bytes; relays MUST
  reject secrets shorter than 16 bytes with 400. The relay stores only SHA-256(secret).
- Body: `{"tokens": [<base64url SHA-256 of each token's bytes>, …], "open": <bool>}`, at most
  64 tokens.
- First call on an unclaimed mailbox: claims it. Later calls MUST present the same secret, or get
  `403`. Each call replaces the token set and the `open` flag.
- `200` on success. A relay without this proposal answers `404` or `405`, and clients treat that
  as "unsupported".

### Posting
- `POST /v1/mailbox/{id}` (and v0) MAY carry `oip-token: <base64url token>`.
- **Unclaimed mailbox:** accepted, as in OIP-0001.
- **Claimed mailbox with a matching token** (SHA-256 of the token's bytes is in the set): accepted,
  subject to a per-token rate limit. The reference relay allows 120 a minute; over the limit
  returns `429`.
- **Claimed and `open`, without a matching token:** accepted, subject to a per-mailbox rate limit
  (reference: 10 a minute, `429`).
- **Otherwise:** `403`, and nothing is stored.

### Fetching
Each v1 item gains `"auth": <bool>`: true if it was posted with a valid token.

### Client rules
1. Claim the mailbox **before sharing its id**: for an inviter before showing the invite, for a
   joiner before sending the join request. Claim with `open: true` and one fresh 32-byte token.
2. Send the token to the peer inside MLS: `oip.caps` gains `"post_token": <base64url>`
   (changes `spec/04-capabilities.md`). A later `oip.caps` may replace it.
3. Present the peer's token on every post to the peer's mailbox.
4. When a fetched item has `auth: true`, the peer has the token: set `open: false`.
5. **Blocking or rotating:** replace the token set. An empty set with `open: false` stops all
   posts.
6. If the relay doesn't support guards, carry on as before (and MAY retry later). If the claim
   returns `403`, someone else claimed the id first: tell the user and suggest a new conversation.

## Backwards compatibility
- Old clients never claim, so their mailboxes behave as in OIP-0001.
- Old clients posting to a claimed mailbox work only while it's open. A conversation between an
  old and a new client stays open, because the old client never presents the token.
  It is rate-limited but works.
- Old relays answer `404`/`405` to the guard call and ignore `oip-token`.
- Unknown `post_token` and `auth` fields are ignored (spec/04).

## Security considerations
- **The relay sees tokens** when they're used. A token only opens one mailbox on one relay, and
  that relay could drop or inject anyway.
- **Unlinkability:** the relay learns that a valid token was used, not which peer holds it. With
  one token per conversation and one mailbox per conversation, it learns nothing new. Clients
  SHOULD NOT reuse a token across mailboxes.
- **Squatting:** whoever claims first owns the guard. Rule 1 (claim before sharing) closes this
  for new mailboxes. Mailboxes whose ids leaked before their owners upgraded can be squatted.
  The owner is then told, and the squatter can lock the mailbox, which is availability only.
- **The open window** lets strangers in, rate-limited, until the peer's first tokened post.
  Relays MAY additionally require proof of work for tokenless posts.
- **Reads are still unauthenticated**; that's OIP-0002. A shared owner credential could later
  also gate reads and acks.

## Test vectors
Token `dG9rZW4tZm9yLWJvYg` (bytes `token-for-bob`) is registered as
`aiBn4DtRIutXKrL0LJ9_Pv3rb9BwpX427dvKjM4kSEI` (base64url SHA-256 of the token's bytes).

## Implementation
The reference implementation is in Rooms (relay, client and tests). Its tests cover:
- strangers refused once the mailbox is closed;
- owner-only changes to the guard;
- rate limits per token and while open;
- blocking someone by dropping their token;
- an old relay, then an upgrade;
- a squatted mailbox being reported.

## Prior art
- **Signal sealed sender** delivery tokens (derived from the profile key): the server checks that
  the sender may deliver without learning who it is.
- **Capability URLs and macaroons.**
- **Privacy Pass** (RFC 9576–9578), for unlinkable tokens if per-conversation tokens are ever too
  linkable.
