# OIP-0009: Group chats

- **Author(s):** @driucorado
- **Status:** Draft
- **Created:** 2026-12-25
- **Depends on:** OIP-0001 (acked delivery). Uses OIP-0005 (post tokens, draft #7) when present.

## Summary
An OIP conversation is already an MLS group; v0 just stops at two members. This proposal lets the
group grow to at most **16 members**:
- One member, the group's **creator**, adds and removes people.
- Everyone sends by **fan-out**: one post of the same ciphertext to each other member's mailbox.
- A **roster** message, sent by the creator inside MLS, tells members where everyone's mailbox is.

No relay changes are needed.

## Motivation
People want to plan things together: families, trips, small teams. MLS ([RFC 9420]) was designed
for groups, so the encryption is not the hard part. The open questions are:
- who may change membership;
- how a message reaches several mailboxes, possibly on different relays;
- what to do when messages cross a membership change.

This proposal answers each with the smallest rule that is safe.

## Specification

### Roles
- The member who created the MLS group is the **creator**. For a joiner, the creator is the
  member whose key matches the invite's `k`. The joiner already checks this match (spec/02),
  and only the creator issues invites (below).
- **Only the creator sends MLS commits.** Receivers MUST refuse, *before applying it*, a commit
  whose sender is not the creator.
  - Why: if two members commit in the same epoch, the group forks into two states that can't read
    each other. MLS leaves resolving that to a delivery service, and OIP has none. With one
    committer, forks cannot happen.
  - Several admins are future work: for example, the creator applies changes that admins propose.
- A two-member conversation made under v0 is a group of two. Either member may keep using it as
  before. Nobody else is ever in it, so no rule above is ever exercised.

### Adding someone
1. **The invite.** The creator makes a single-use invite on the existing group. It is the same
   `oip://invite` as spec/01, with the creator's mailbox and key. If the creator's mailbox is
   guarded (OIP-0005), the creator:
   - generates a fresh one-time post token;
   - adds its hash to the guard;
   - puts the token in the link as `t=` (base64url).

   The joiner presents that token with the join request. The creator SHOULD drop the token from
   the guard once the join is accepted or the invite expires.
2. **The join.** It proceeds as in spec/02. The creator then adds the joiner's KeyPackage with an
   MLS commit, and:
   - posts the **Welcome** to the joiner's reply mailbox;
   - posts the **commit** to every other member's mailbox;
   - sends an `oip.roster` (below) to the whole group, the joiner included.
3. **Introductions.** On the roster, every member posts its `oip.caps` (spec/04) to the
   newcomer, and the newcomer posts its own to everyone. So each pair learns the other's caps,
   card and relay key.

### The roster
An application payload, sent only by the creator, after every membership change:
```json
{"type": "oip.roster",
 "members": [{"k": "<base64url SHA-256 of the signature key>",
              "relay": "https://relay.example", "mailbox": "<id>",
              "token": "<post token, optional>", "relay_key": "<base64url, optional>"}]}
```
- **Accept it only from the creator,** as identified by MLS (the sender's leaf and credential),
  never by anything inside the payload. A roster from anyone else is ignored and reported.
- **Check it against the group.** Each `k` must be the fingerprint of a current MLS member. Entries
  for anyone else are ignored, and members missing from the roster keep their last known
  mailbox.
- Your own entry is ignored. You already know where you live.

### Delivery: fan-out
- To send, encrypt once and post the same ciphertext to every other member's mailbox, each with
  that member's post token. Each post is an ordinary OIP-0001 post: per-mailbox order, acks and
  retries are unchanged.
- **Who sent a message comes from MLS:** the sender's leaf, checked against the credential MLS
  verified, since leaves are reused after a removal. A payload never names its own sender.
- Counters that detect dropped messages (`n`, OIP-0006) are kept **per sender**.

### Messages crossing a membership change
Each member's mailbox is ordered, but mailboxes are not ordered with respect to each other. So:
- **Older epoch:** a message sent just before a change can arrive after it. Members MUST keep the
  secrets of at least the last **5** epochs (`max_past_epochs`), so it still decrypts.
- **Newer epoch:** a message sent just after a change can arrive before the commit (another
  member got the commit first and wrote right away). The receiver MUST NOT treat it as an
  error. It holds the item and retries after each commit it applies. The reference keeps up to
  100 held items for up to 7 days.
- The reference API returns these cases distinctly: `Party::decrypt_from` gives `App { sender }`,
  `Commit { by, added, removed, removed_me }`, `Later` or `Other`.

### Removing and leaving
- **Removing.** The creator removes a member with a commit and posts it to the remaining members
  *and* the removed one, so the removed member's app learns it was removed (`removed_me`).
- **Leaving.** A member who wants to leave sends `{"type": "oip.leave"}` to the group and stops
  sending. The creator, on receiving it, removes that member as above. The leaver's app SHOULD
  keep the history read-only.
- **The creator leaving** is out of scope for this draft. Until several admins exist, a creator
  who leaves freezes the group's membership.

### Limits
At most 16 members, the creator included. `invite_to_group` and the join both refuse past that.
Larger groups and communities should use one shared mailbox per group ("write once"), which is a
separate proposal.

## Security considerations
- **Forks** are prevented by having one committer, not detected after the fact. A malicious
  member can still send a commit, but every honest member refuses it unapplied.
- **A removed member keeps everything it already received.** Removal protects what comes next
  (MLS forward secrecy for new epochs), not the past.
- **Post tokens are shared.** With OIP-0005, each member hands the same token to the whole group,
  so a removed member still holds valid tokens and can keep *posting* junk. It can't be read, and
  it fails MLS, but it costs queue space. Members SHOULD rotate their token after a removal: send
  a new one in `oip.caps` and update the guard.
- **The roster says where people's mailboxes are, not who they are.** Identity stays with MLS
  (fingerprints, and the group safety number).
- **The safety number covers the whole group** (spec/02: every member's key, sorted). It changes
  whenever membership changes, so apps SHOULD say so. Comparing keys member by member is
  future work.
- **Fan-out shows group size.** Each relay sees how many posts follow each other, and timing can
  link members across relays. This is the same kind of metadata spec/03 already discusses.

## Compatibility
- **Existing two-person chats** are unchanged: same wire format, same handshake.
- **v0 joiners can join a group.** A v0 app that joins via an invite gets the Welcome and can
  read everything. It ignores `oip.roster` (an unknown type; spec/04 says to show unknown types,
  not drop them). So it only talks to the creator's mailbox, and its own messages reach only the
  creator. Apps SHOULD advertise `oip.roster` in `oip.caps`, so a creator can warn when a member
  can't take part fully.
- **Reference API additions** (`reference/oip-core`):
  - `Party::invite_to_group`, `accept_join_group`, `remove_member`, `members`, `decrypt_from`;
  - `MAX_MEMBERS`, `PAST_EPOCHS`;
  - new groups and joins keep `PAST_EPOCHS` of old epoch secrets.

  Nothing existing changes behavior.

## Test plan
Unit tests in `reference/oip-core`:
- three people: create, add, add; everyone reads everyone, with the right sender; group safety
  number;
- removal: the removed member sees `removed_me` and can't open what follows;
- a message from an older epoch still opens; one from a newer epoch is `Later`, then opens after
  the commit;
- a commit from a non-creator is refused before it is applied, and the group goes on;
- the 16-member cap.

[RFC 9420]: https://www.rfc-editor.org/rfc/rfc9420
