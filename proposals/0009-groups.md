# OIP-0009: Group chats

- **Author(s):** @driucorado
- **Status:** Draft
- **Created:** 2026-12-25
- **Depends on:** OIP-0001 (acked delivery). Uses OIP-0005 (post tokens, draft #7) when present.

## Summary
An OIP conversation is already an MLS group; v0 just stops at two members. This proposal lets the
group grow to at most **16 members**:
- One member at a time, the **applier**, makes every membership change. It starts as the group's
  creator, who can hand the role to an admin.
- **Admins** (named by the applier) ask the applier to add or remove people.
- Everyone sends by **fan-out**: one post of the same ciphertext to each other member's mailbox.
- A **roster** message, sent by the applier inside MLS, tells members where everyone's mailbox is.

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
- **Applier.** The one member who sends MLS commits, that is, who actually adds and removes
  people. At first it is the member who created the group. Receivers MUST NOT apply a commit
  whose sender (per MLS) is not the current applier.
  - Why one: if two members commit in the same epoch, the group forks into two states that can't
    read each other. MLS leaves resolving that to a delivery service, and OIP has none. With one
    committer at a time, forks cannot happen.
  - The reference returns such a commit as `Unauthorized { by }`, unapplied and with its
    decryption state restored, so it can be read again later (see "Hand-over").
- **Admins.** Members the applier names. An admin can't commit. It asks the applier to add or
  remove someone, and the applier's app does it automatically, without a tap. The applier is
  always an admin.
- **Members.** Everyone else: they talk, and they can leave.
- A two-member conversation made under v0 is a group of two. Either member may keep using it as
  before. Nobody else is ever in it, so no rule above is ever exercised.

### `oip.admins`: the admin list and the hand-over
Sent only by the current applier, to the whole group, whenever either changes:
```json
{"type": "oip.admins", "applier": "<k>", "admins": ["<k>", "<k>"]}
```
- Each `k` is a member's fingerprint (base64url SHA-256 of their signature key). `applier` MUST
  be in `admins`. Entries that aren't current members are ignored.
- Accept it only from the current applier, as identified by MLS. From anyone else, ignore it and
  report it.
- **Hand-over:** an `oip.admins` with a different `applier` passes the role on. The old applier
  MUST NOT commit after sending it. Members switch their committer when they process it.
  - Each sender's posts reach a mailbox in order, so any commit the old applier made arrives
    before its hand-over.
  - But the *new* applier's first commit can arrive before the old applier's hand-over (they come
    from two senders). A receiver that gets an `Unauthorized` commit from a current admin SHOULD
    hold it (with the held items below) and retry after each `oip.admins` it applies. It drops
    it after 7 days, or if the sender stops being an admin.
- **The applier leaving** MUST hand over first. Apps SHOULD prompt for it: "Who should manage
  the group?"

### `oip.request`: an admin asks the applier
Sent by an admin to the applier only (one post, to the applier's mailbox):
```json
{"type": "oip.request", "op": "remove", "k": "<fingerprint>"}
{"type": "oip.request", "op": "invite", "secret": "<base64url 32 bytes>", "expires": 1767225600,
 "token": "<post token, optional>"}
```
- The applier acts only if the sender (per MLS) is a current admin. Otherwise it ignores the
  request and reports it.
- `remove`: the applier removes `k` exactly as if it had chosen to (below). An admin can't remove
  the applier; that takes a hand-over first.
- `invite`: the admin has made an invite (below) and hands over what the applier needs to accept
  it: the join secret, the expiry, and the one-time post token for the applier's guarded
  mailbox.
- Apps SHOULD show the request right away on the admin's side as pending, e.g. "Removing Ben:
  waiting for Ana's phone". Once the commit arrives, the change is real.

### Adding someone
1. **The invite.** The applier or an admin makes a single-use invite on the existing group. It
   is the same `oip://invite` as spec/01, with two specifics:
   - `r`/`m` are always the *applier's* relay and mailbox, since only the applier can accept the
     join;
   - `k` is the fingerprint of whoever made it. The joiner checks that this key is in the group
     it joins (spec/02), and any member's key passes that check.

   If the applier's mailbox is guarded (OIP-0005), a one-time post token goes in the link as `t=`
   (base64url), and its hash goes into the applier's guard. An admin generates the secret and the
   token itself and sends both to the applier in an `oip.request` (`op: invite`). The applier
   SHOULD drop the token from the guard once the join is accepted or the invite expires. Several
   invites can be open at once (the reference keeps up to 32).
2. **The join.** It proceeds as in spec/02. The applier then adds the joiner's KeyPackage with an
   MLS commit, and:
   - posts the **Welcome** to the joiner's reply mailbox;
   - posts the **commit** to every other member's mailbox;
   - sends an `oip.roster` (below) to the whole group, the joiner included.
3. **Introductions.** On the roster, every member posts its `oip.caps` (spec/04) to the
   newcomer, and the newcomer posts its own to everyone. So each pair learns the other's caps,
   card and relay key.

### The roster
An application payload, sent only by the applier, after every membership change:
```json
{"type": "oip.roster",
 "members": [{"k": "<base64url SHA-256 of the signature key>",
              "relay": "https://relay.example", "mailbox": "<id>",
              "token": "<post token, optional>", "relay_key": "<base64url, optional>"}]}
```
- **Accept it only from the current applier,** as identified by MLS (the sender's leaf and credential),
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
- **Removing.** The applier removes a member with a commit, on its own or on an admin's
  `oip.request`. It posts the commit to the remaining members *and* the removed one, so the
  removed member's app learns it was removed (`removed_me`). An admin who is removed also stops
  being one: the applier sends a new `oip.admins`.
- **Leaving.** A member who wants to leave sends `{"type": "oip.leave"}` to the group and stops
  sending. The applier, on receiving it, removes that member as above. The leaver's app SHOULD
  keep the history read-only.
- **The applier leaving:** hand over first (above).

### Limits
At most 16 members, the applier included. `invite_to_group` and the join both refuse past that.
Larger groups and communities should use one shared mailbox per group ("write once"), which is a
separate proposal.

## Known shortcomings of one applier
All membership changes go through one phone. This keeps groups from forking, at these costs:
- **Changes wait for the applier's phone.** An admin's add or remove only takes effect when the
  applier's app receives and applies it.
  - App closed: a push notification can wake it, so usually seconds.
  - Phone off, offline, or with notifications disabled: until it's back, possibly hours.
- **Urgent removals wait too.** A member who is harassing the group keeps reading and posting
  until the applier's phone applies the removal. Apps SHOULD hide that member locally as soon as an
  admin's removal request exists. That is cosmetic, and they are still a member cryptographically.
- **New joiners wait** for the applier. "Waiting for the group to let you in…" instead of
  joining instantly when an admin shows a QR.
- **A lost applier freezes membership.** If the applier's phone is gone (lost, app deleted, never
  handed over), nobody can add or remove people again. Messages keep working. The way out is a
  new group. An automatic "next admin takes over after N days of silence" rule is deliberately
  *not* allowed: two admins could take over at once and fork the group.

These are acceptable for the small groups this proposal targets (at most 16: friends, family, a
trip). They are not acceptable for large communities that need fast moderation around the clock.

## Future work
- **Any admin commits directly,** with fork resolution: on two commits for the same epoch,
  everyone keeps the one from the admin with the lower fingerprint, rolls back the other
  (snapshot and restore, as `decrypt_from` already does for `Unauthorized`), and the losing admin
  redoes its change. Messages sent in the losing epoch are re-sent.
- **Safe takeover of a lost applier,** for example agreement by a majority of admins before a new
  applier may commit.
- **A shared group mailbox ("write once")** for communities, replacing fan-out.
- **Rotating post tokens** after a removal (see below).

## Security considerations
- **Forks** are prevented by having one committer at a time, not detected after the fact. A
  malicious member or admin can still send a commit, but every honest member refuses it
  unapplied.
- **Admins are trusted to ask, not to act.** A rogue admin can ask for removals, which the
  applier's app applies automatically. The applier can take admin rights away with
  `oip.admins`. Apps SHOULD show who asked for each change ("Ben was removed by Carol").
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
  not drop them). So it only talks to the mailbox in its invite (the applier's), and its own messages reach only the
  applier. Apps SHOULD advertise `oip.roster` in `oip.caps`, so the applier can warn when a member
  can't take part fully.
- **Reference API additions** (`reference/oip-core`):
  - `Party::invite_to_group`, `invite_for_applier` (an admin's invite), `add_group_invite` (the
    applier registers it), `accept_join_group`, `remove_member`, `members`, `decrypt_from`;
  - `Decrypted::Unauthorized` (a commit from someone other than the applier: not applied, and
    readable again after a hand-over);
  - `MAX_MEMBERS`, `PAST_EPOCHS`, `MAX_GROUP_INVITES`;
  - new groups and joins keep `PAST_EPOCHS` of old epoch secrets.

  Nothing existing changes behavior.

## Test plan
Unit tests in `reference/oip-core`:
- three people: create, add, add; everyone reads everyone, with the right sender; group safety
  number;
- removal: the removed member sees `removed_me` and can't open what follows;
- a message from an older epoch still opens; one from a newer epoch is `Later`, then opens after
  the commit;
- a commit from someone other than the applier comes back `Unauthorized`, unapplied, and the
  group goes on;
- an admin's invite: the applier accepts it; several invites are open at once; a stray invite
  opens nothing; open invites survive a restart;
- after a hand-over, the new applier's commit that arrives early is held, then applied once the
  hand-over is in;
- the 16-member cap.

[RFC 9420]: https://www.rfc-editor.org/rfc/rfc9420
