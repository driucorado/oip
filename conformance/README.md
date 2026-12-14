# Conformance (v0)

To be listed as **Works with OIP**, an implementation must:

1. **Pass the test vectors** in [`/test-vectors`](../test-vectors/):
   - `invite.json`: parse every valid URI to the expected fields, re-encode it to the same URI, and reject every invalid one.
   - `join-mac.json`: compute the same MAC.
   - `payloads.json` and `join-request.json`: produce objects that validate against [`/schemas`](../schemas/).
2. **Interoperate with the reference implementation** in both directions, using `reference/` as the peer:
   - your app invites and `oip join` redeems the invite;
   - `oip invite` invites and your app redeems the invite.

   Text must flow both ways, both sides must show the same safety number, and an unknown payload type must produce a visible fallback.
3. **Reject attacks:** a reused invite, a wrong MAC, an expired invite, and an inviter key that does not match `k`. The unit tests in `reference/oip-core/src/lib.rs` show each case.

The reference implementation runs step 1 in `cargo test` (`vectors_*` tests) and step 2 in [`examples/two-apps/run.sh`](../examples/two-apps/run.sh).

Help wanted: a standalone, language-neutral conformance runner that drives any implementation through a small CLI contract.
