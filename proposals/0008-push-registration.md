# OIP-0008: Push registration (wake a device when mail arrives)

- **Author(s):** @driucorado
- **Status:** Draft
- **Created:** 2026-12-18
- **Depends on:** OIP-0005 (mailbox owner secret)

## Summary
A mailbox's owner registers a push target with its relay: a platform device token and an opaque
per-conversation tag. When something is posted to the mailbox, the relay asks the platform's push
service (APNs today) to show a generic notification carrying only the tag. The receiving app
fetches and decrypts on the device and may replace the text.

## Motivation
Phones suspend apps, so long-polling (OIP-0001) only works while the app is open. Without push,
messages wait unseen. The relay already knows when a mailbox receives a post, so it is the
natural place to send a wake-up. It must not tell the push service who wrote or what.

## Specification

### Registration (changes `spec/03-delivery.md`)
`PUT /v1/mailbox/{id}/push`
- Header `oip-owner`: the owner secret from OIP-0005. A mailbox that isn't claimed, or a
  different secret, gets `403`. So only the owner can point a mailbox at a device.
- Body `{"device": "<hex>", "sandbox": <bool>, "tag": "<base64url, 1–43 chars>"}` registers or
  replaces the target. `{"device": null}` removes it.
- `200` on success, `400` for malformed input, and `501` if the relay has no push service
  configured. Relays without this proposal answer `404`/`405`. Clients treat `501`, `404` and
  `405` as "unsupported" and retry later.
- `/v1/info` gains `"push": <bool>`.

### Sending
After storing a new (non-duplicate) post in a mailbox with a target, the relay sends one push:
```json
{"aps": {"alert": {"title": "Rooms", "body": "New message"}, "mutable-content": 1, "thread-id": "<tag>"}, "r": "<tag>"}
```
- The push MUST NOT contain the mailbox id, the sender, or any part of the post.
- Relays SHOULD rate-limit pushes per mailbox (the reference relay allows 20 a minute). A
  skipped push loses nothing, because the device fetches everything waiting.
- When the push service says a device is gone (APNs `410`, `BadDeviceToken`, `Unregistered`),
  the relay deletes every registration for it.

### Client rules
1. Register only after the mailbox is claimed (OIP-0005), using a fresh random tag per
   conversation.
2. Never register the same device for conversations meant to be unlinkable (for example
   anonymous ones). One token on several mailboxes lets the relay link them.
3. On receipt, map the tag to the conversation locally, then fetch and decrypt on the device.
   If that fails or takes too long, show the generic text.

## Backwards compatibility
Optional on both sides. Clients without it keep long-polling. Relays without it answer `404`.

## Security considerations
- **Push service metadata:** Apple or Google learns that this relay woke this device, and when.
  It never sees content, the sender or the mailbox id.
- **Linkability at the relay:** registrations reveal which mailboxes belong to one device. See
  client rule 2. A future extension could route through a push proxy that holds the tokens,
  so relays only ever see a per-mailbox handle.
- **Hijacking:** registration needs the owner secret, so an attacker who knows a mailbox id
  can't redirect or silence its notifications.
- **Flooding:** pushes follow posts, which OIP-0005 already limits per token. There is also a
  per-mailbox push limit.

## Implementation
The reference implementation is in Rooms:
- **The relay:** APNs with token auth (ES256 JWT).
- **rooms-core:** registration on sync.
- **The iOS app:** a notification service extension that decrypts.

Its tests cover:
- owner-only registration;
- input validation;
- one push per new post, and none for duplicates or other mailboxes;
- unregistering;
- a relay that can't push, then one that can;
- the app and its extension taking turns on one conversation without losing MLS state.
