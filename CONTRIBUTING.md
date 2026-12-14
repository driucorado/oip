# Contributing to OIP

Thanks for helping make messaging apps talk to each other.

## Kinds of contributions
| You want to… | Do this |
|---|---|
| Fix a typo or clarify the spec | Open a PR directly. |
| Change the protocol (new field, new payload type, new transport) | Write a [proposal](proposals/0000-template.md). |
| Implement OIP in another language or app | Pass [`test-vectors/`](test-vectors/) and the [conformance steps](conformance/README.md), then open a PR that adds your app to **Works with OIP** in the README. |
| Report a vulnerability | Follow [SECURITY.md](SECURITY.md). Do **not** open a public issue. |
| Add prior art | Add it to the README table with a link. |

## Reference implementation
```sh
cd reference
cargo test                 # unit + conformance-vector tests
cargo clippy -- -D warnings
../examples/two-apps/run.sh
```
Keep it small. The reference implementation shows the spec. It is not a product. Every behavior in it must be written down in `spec/`.

## Rules for spec changes
- Every normative change needs a test vector, or a test in `reference/`.
- Cite prior art: link the repos and drafts that your change builds on.
- No new cryptography. Use MLS ([RFC 9420](https://www.rfc-editor.org/rfc/rfc9420)) primitives or an established IETF or CFRG construction.

By contributing, you agree to license your work under Apache-2.0 (code) and CC-BY-4.0 (spec text). Please follow the [Code of Conduct](CODE_OF_CONDUCT.md).
