# Conformance

How close nectere-server is to the Nexus wire protocol, measured two ways.

## Schema test

`nexus-openapi.json` is the Nexus API contract, copied unchanged from
[nexus-xyz/nexus](https://github.com/nexus-xyz/nexus) at commit
`3b00c4010a2ad58994e9699bd9c0856e5827fb8c` (`crates/nexus-client/contract/openapi.json`, API 0.45.0),
under the MIT license in `LICENSE-NEXUS-MIT`.

`server/tests/schema.rs` runs a scripted session against nectere-server and checks every response
against this contract: the status code must be one the contract lists, and the body must match its
schema. It also probes every operation in the contract and reports how many nectere implements.
The probe is a scoreboard, not a pass/fail check.

```sh
cargo test -p nectere-server --test schema -- --nocapture
```

To update the contract, copy the file from a newer commit, update the commit above, and fix what
the test then reports.

## Session-sync acceptance test

`.github/workflows/conformance.yml` builds the `nexus` CLI's own two-device acceptance test
(`apps/cli/tests/session_sync_e2e.rs`) from source at the same commit and runs it with
nectere-server as the gateway. It pairs the CLI by code, syncs a `nexus claude` session, and checks
that a second device decrypts every event, and that the server held only ciphertext. It passes
in about a third of runs. In the others, the CLI's resumed session never reads its stand-in
`claude`'s new transcript lines, so it uploads only one event; the server log shows the upload
ranges. Until that race is understood, the job reports instead of failing.
