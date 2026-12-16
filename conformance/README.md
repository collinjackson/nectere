# Conformance

How close nectere-server is to the Nexus wire protocol, measured two ways.

## Schema test

`nexus-openapi.json` is the Nexus API contract as Nexus serves it at
<https://api.nexus.inc/v1/openapi.json>, pretty-printed and otherwise unchanged. Nexus kept it in
[nexus-xyz/nexus](https://github.com/nexus-xyz/nexus) (`crates/nexus-client/contract/openapi.json`,
MIT, `LICENSE-NEXUS-MIT`) until 2026-12-10, and now publishes only the served copy, with no history
and an `info.version` (0.45.0) that does not change when operations are added.
[CONTRACT-CHANGES.md](CONTRACT-CHANGES.md) keeps that history: one dated entry per change, with the
sha256 of the served bytes and every core operation added, removed or changed. It starts from the
repository's copies (2026-12-03 and 2026-12-08). `tools/refresh_contract.py` fetches and logs a new
copy, and `.github/workflows/contract-watch.yml` runs it daily and opens a pull request when the
contract changed.

`server/tests/schema.rs` runs a scripted session against nectere-server and checks every response
against this contract: the status code must be one the contract lists, and the body must match its
schema. It also probes every operation in the contract and reports how many nectere implements, overall
and by area, in [COVERAGE.md](COVERAGE.md). The README badge counts the **core** areas listed in
`scope.json`: sign-in, devices, session sync, agent sessions and remote control. The rest of the
contract is Nexus's hosted product (pages, Slack, billing, cloud machines and so on), which nectere
does not aim to implement. The test rewrites `coverage.json` and `COVERAGE.md`; CI fails if the
committed copies are stale.

```sh
cargo test -p nectere-server --test schema -- --nocapture
```

To update the contract, run `tools/refresh_contract.py` (or merge contract-watch's pull request) and
fix what the test then reports.

## Session-sync acceptance test

`.github/workflows/conformance.yml` builds the `nexus` CLI's own two-device acceptance test
(`apps/cli/tests/session_sync_e2e.rs`) from source at the same commit and runs it with
nectere-server as the gateway. It pairs the CLI by code, syncs a `nexus claude` session, and checks
that a second device decrypts every event, and that the server held only ciphertext. The job
fails if it does not pass.

The workflow patches one line of the test. Its stand-in `claude` writes a transcript even for
`claude auth status`, which the CLI runs only when an agent uses the person's own subscription.
That is nectere's only route; Nexus's own run of the test uses its gateway route, so it never
makes the call. With the stray transcript present, the test resumes the wrong conversation about
half the time, because it takes whichever file `read_dir` lists first. The patch makes the stand-in
ignore `auth` calls. Without it the test passed 4 of 10 local runs; with it, 12 of 12.

To run it locally on macOS, set `TMPDIR` to a path without symlinks (for example under
`/private/tmp`): the default `/var/folders/...` is a symlink, and the stand-in and the CLI then
name the transcript's folder differently, so nothing syncs.

## The workbench's Gateway acceptance suite

The same workflow runs `nexus-workbench`'s own acceptance suite
(`crates/nexus-workbench/src/session_sync/gateway_e2e*`) against nectere-server: sync across a
dropped connection and a Gateway restart, recovery with a recovery code, key rotation after a
revocation, keys for a phone paired later, organization keys, computers, and phone control (prompts,
approval answers and stop delivered to the running session). All 12 of these pass. One more test,
`gateway_e2e::team`, is skipped: it needs Nexus UI's session endpoint and multi-person organizations
(teams), which nectere does not have.

