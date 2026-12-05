# End-to-end tests

The nectere web app in a real browser (Playwright, Chromium).

- `tests/local.spec.ts`: against a local server, with `examples/fake_runner` playing a computer that
  runs a session. Signs in, pairs, invites, approves the computer, reads its session, answers an
  approval, sends a message and stops the turn. CI runs it on every change to the app or server.
- `tests/computer.spec.ts`: against a local server, with the real `nexus` CLI (`NEXUS_BIN`, built
  from the nexus repo) as the computer and `tests/stand-in-claude.mjs` as its agent. Pairs the CLI,
  connects the browser to it with `nexus devices phone`, then lists its folder, starts a session
  from the browser and messages it. CI runs it in `computer-e2e.yml`.
- `tests/live.spec.ts`: the hosted web app against the live server. Signs in with a test account's
  password and signs out; pairs nothing. Runs daily once the hosted pieces exist.

Run the local suite:

```sh
./tools/build_web.sh && cargo build -p nectere-server --example fake_runner
NECTERE_DATA=:memory: NECTERE_OWNER_TOKEN=e2e-owner-token PORT=8830 ./target/debug/nectere-server &
cd e2e && npm ci && npx playwright install chromium
NECTERE_E2E_URL=http://localhost:8830 OWNER_TOKEN=e2e-owner-token \
  FAKE_RUNNER=../target/debug/examples/fake_runner npx playwright test tests/local.spec.ts
```

The computer suite also needs a `nexus` binary (`cargo build -p nexus-cli --bin nexus` in a nexus
checkout) and `python3` (it gives `nexus devices phone` a terminal). It runs the CLI with its own
`HOME`, so your own sign-in and keys are not touched. Restart the server before each run:

```sh
NECTERE_E2E_URL=http://localhost:8830 OWNER_TOKEN=e2e-owner-token \
  NEXUS_BIN=~/src/nexus/target/debug/nexus npx playwright test tests/computer.spec.ts
```
