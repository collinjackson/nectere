# End-to-end tests

The nectere web app in a real browser (Playwright, Chromium).

- `tests/local.spec.ts`: against a local server, with `examples/fake_runner` playing a computer that
  runs a session. Signs in, pairs, invites, approves the computer, reads its session, answers an
  approval, sends a message and stops the turn. CI runs it on every change to the app or server.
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
