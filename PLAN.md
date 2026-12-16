# Plan

Roadmap for nectere. Checked = done and verified.

## Goals

- A self-hostable gateway that Nexus-compatible clients (the `nexus` CLI and desktop app accept
  `--url`) can use instead of a hosted service.
- Our own client and, later, a phone app that can point at any compatible server.
- Test against a local server — no hosted account needed.

## Principles

- Build from the public [nexus-xyz/nexus](https://github.com/nexus-xyz/nexus) sources (MIT) — its
  `openapi.json` contract and code — plus observed wire behavior. Nothing from private sources.
- Reuse the vendored `e2e` crypto rather than reimplementing it.
- Every client can choose its server.

## Milestone 1 — crypto
- [x] Vendor `nexus-client::e2e` verbatim (MIT) into `crypto/`
- [x] Builds standalone; passes all 27 tests, including vector conformance

## Milestone 2 — server (`nectere-server`)
- [x] Device-flow sign-in: `POST /v1/auth/device`, `POST /v1/auth/token`, approval page, `whoami`
- [x] `nexus` CLI 0.45.0 signs in
- [x] `nectere` signs in (interactive and auto-approve)
- [x] `GET /v1/devices` (`trust: "approvals"`), `GET /v1/modules`
- [x] `POST /v1/devices` — `nexus devices pair` / `nectere devices pair`; the first device is trusted
- [x] **Approvals handover**: a second device registers `pending`; a trusted device approves it; the
      server verifies the approver's Ed25519 signature; the `nexus` CLI opens the sealed handover and
      confirms the approver's code
- [x] Bearer token required on devices, approve, and modules endpoints
- [x] Authenticate the `/device` sign-in approval page: an owner token, one use per code, escaped
      input, no framing or scripts; `POST /v1/tenants` off unless `NECTERE_OPEN_SIGNUP`
- [x] Schema test: every response checked against the Nexus contract (`conformance/`), plus a
      scoreboard of implemented operations in the CI job summary
- [x] `/readyz`, `POST /v1/tenants` (API key), `GET|PUT /v1/orgs/settings`
- [x] `conformance.yml` runs the `nexus` repo's own two-device acceptance test
      (`apps/cli/tests/session_sync_e2e.rs`, MIT, built from source) against nectere-server
- [x] Pass it: pair by code, sync a `nexus claude` session, a second device decrypts every event
- [x] Accounts (see Milestone 7)
- [x] Persist state: one SQLite file (`NECTERE_DATA`); tokens stored as hashes; tested across a
      hard restart
- [x] Revoke a device; recovery with a passkey or recovery code; org and team key copies
- [x] Agent sessions (`/v1/agents/*`) and session sync (`/v1/threads`, sealed events, signed key copies)
- [x] Remote control on the server: runner leases, signed and encrypted Code commands (claim once,
      result, cancel), computer requests and replies, presence, pairing relay, live streams (SSE)
- [x] Session store: delete, privacy, ratings, live stream, presence; API tokens, logout, approving
      a CLI sign-in from a signed-in app; agent routes, exports, conversations, memory, profiles
- [x] Core protocol: 93/93 of the contract's core operations (2 not applicable; see
      `conformance/COVERAGE.md`)

## Milestone 3 — CI, releases, docs
- [x] Unit + integration tests (`server/tests/interop.rs`)
- [x] `interop.yml`: the `nexus` CLI signs in, pairs, and is approved by `nectere`, under QEMU
- [x] `release.yml`: `nectere` + `nectere-server` for linux-x64 + macOS-arm64; current release v0.4.0
- [x] README as a self-hosting guide; CONTRIBUTING.md
- [ ] linux-arm64 + macOS-x64 builds; signed macOS binaries

## Milestone 4 — client (`nectere-client` + `nectere`)
- [x] Device-flow sign-in, `whoami`, `NEXUS_URL`
- [x] `devices list|pair|approve` with a vendored-crypto device key
- [x] Fetch and decrypt sealed session events: `nectere sessions`, `nectere sessions show <id> [--follow] [--json]`

## Milestone 5 — web and phone app (`app/`, Flutter)
- [x] Flutter toolchain installed
- [x] `crypto-wasm/`: the vendored crypto compiled to WebAssembly for the browser
- [x] Web app served by nectere-server at `/`: sign-in, pair this browser, approve devices, open the
      handover and show the approver's code; checked both ways against the `nectere` CLI
- [x] CI builds the web app; release archives include it
- [x] Browser device key sealed at rest (AES-GCM, non-extractable key in IndexedDB; plaintext
      migrated on load) and a strict CSP on the web app; a key that never reaches script needs
      WebCrypto X25519/Ed25519 + HPKE, which the vendored crypto cannot use yet
- [x] Automated browser test of the web app in CI (Playwright, `e2e/`)
- [ ] Native builds (`flutter_rust_bridge` over `crypto/`) with a server field
- [x] Session list; decrypted event view that updates live (checked against the `nexus` CLI built
      from source: pair by code, `nexus claude`, resume)
- [x] Notifications while the web app is open in a background tab (an approval waiting, a turn
      finished) and a count of sessions waiting in the tab's title
- [ ] Push notifications when the app is closed (Web Push needs a push service and a service worker)

## Milestone 6 — driving sessions
- [x] Web app: send a message, answer approvals, Stop (commands sealed in the browser with
      `sealCommand`); checked end to end with `examples/fake_runner.rs`
- [x] Live updates over SSE for the open session (the thread stream, read with fetch for its auth header)
- [x] Sessions-first web app: list beside the open session on wide screens, "Needs you" for sessions
      waiting on an approval, titles from the sealed envelope, tool calls collapsed to one line;
      devices, passkeys and people in Settings
- [x] Waiting messages (v2) for a computer that is asleep: the web app seals a waiting Code command when the computer's lease has run out (Nexus's own local-session queue keeps inputs in plaintext, so nectere does not offer it)
- [x] Try with a real `nexus claude` session on a laptop (driven from the hosted web app)
- [ ] Several sessions at once
- [x] Start a session from the web app (through `nexus devices serve` on the computer). The server
      already has every endpoint (computer presence, sealed requests, claim and reply, the computers
      stream, pairing requests through the relay). The client side is the phone's, in the `nexus`
      repo's `packages/kit` (MIT, TypeScript on WebCrypto): `computer-sessions.ts`,
      `computer-protocol.ts`, `phone-link.ts`, with `apps/mobile/src/phone-connect.ts` and
      `computer-session.ts` as the flows. Its device key is the same secret as ours (X25519 key, then
      Ed25519 seed). Steps:
  - [x] Vendor those modules and bundle them (esbuild) into `app/web/computers.js`, called from
        Dart like `keystore.js`; this adds a Node step to `tools/build_web.sh`
  - [x] Connect this browser to a computer: paste the link `nexus devices phone` shows (its QR
        code), compare codes, and the computer approves it
  - [x] List the computer's folders and start a session in one with a first message
  - [x] An e2e test against a real `nexus devices serve` built from source, as `conformance.yml`
        builds the CLI

## Milestone 7 — easy to try, then hosted
- [x] Docker image (amd64 + arm64, non-root, `/data` volume) published to GHCR from CI
- [x] Accounts: each account's devices, sessions, settings and tokens in its own store and SQLite
      file; a registry maps sign-in tokens to accounts; the pre-accounts database becomes the owner's
- [x] Owner invites (one-time links, 7 days); invitees choose a login and password (argon2id,
      lockout after 5 wrong); sign-in on `/device` by login and password; owner lists and removes
      accounts (removal deletes the account's file)
- [x] Passkeys: register (API), sign in on `/device`; ES256 and EdDSA, verified with ring (no
      OpenSSL); tested with a software authenticator
- [x] Web app: add and remove passkeys; the owner invites and removes people
- [x] Hosted web app build (asks which server; storage per server), Firebase Hosting (`firebase.json` with its CSP),
      CI deploy of prebuilt files with hashes and a build attestation (dormant until secrets)
- [x] Server: opt-in CORS (`NECTERE_WEB_ORIGINS`) with Private Network Access; image drops root
      after fixing volume ownership (Fly.io)
- [x] Fly.io: `deploy/fly/fly.toml`, CI deploy after each image, live smoke test after deploys and
      daily (`tools/smoke.sh`) — dormant until secrets
- [x] Create the Firebase project (`nectere-web`) and its deploy secrets; the hosted server runs on a
      Google Compute Engine VM behind Caddy instead of Fly.io
- [x] Playwright tests of the web app: the full flow against a local server in CI (sign in,
      pair, invite, approve, read, answer, message, Stop); the hosted app against the live server
      after deploys and daily
- [x] Accessibility: semantics on, cards no longer merge their contents, selectable text (codes,
      links, messages) readable, command status announced
- [x] Rate limits per client address (all requests, and tighter for sign-in attempts), behind a
      proxy by `X-Forwarded-For`; unused sign-in codes dropped once they expire
- [x] Session store limit per account (the contract's 413 `session_store_full`, 1 GiB by default,
      `NECTERE_SESSION_STORE_MB`)
- [ ] Keep synced events on disk instead of in memory, so one small server holds many accounts

## Later
- [ ] Remote access guide (TLS reverse proxy, Tailscale)
