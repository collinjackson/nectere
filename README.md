# nectere

[![ci](https://github.com/collinjackson/nectere/actions/workflows/ci.yml/badge.svg)](https://github.com/collinjackson/nectere/actions/workflows/ci.yml)
[![interop](https://github.com/collinjackson/nectere/actions/workflows/interop.yml/badge.svg)](https://github.com/collinjackson/nectere/actions/workflows/interop.yml)
[![nexus CLI sync test](https://github.com/collinjackson/nectere/actions/workflows/conformance.yml/badge.svg)](conformance/README.md)
[![core protocol](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fcollinjackson%2Fnectere%2Fmain%2Fconformance%2Fcoverage.json)](conformance/COVERAGE.md)
[![license: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue)](LICENSE)

nectere is an open gateway server for the Nexus coding-agent protocol that you host yourself. The
official [`nexus` CLI](https://github.com/nexus-xyz/nexus) can sign in to it instead of Nexus's
hosted service. It comes with its own web app, served by the server itself, and a small CLI,
`nectere`.

It is early software. Sign-in, device pairing, approving further devices, and end-to-end
encrypted session sync and phone control work today: Nexus's own acceptance tests for sync and
remote control pass against nectere in CI, and the web app shows synced sessions live and can send
messages, approval answers and Stop to the computer running them. Read [Current limitations](#current-limitations) before relying on it.

Not affiliated with or endorsed by Nexus Laboratories. "Nexus" names the protocol nectere is
compatible with.

## Run with Docker

The quickest way to try it: one container with the server and the web app.

```sh
docker run -d --name nectere -p 8799:8799 -v nectere:/data ghcr.io/collinjackson/nectere:edge
docker logs nectere    # shows the owner token, which you need to approve sign-ins
```

Then open <http://127.0.0.1:8799>. State (devices, sign-ins, synced sessions) lives in the `nectere`
volume, so it survives restarts and upgrades. Images are built for amd64 and arm64: `edge` follows
`main`, and `latest` and version tags (such as `0.5.0`) follow releases. The container runs as an
unprivileged user and makes no outbound connections. [Configuration](#configuration) variables
work as `-e NAME=value`.

## Install

Prebuilt binaries are attached to the
[v0.4.0 release](https://github.com/collinjackson/nectere/releases/tag/v0.4.0) (a prerelease):

| Platform | Archive |
|---|---|
| Linux x86_64 | `nectere-x86_64-unknown-linux-gnu.tar.gz` |
| macOS, Apple silicon | `nectere-aarch64-apple-darwin.tar.gz` |

Each archive holds two binaries, `nectere-server` (the gateway) and `nectere` (the CLI), and the
`web/` folder the server serves as the web app. Keep `web/` next to `nectere-server`.

```sh
# Linux x86_64; on an Apple silicon Mac, use nectere-aarch64-apple-darwin instead
curl -LO https://github.com/collinjackson/nectere/releases/download/v0.4.0/nectere-x86_64-unknown-linux-gnu.tar.gz
tar xzf nectere-x86_64-unknown-linux-gnu.tar.gz
cd nectere-x86_64-unknown-linux-gnu
```

The binaries are not code-signed. If you download the macOS archive with a browser rather than
`curl`, macOS may refuse to run them until you clear the quarantine flag:
`xattr -d com.apple.quarantine nectere nectere-server`.

There are no Windows, Linux arm64 or Intel Mac builds yet. On those platforms, build from source
as described in [CONTRIBUTING.md](CONTRIBUTING.md).

## Run the server

```sh
./nectere-server
```

```
data: /home/you/.local/share/nectere/server.db (1 account(s); owner: 0 devices, 0 synced threads)
owner token for approving sign-ins: 7KQ2M9XRPW4HJ3NBTC6VDFGY
  (generated and saved; it stays the same across restarts. Set NECTERE_OWNER_TOKEN to choose your own.)
serving the web app from …/web
nectere-server listening on 127.0.0.1:8799, public http://127.0.0.1:8799
```

The **owner token** signs in the server's owner: every sign-in, from the web app or a CLI, ends on
the server's `/device` page, which asks for a login and password, or the owner token for the owner. The server makes one the first time it
starts and saves it; later starts do not print it again (set `NECTERE_SHOW_OWNER_TOKEN=1` to see
it). To choose your own, set `NECTERE_OWNER_TOKEN`.

The server keeps its state (devices, sign-ins, settings and synced sessions) in one SQLite file:
`~/.local/share/nectere/server.db` on Linux, `~/Library/Application Support/nectere/server.db` on
macOS, or wherever `NECTERE_DATA` points. Synced sessions are stored as the ciphertext clients
upload, and sign-in tokens only as hashes. Back the file up to keep your devices; delete it to start
over.

With no configuration the server listens on `127.0.0.1:8799`, so only programs on the same machine
can reach it. It logs each request to stderr. Stop it with Ctrl-C.

## Use the web app

Open the server's address, <http://127.0.0.1:8799>, in a browser. Nothing else to install.

![The nectere web app: this browser is a trusted device, approved by the nectere CLI](docs/images/web.jpg)

1. **Sign in.** An approval page opens in a new tab; check the code, sign in (your login and
   password, or the owner token), and
   approve.
2. **Pair this browser.** It generates device keys in the browser and registers the public half.
   The first device on a server is trusted automatically.
3. **Approve other devices.** When another device (a second browser, `nectere`, or the `nexus` CLI)
   pairs, it shows up as pending with an **Approve** button. Compare its code with the one the new
   device shows before approving. The browser signs the approval and seals the handover to the
   new device; the server checks the signature.
4. **Be approved.** If this browser is the new device, it shows its code for the approver to check,
   then, once approved, the approver's code for you to check.

Once this browser is trusted, **Sessions** lists the sessions your paired computers sync (for
example `nexus claude` runs). Open one to read it: the browser checks that its copy of the
session's key was signed by a trusted device, unlocks it, and decrypts each event. The page keeps
updating while the session runs.

![A nexus claude session, decrypted in the browser](docs/images/session.png)

While the session runs on a computer that allows phone control, the session page can also **drive**
it: send a message, answer the agent's tool approvals (**Allow**, **Allow for this session**,
**Deny**), or **Stop** the turn. Each command is encrypted to that computer and signed by this
browser; the server relays it and cannot read or forge it. To try it without a real agent,
`cargo run -p nectere-server --example fake_runner` plays a computer running a session (see its
header comment).

![Answering an approval and sending a message from the web app](docs/images/control.jpg)

**New session** starts one on a computer of yours that runs `nexus devices serve` (or the Nexus
desktop app), in a folder it offers. On the computer:

```sh
nexus devices folders add ~/code/your-project   # the folders sessions may start in
nexus devices control on
nexus devices serve                              # --install starts it at login
```

Then choose the computer, the folder and a first message in the web app. The request is sealed to
that computer and signed by this browser, as the phone app does it, and the computer's answer is
signed and sealed back. If the computer answers only devices connected to it, connect this browser
first: run `nexus devices phone` there, paste the link it prints into **Connect this browser to a
computer**, and approve there once the code it shows matches this browser's. This uses the `nexus`
repo's own protocol code (`app/computers/`, bundled into the page).

The device crypto is the same vendored code the CLI uses, compiled to WebAssembly. The browser keeps
its device key encrypted, with a key that WebCrypto will not export, and the server sends a strict
Content-Security-Policy so only the app's own scripts run on its pages. See
[Current limitations](#current-limitations).

## Sign in with the `nexus` CLI

This uses Nexus's own CLI ([nexus-xyz/nexus](https://github.com/nexus-xyz/nexus)), which you
install separately. Version 0.45.0 is tested against nectere in CI on every change.

```sh
nexus auth login --url http://127.0.0.1:8799
```

Sign-in is the OAuth device flow: the CLI prints a one-time code and a link to the server's
`/device` page. Open the link in a browser, check the code, sign in (login and password, or the owner
token), and click **Approve**. The CLI then
reports that you are signed in.

![The nexus CLI signing in to a nectere server](docs/images/interop.svg)

Once signed in, `nexus devices list` shows the device directory and `nexus devices pair` registers
this computer. See [Devices](#devices) before pairing: the order you pair in matters.

## Sign in with the `nectere` CLI

`nectere` is a small client for the same protocol. It reads the server address from the
`NEXUS_URL` environment variable. **Always set it:** the default is Nexus's hosted API, not your
server.

```sh
export NEXUS_URL=http://127.0.0.1:8799
nectere login      # device-flow sign-in; saves the token
nectere whoami     # show the signed-in identity
```

`nectere login` prints a link to the server's `/device` page and a code, then waits while you open
the link, sign in and click **Approve**.

![The nectere CLI signing in to a nectere server](docs/images/login.svg)

The token is saved to `nectere/token.json` in your user config directory (`~/.config` on Linux,
`~/Library/Application Support` on macOS), readable only by you.

Once this computer is a trusted device (see [Devices](#devices)), `nectere` reads synced sessions
end-to-end encrypted, like the web app:

```sh
nectere sessions                       # list them, newest first, with their titles
nectere sessions show <id>             # decrypt one and print it
nectere sessions show <id> --follow    # keep printing as it runs
nectere sessions show <id> --json      # one decrypted event per line, as JSON
```

Each key copy is checked against its sender's signing key from the trusted device list before it is
unlocked, so the server cannot hand this computer a key of its own.

## Accounts and invites

Each person on a server has their own account: their own devices, sessions, settings and sign-ins,
kept in their own file (`accounts/<id>.db` next to the server's database). One account cannot see or
touch another's.

The owner adds people with invite links: in the web app, **People on this server → Create invite
link** (or `POST /nectere/v1/invites`).

The link works once, for 7 days. The person opens it, chooses a login and a password (10 characters
or more), and then signs in on `/device` with them. Five wrong passwords in a row lock a login for 15
minutes. The owner lists accounts with `GET /nectere/v1/accounts` and removes one (with everything it
stored) with `DELETE /nectere/v1/accounts/<id>`; anyone sets their own password with
`PUT /nectere/v1/password`. Passwords are stored as argon2id hashes.

**Passkeys.** In the web app, **Your account → Add a passkey**; `/device` then has a **Sign in with a passkey**
button: no password, nothing to phish. Passkeys need the server opened by a *name* over a secure
origin: `http://localhost:<port>` (the default `PUBLIC_URL`) or `https://` with a domain, never an IP
address. The server checks the challenge, origin, site, user verification, signature and counter; it
accepts P-256 and Ed25519 passkeys and does not check attestation.

A server from before accounts keeps its data as the owner's account.

## Devices

A device is a computer with its own key pair, registered with the server. The server always
reports the device trust mode as `approvals`: the first device registered on a server is trusted
straight away, and every later one starts as pending until a trusted device approves it. The
server checks the approver's Ed25519 signature before it marks the new device trusted; it cannot
approve a device on its own.

### Pair the first device with `nectere`

For now only a `nectere` device can approve others. The `nexus` CLI has no approve command, and
Nexus's own approvers (its web UI and desktop app) cannot be pointed at a custom server. So make
the first, trusted device a `nectere` one:

```sh
nectere devices pair                  # optionally: --name "my laptop"
```

```
registered dev_… (trusted) — code ONVZ T2A4 P7RJ PPDG
```

This generates the device's keys and registers the public halves. The private key stays on this
computer, in `nectere/device.json` next to the token, readable only by you. Keep the code it
prints: it identifies this device when it approves others.

If you pair the `nexus` CLI first instead, it becomes the trusted device and nothing can approve a
second one. Restart the server to start over.

### Add a second device

This works with the official `nexus` CLI as the second device, and is tested in CI.

1. On the new computer, sign in and run `nexus devices pair`. It shows a code for the new device
   and waits for approval.
2. On the trusted `nectere` device, list the devices and find the pending one:

   ```sh
   nectere devices list
   ```

   ```
   trust mode: approvals
     dev_1f…  trusted  ONVZ T2A4 P7RJ PPDG  nectere CLI  (this computer)
     dev_8c…  pending  K3QX 7MHD W2LA 5RTB  …
   ```

3. Check that the pending device's code matches the one `nexus devices pair` is showing, then
   approve it by id:

   ```sh
   nectere devices approve dev_8c…
   ```

   This prints the approved device's code and this approver's code.
4. Back on the new computer, the `nexus` CLI asks you to confirm the approver's code. Compare it
   with the one `nectere` printed. You can also give it up front:
   `nexus devices pair --approver-code "ONVZ T2A4 P7RJ PPDG"`.

A second `nectere` device is added the same way: `nectere devices pair` on the new computer, then
`nectere devices approve <id>` on a trusted one.

A computer holds one `nectere` device at a time. To pair it again, for example after a server
restart, delete `nectere/device.json` first.

## Configuration

The server is configured through environment variables:

| Variable | Default | Meaning |
|---|---|---|
| `PORT` | `8799` | Port to listen on. |
| `BIND` (or `HOST`) | `127.0.0.1` | Address to listen on. |
| `NECTERE_WEB_DIR` | `web/` next to the binary, else `app/build/web` | Folder with the built web app. |
| `PUBLIC_URL` | `http://localhost:<PORT>` | Base URL of the approval link shown to the person signing in. Set it to the address their browser uses to reach the server. |
| `NECTERE_WEB_ORIGINS` | none | Web apps hosted on other origins that may call the API (CORS), comma-separated, e.g. `https://nectere-web.web.app`. |
| `NECTERE_DATA` | the OS data folder (see above) | The SQLite file for the server's state. `:memory:` keeps nothing, for tests. |
| `NECTERE_OWNER_TOKEN` | generated once and saved | The password the `/device` page asks for before approving a sign-in. At least 12 characters. |
| `NECTERE_AUTO_APPROVE` | off | Development and testing only. Set to `1`, `true` or `yes` to approve every sign-in instantly, with no approval page. Never turn it on for a server anyone else can reach. |
| `NECTERE_OPEN_SIGNUP` | off | Testing only. Lets anyone get an API key from `POST /v1/tenants`, as Nexus's acceptance test does. |
| `NECTERE_RATE_LIMIT` | on | Per-address rate limits: every request (600 at once, then 10 a second) and, more tightly, sign-in attempts and other writes that need no sign-in (20, then one every 20 seconds). Over a limit the server answers 429 with `Retry-After`. Requests from loopback are never limited. `off` turns limiting off. |
| `NECTERE_SESSION_STORE_MB` | `1024` | How much one account's synced sessions may hold, in MiB. Past it, syncing more answers 413 `session_store_full` until some are deleted. The server keeps sessions in memory, so on a small machine set it well below the RAM. |
| `NECTERE_TRUST_PROXY` | off | Behind a reverse proxy (Caddy, nginx, Fly.io), set to `1` so rate limits use the client address the proxy adds to `X-Forwarded-For` rather than the proxy's own. Leave it off when clients connect directly: they could then pick any address. |

For example:

```sh
PORT=9000 PUBLIC_URL=http://127.0.0.1:9000 ./nectere-server
```

### Reaching the server from other machines

The server speaks plain HTTP and has no TLS of its own. To use it from another machine:

1. Set `BIND=0.0.0.0` so it accepts connections from outside the machine.
2. Put it on a private network such as Tailscale, or behind a reverse proxy that terminates TLS.
3. Set `PUBLIC_URL` to the address people will open, for example `https://nectere.example.com`.
   Behind a proxy, also set `NECTERE_TRUST_PROXY=1` (see Configuration).
4. Point clients at that address with `nexus auth login --url <address>` or `NEXUS_URL=<address>`.

Use TLS for anything beyond your own machine: the owner token and sign-in tokens otherwise cross
the network in the clear. Do not expose it to the public internet yet; it is early software. A
private network such as Tailscale is the safest setup.

CI tests the `nexus` CLI against a server on `127.0.0.1` only; remote setups are not tested.

## Current limitations

- **No TLS.** See [Reaching the server from other machines](#reaching-the-server-from-other-machines).
- **Only `nectere` devices (the web app or the CLI) can approve.** See [Devices](#devices).
- **The web app's device key is encrypted at rest, not hardware-bound.** A copied browser profile
  or backup gets only ciphertext, but a script running on the app's own page could still use the
  key; the Content-Security-Policy is what keeps foreign scripts off that page. Use a browser
  profile you trust.
- **Not implemented yet:**
  - waiting messages for a computer that is asleep (the web app sends only to a computer online)
  - product modules (`nexus status` shows none)
  - a phone app

[PLAN.md](PLAN.md) has the roadmap. [conformance/](conformance/README.md) explains how CI measures
progress against the Nexus API contract and the `nexus` CLI's own acceptance test.

## Security

Report vulnerabilities privately; see [SECURITY.md](SECURITY.md), which also explains what the
server can and cannot see.

## Contributing

Building from source, the repository layout, tests and the release process are in
[CONTRIBUTING.md](CONTRIBUTING.md).

## License

nectere is licensed under AGPL-3.0; see [LICENSE](LICENSE).

Three files in `crypto/` (`src/e2e.rs`, `src/e2e/tests.rs` and `tests/e2e-vectors.json`) are
copied unmodified from the public [nexus-xyz/nexus](https://github.com/nexus-xyz/nexus) repository
(the end-to-end crypto,
[`e2e.rs`](https://github.com/nexus-xyz/nexus/blob/main/crates/nexus-client/src/e2e.rs)) and remain
under the MIT license; see [crypto/LICENSE-NEXUS-MIT](crypto/LICENSE-NEXUS-MIT).
