# Security policy

This page is for anyone who finds a security problem in nectere, and for anyone deciding whether to
run it. It covers how to report a problem, what we treat as in scope, and what the server can and
cannot see.

## Report a vulnerability

Report it privately through GitHub: on this repository, open **Security → Report a vulnerability**
([direct link](https://github.com/collinjackson/nectere/security/advisories/new)). Only the
maintainers see the report.

Please do not open a public issue, pull request or discussion for a security problem.

A useful report says:

- what an attacker can do, and what they need first (network access, an account, a device);
- the version or commit, and how the server was run (binary, Docker, flags and environment);
- steps to reproduce, or a proof of concept.

nectere is a small project maintained by volunteers. We aim to acknowledge a report within 7 days and
to agree a disclosure date with you. Our default is to publish an advisory and a fixed release within
90 days of the report, or sooner once a fix ships. There is no bug bounty.

We will not pursue anyone who reports in good faith and follows this policy. Test only against servers
you run yourself; do not access other people's accounts or data.

## Supported versions

Only the latest release and `main` get security fixes. nectere is pre-1.0: upgrade to the newest
release (or the `edge` Docker image) to get fixes.

## Scope

In scope:

- `nectere-server`: the API, the `/device`, `/invite` and passkey flows, accounts and their
  isolation, storage, and the headers it sends;
- the web app in `app/` and its browser crypto (`crypto-wasm/`);
- the `nectere` CLI in `client/`;
- the release archives and Docker images this repository builds.

Report elsewhere:

- **The vendored crypto** in `crypto/` is copied unchanged from
  [nexus-xyz/nexus](https://github.com/nexus-xyz/nexus) (MIT). A flaw in it is also Nexus's: report it
  to Nexus as their [SECURITY.md](https://github.com/nexus-xyz/nexus/blob/main/SECURITY.md) describes,
  and tell us so we can update.
- **Nexus's own clients and servers** (the `nexus` CLI, Nexus Desktop, Nexus's hosted Gateway):
  report to Nexus.

## What the server can and cannot see

nectere is built so that the server stores and relays encrypted data it cannot read. In brief:

- **Session content is end-to-end encrypted.** Synced sessions are sealed on the device that ran them,
  with a key that is locked separately to each of the person's trusted devices. The server stores
  ciphertext and key copies it cannot open.
- **The server cannot make itself a key holder.** Device trust is always `"approvals"`: a new device is
  trusted only when an already-trusted device signs for it, and the server checks that signature. The
  server never answers `"trust": "gateway"`, and nothing lets it add or approve a device on its own.
- **Remote-control commands** are encrypted to the target computer and signed by the sending device.
  The server checks signatures and relays them; it cannot read or forge a command.
- **Accounts are isolated.** Each account's devices, sessions, settings and tokens live in its own
  store and its own SQLite file; request handlers only ever reach the store of the account their
  token belongs to.
- **Secrets at rest.** The server keeps sign-in tokens and invite codes only as SHA-256 hashes, and
  passwords as argon2id hashes. Passkeys are stored as public keys. The browser keeps its device key
  encrypted with a non-extractable WebCrypto key.

What the server *does* see:

- account names and logins, device names (the `nexus` CLI names a device after the computer's host
  name), and the operating-system user name and folder name a client sends when it opens a session;
- when sessions run and how many events and tokens they use, and the IP addresses of clients.

## Known limits

Read these before running a server that other people use.

- **Whoever serves the web app's JavaScript can read keys in that browser.** This is the general limit
  of end-to-end encryption in a web page: the server you load the app from could serve a page that
  takes the device key. Run your own server, or load the app from a source you trust. Running the
  web app from a separate, CI-built origin is planned.
- **The server has no TLS of its own.** Put it behind a reverse proxy that terminates TLS, or on a
  private network such as Tailscale. Over plain HTTP, sign-in tokens and passwords cross the network
  in the clear.
- **No quotas or rate limits yet**, beyond the password lockout. Do not open sign-up
  (`NECTERE_OPEN_SIGNUP`) on a server reachable from the internet.
- **`NECTERE_AUTO_APPROVE` approves every sign-in** for testing. Never set it on a server anyone else can
  reach.
- **The owner token signs in the owner.** Treat it like a password; set your own with
  `NECTERE_OWNER_TOKEN` and keep it in a password manager.
