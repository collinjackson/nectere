# Contributing to nectere

Thanks for helping. This page covers building from source, how the repository is laid out, the
checks CI runs, and two rules every contribution has to follow: where the code may come from, and
which files must not be touched.

## Two rules

### Use only public sources

Build from the public [nexus-xyz/nexus](https://github.com/nexus-xyz/nexus) sources (MIT) and
observed wire behavior; don't contribute code from private or proprietary sources.

In practice that means two inputs:

- that repository's code and its
  [`openapi.json`](https://github.com/nexus-xyz/nexus/blob/main/crates/nexus-client/contract/openapi.json)
  contract
- what you see on the wire, for example the requests the
  [`nexus` CLI](https://github.com/nexus-xyz/nexus) sends to a nectere server

If you are not sure whether a source qualifies, ask in the pull request before using it.

### Leave the vendored crypto files alone

These three files are copied verbatim from
[nexus-xyz/nexus](https://github.com/nexus-xyz/nexus), where the crypto lives at
[`crates/nexus-client/src/e2e.rs`](https://github.com/nexus-xyz/nexus/blob/main/crates/nexus-client/src/e2e.rs).
They are MIT-licensed; see [crypto/LICENSE-NEXUS-MIT](crypto/LICENSE-NEXUS-MIT).

- `crypto/src/e2e.rs`
- `crypto/src/e2e/tests.rs`
- `crypto/tests/e2e-vectors.json`

Do not edit or reformat them. Keeping them byte-identical to upstream makes it easy to re-sync and
to see that nothing has changed. This is why CI has no formatting check, and why you should not
run `cargo fmt` across the whole workspace: it would rewrite the vendored files. If you format
your own changes, format only the files you touched.

## Build from source

You need a stable Rust toolchain ([rustup](https://rustup.rs)).

```sh
git clone https://github.com/collinjackson/nectere
cd nectere
cargo build                # debug binaries in target/debug/
cargo build --release      # optimized binaries in target/release/
```

The build produces `nectere-server` and `nectere`.

Before opening a pull request, run the two checks CI runs:

```sh
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

### The web app

The web app lives in `app/` (Flutter). Its device crypto is `crypto-wasm/`, the vendored crypto
compiled to WebAssembly. You need [Flutter](https://docs.flutter.dev/get-started/install), the
`wasm32-unknown-unknown` Rust target, `wasm-bindgen-cli` at the version in `Cargo.lock`, and a clang
that can target wasm (on macOS, `brew install llvm`; Apple's clang can't):

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.130
./tools/build_web.sh        # → app/build/web, which nectere-server serves at /
```

Run `nectere-server` from the repository root and it finds `app/build/web` by itself; elsewhere,
set `NECTERE_WEB_DIR`.

The server integration test (`server/tests/interop.rs`) starts the `nectere-server` binary on port
18799, so that port has to be free.

## Layout

| Path | Contents |
|---|---|
| `crypto/` | `nectere-crypto`: the vendored end-to-end crypto and its test vectors. |
| `client/` | `nectere-client`: the HTTP client library (`src/lib.rs`, `src/models.rs`) and the `nectere` CLI (`src/bin/nectere.rs`). |
| `crypto-wasm/` | `nectere-crypto-wasm`: browser bindings for the crypto (wasm-bindgen). |
| `app/` | The Flutter web app. |
| `server/` | `nectere-server`: the gateway (`src/main.rs`) and its integration test (`tests/interop.rs`). |
| `tools/` | `build_web.sh`, which builds the web app; `make_screenshots.py`, which generates the README screenshots. |
| `docs/` | `images/`: the generated screenshots. |
| [`PLAN.md`](PLAN.md) | The roadmap. |

## Run the server and client locally

In one terminal, start the server (it listens on `127.0.0.1:8799`):

```sh
cargo run -p nectere-server
```

In another, point the CLI at it:

```sh
export NEXUS_URL=http://127.0.0.1:8799
cargo run -p nectere-client --bin nectere -- login
cargo run -p nectere-client --bin nectere -- whoami
```

`NEXUS_URL` matters: without it the CLI talks to Nexus's hosted API.

`login` prints a link to the server's `/device` page, where you approve the sign-in. To skip the
approval page while developing, start the server with `NECTERE_AUTO_APPROVE=1`, which approves
every sign-in instantly (`true` and `yes` also turn it on). Use it only on a server nobody else
can reach.

To try device pairing and approval, see [Devices](README.md#devices) in the README. The CLI keeps
its token and device key in `nectere/` under your user config directory; delete `device.json`
there to pair again after restarting the server.

The server's environment variables (`PORT`, `BIND`, `PUBLIC_URL`, `NECTERE_AUTO_APPROVE`) are
documented in the [README](README.md#configuration). The server logs every request to stderr, and
answers unimplemented paths with a 404 that names the path, so you can see what a client asked for.

## CI

Three workflows live in `.github/workflows/`:

| Workflow | Runs on | What it does |
|---|---|---|
| `ci.yml` | pushes to `main` and pull requests | `cargo clippy` with warnings as errors, then `cargo test --workspace`. |
| `interop.yml` | pushes to `main` and pull requests | Runs the official `nexus` CLI, with `nectere` as the approving device, against `nectere-server`. |
| `release.yml` | `v*` tags, or manually | Builds and packages the release binaries. |

`ci.yml` and `interop.yml` only run when `crypto/`, `client/`, `server/`, `Cargo.toml`,
`Cargo.lock` or the workflow file itself changes. A documentation-only change triggers neither.

`interop.yml` downloads [`nexus` CLI](https://github.com/nexus-xyz/nexus) 0.45.0, pinned by SHA-256. That CLI is published only for
Linux arm64, so the job runs it under QEMU on an x86_64 runner. It starts the server with
`NECTERE_AUTO_APPROVE=1` and checks, in order, that:

1. `nexus auth login --url` signs in
2. `nexus devices list` shows no devices
3. `nectere login` and `nectere devices pair` register a first, trusted device
4. `nexus devices pair --approver-code` registers a second device, `nectere devices approve`
   approves it, and the `nexus` CLI reports that it is trusted and has confirmed the approver
5. the directory lists two trusted devices

If you change anything the `nexus` CLI touches, this job tells you whether the official CLI still
accepts it.

## Releases

Push a tag that starts with `v`:

```sh
git tag v0.5.0
git push origin v0.5.0
```

`release.yml` then builds `nectere` and `nectere-server` in release mode for
`x86_64-unknown-linux-gnu` and `aarch64-apple-darwin`, each on a native runner. It packages each
target as `nectere-<target>.tar.gz`, containing the two binaries, [`README.md`](README.md) and [`LICENSE`](LICENSE), and
attaches the archives to the GitHub Release for the tag.

To test the build without cutting a release, run the workflow manually from the Actions tab. A
manual run uploads the archives as workflow artifacts instead.

## Screenshots

The images in `docs/images/` are SVGs generated by a script, not captured from a terminal. The
text they show is written out in the `SHOTS` table in `tools/make_screenshots.py`. To change a
screenshot, edit that table to match real command output and regenerate:

```sh
python3 tools/make_screenshots.py
```

The script needs only the Python standard library and rewrites `docs/images/interop.svg` and
`docs/images/login.svg`. Commit the regenerated files.

## License

By contributing, you agree that your contribution is licensed under
AGPL-3.0, the license of the project ([LICENSE](LICENSE)). The vendored files listed above stay
under MIT ([crypto/LICENSE-NEXUS-MIT](crypto/LICENSE-NEXUS-MIT)).
