#!/usr/bin/env bash
# Builds the web app into app/build/web, which nectere-server serves at `/`.
#   1. crypto-wasm → WebAssembly (needs a wasm-capable clang for `ring`; on macOS: brew install llvm)
#   2. wasm-bindgen → app/web/crypto/  (cargo install wasm-bindgen-cli --version <same as Cargo.lock>)
#   3. app/computers → app/web/computers.js (the Nexus computer protocol, bundled with esbuild; needs Node)
#   4. flutter build web
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ "$(uname)" == Darwin && -x /opt/homebrew/opt/llvm/bin/clang ]]; then
  export CC_wasm32_unknown_unknown=/opt/homebrew/opt/llvm/bin/clang
  export AR_wasm32_unknown_unknown=/opt/homebrew/opt/llvm/bin/llvm-ar
fi

cargo build --release -p nectere-crypto-wasm --target wasm32-unknown-unknown
rm -rf app/web/crypto
wasm-bindgen --target web --no-typescript --out-dir app/web/crypto \
  target/wasm32-unknown-unknown/release/nectere_crypto_wasm.wasm

(cd app/computers && npm ci --no-audit --no-fund --silent && npm run -s check && npm run -s build)

# Extra arguments go to `flutter build web`, e.g. --dart-define=NECTERE_HOSTED=true for the hosted build.
(cd app && flutter build web --release --no-web-resources-cdn "$@")
echo "built app/build/web — run nectere-server from the repo root and open it in a browser"
