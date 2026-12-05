#!/usr/bin/env bash
# Copies the Nexus computer protocol files from a checkout of github.com/nexus-xyz/nexus into
# app/computers/kit/, unchanged, and records the commit. The stand-ins there (api.ts, pairing.ts,
# device-trust.ts, remote-control.ts) are nectere's own and are not touched.
#   tools/sync_kit.sh ~/src/nexus
set -euo pipefail
src="${1:?usage: tools/sync_kit.sh <path to a nexus checkout>}"
cd "$(dirname "$0")/.."
for f in e2e computer-protocol computer-types computer-settings computer-sessions phone-link; do
  cp "$src/packages/kit/src/$f.ts" "app/computers/kit/$f.ts"
done
cp "$src/LICENSE" app/computers/LICENSE
commit=$(git -C "$src" rev-parse HEAD)
sed -i.bak "s/^Vendored from commit .*/Vendored from commit \`$commit\`./" app/computers/kit/README.md && rm app/computers/kit/README.md.bak
(cd app/computers && npm run -s check && npm run -s build)
echo "synced from $commit; run the computer e2e test (e2e/README.md) before committing"
