# The Nexus computer protocol, vendored

Vendored from commit `5380bec5b30e57b4219400a3dcff91adead7cafd`.

These files come unchanged from [`nexus-xyz/nexus`](https://github.com/nexus-xyz/nexus) `packages/kit/src/`
(MIT, see `../LICENSE`): `e2e.ts`, `computer-protocol.ts`, `computer-types.ts`, `computer-settings.ts`,
`computer-sessions.ts` and `phone-link.ts`. `tools/sync_kit.sh` copies them again from a checkout.

The other four are nectere's stand-ins for modules those files import:

- `api.ts`: only the device directory types.
- `pairing.ts`: `holderKind` and `thisDevice`, as upstream.
- `remote-control.ts`: `trustedRunner` trusts a runner that the server lists as a trusted device.
  The phone instead follows signed approval chains from devices it pinned. nectere's web app trusts
  its own server's device list (the person runs that server), as it already does for reading
  sessions, so it doesn't need the phone's pinned trust store.
- `device-trust.ts`: unused on that path.

`../index.ts` is the bridge the Dart app calls, and it differs from the phone app on purpose:

- It never approves a device from a link. The phone app does when it is trusted and the computer
  that made the link is pending.
- It always shows this browser's code to compare with the one the computer shows.
- It judges times by the browser's own clock, not the server's.
- It skips a computer id announced by two different devices.
