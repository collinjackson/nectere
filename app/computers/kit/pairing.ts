// nectere stand-in for packages/kit/src/pairing.ts: the two lookups the vendored files use.
// `approvalOf` is reached only on the phone's approval-chain path, which nectere does not take
// (the browser reads devices with `trust: "gateway"`; see remote-control.ts here).
import type { E2eDevice, HolderKind } from "./api";
import { b64u } from "./e2e";

export function holderKind(device: Pick<E2eDevice, "kind">): HolderKind {
  return device.kind ?? "device";
}

export function thisDevice(devices: E2eDevice[], signer: { encryptionKey: Uint8Array; signingKey: Uint8Array }): E2eDevice | undefined {
  const encryptionKey = b64u(signer.encryptionKey);
  const signingKey = b64u(signer.signingKey);
  return devices
    .filter((device) => device.encryptionKey === encryptionKey && device.signingKey === signingKey)
    .reduce<E2eDevice | undefined>((newest, device) => (!newest || Date.parse(device.createdAt) >= Date.parse(newest.createdAt) ? device : newest), undefined);
}

export function approvalOf(_device: E2eDevice): string | undefined {
  throw new Error("approval chains are not checked in nectere");
}
