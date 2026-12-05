// nectere stand-in for packages/kit/src/device-trust.ts. Unused on nectere's path (see pairing.ts).
export type DeviceTrustMode = "approvals" | "gateway";

export async function trustedDevices(..._args: unknown[]): Promise<{ trusted: Set<string>; revoked: Set<string> }> {
  throw new Error("approval chains are not checked in nectere");
}
