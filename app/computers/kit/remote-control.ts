// nectere stand-in for packages/kit/src/remote-control.ts.
//
// The phone decides which computers it trusts by following signed approval chains from devices it
// pinned before. nectere's web app trusts the devices its own server lists as trusted (the person
// runs that server), as it already does for reading sessions. So a runner is trusted when it is a
// trusted device in the list the app passes in, and this browser is one too.
import type { E2eDevice } from "./api";
import type { DeviceKey } from "./e2e";
import type { DeviceTrustMode } from "./device-trust";
import { holderKind, thisDevice } from "./pairing";

export const CLOCK_SKEW_MS = 30_000;

export type DeviceReader = { deviceId: string; holder: DeviceKey; trust?: DeviceTrustMode };

export class RunnerTrustError extends Error {
  constructor(readonly kind: "phone" | "chain" | "unconfirmed" | "runner", message: string) {
    super(message);
    this.name = "RunnerTrustError";
  }
}

export async function trustedRunner(devices: E2eDevice[], reader: DeviceReader, runnerDeviceId: string): Promise<E2eDevice> {
  const self = thisDevice(devices, reader.holder);
  if (!self || self.id !== reader.deviceId || self.state !== "trusted" || holderKind(self) !== "device") {
    throw new RunnerTrustError("phone", "This browser is not one of your trusted devices.");
  }
  const runner = devices.find((device) => device.id === runnerDeviceId);
  if (!runner || runner.state !== "trusted" || holderKind(runner) !== "device" || !runner.signingKey) {
    throw new RunnerTrustError("runner", "This computer is not one of your trusted devices.");
  }
  return runner;
}
