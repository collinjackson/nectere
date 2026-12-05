// The web app's side of the Nexus computer protocol: connecting this browser to a computer that runs
// `nexus devices serve` (or the desktop app), and asking it to describe its folders or start a
// session. The signing, sealing and checking come unchanged from the `nexus` repo's packages/kit
// (MIT, see LICENSE and kit/README.md). The app does the HTTP calls; this module only does crypto.
//
// Each function takes one JSON string and resolves to a JSON string, for Dart's js_interop.
// Times are this browser's clock (`Date.now()`), never the server's: a server that lies about its
// time can then neither keep an old computer looking online nor shift requests out of their window.
import type { E2eDevice } from "./kit/api";
import type { ComputerOperation, ComputerPresence, ComputerReplyEnvelope, ComputerRequestEnvelope, ComputerScope, PhoneInvitation, PhonePairingDecision, PhonePairingEnvelope } from "./kit/computer-types";
import { fromB64u, importDeviceSecret } from "./kit/e2e";
import { checkComputerPresence, openComputerReply, sealComputerRequest } from "./kit/computer-sessions";
import { parsePhoneInvitation, sealPhonePairing, verifyPhoneInvitation, verifyPhonePairingDecision } from "./kit/phone-link";

/** This browser: its device id, its stored secret, and the server's device list. */
type Me = { secret: string; deviceId: string; devices: E2eDevice[] };

async function reader(me: Me) {
  const bytes = fromB64u(me.secret);
  if (!bytes) throw new Error("This browser's device key could not be read.");
  // `gateway`: trust what the server lists as trusted (remote-control.ts here explains why).
  return { deviceId: me.deviceId, holder: await importDeviceSecret(bytes), trust: "gateway" as const };
}

function call<I, O>(fn: (input: I) => Promise<O> | O) {
  return async (json: string): Promise<string> => {
    try {
      return JSON.stringify({ ok: await fn(JSON.parse(json) as I) });
    } catch (error) {
      return JSON.stringify({ error: error instanceof Error ? error.message : String(error) });
    }
  };
}

/** A link from `nexus devices phone` (or the desktop's Connect phone): the invitation inside it. */
export const readLink = call(({ link }: { link: string }): PhoneInvitation => parsePhoneInvitation(link.trim()));

/**
 * Checks the invitation against the server's device list (its keys, its signature, the account) and
 * seals this browser's request to connect, for `POST /v1/devices/{inviterDeviceId}/pairing-requests`.
 */
export const sealPairing = call(async ({ me, scope, invitation }: { me: Me; scope: ComputerScope; invitation: PhoneInvitation }): Promise<PhonePairingEnvelope> => {
  const sender = await reader(me);
  await verifyPhoneInvitation({ invitation, scope, devices: me.devices, reader: sender });
  return sealPhonePairing({ invitation, sender, devices: me.devices, scope });
});

/** A signed decision (connection links of version 2): "approved" or "cancelled", or an error. */
export const checkDecision = call(({ invitation, envelope, decision }: { invitation: PhoneInvitation; envelope: PhonePairingEnvelope; decision: PhonePairingDecision }) =>
  verifyPhonePairingDecision(invitation, envelope, decision));

export type Computer = {
  computerId: string;
  name: string;
  runnerDeviceId: string;
  /** Online, with phone control on, by this browser's clock. */
  ready: boolean;
  capabilities: string[];
  presence: ComputerPresence;
};

/**
 * The computers `GET /v1/computers` lists, each signed by a trusted device of this account. A
 * computer id announced by two different devices is left out: which one is real can't be told.
 */
export const readComputers = call(async ({ me, scope, computers }: { me: Me; scope: ComputerScope; computers: ComputerPresence[] }): Promise<Computer[]> => {
  const sender = await reader(me);
  const now = Date.now();
  const checked: ComputerPresence[] = [];
  for (const presence of computers) {
    const result = await checkComputerPresence({ presence, scope, reader: sender, devices: me.devices });
    if ("presence" in result) checked.push(result.presence);
  }
  const runners = new Map<string, Set<string>>();
  for (const p of checked) runners.set(p.computerId, (runners.get(p.computerId) ?? new Set()).add(p.runnerDeviceId));
  const newest = new Map<string, ComputerPresence>();
  for (const p of checked) {
    if (runners.get(p.computerId)!.size > 1) continue;
    const seen = newest.get(p.computerId);
    if (!seen || p.issuedAt > seen.issuedAt) newest.set(p.computerId, p);
  }
  return [...newest.values()].map((p) => ({
    computerId: p.computerId, name: p.name, runnerDeviceId: p.runnerDeviceId, capabilities: [...p.capabilities],
    ready: p.enabled && p.expiresAt > now && p.issuedAt <= now + 5_000, presence: p,
  }));
});

/** A sealed, signed request for `POST /v1/computers/{computerId}/requests`. */
export const sealRequest = call(async ({ me, scope, presence, operation }: { me: Me; scope: ComputerScope; presence: ComputerPresence; operation: ComputerOperation }): Promise<ComputerRequestEnvelope> =>
  sealComputerRequest({ scope, computer: presence, operation, sender: await reader(me), devices: me.devices, now: Date.now() }));

/** The computer's answer to our request: checked against the request we sent, then opened. */
export const openReply = call(async ({ me, request, reply }: { me: Me; request: ComputerRequestEnvelope; reply: ComputerReplyEnvelope }) => {
  const sender = await reader(me);
  return openComputerReply({ request, reply, holder: sender.holder, devices: me.devices, trust: "gateway" });
});
