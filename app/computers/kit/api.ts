// nectere stand-in for packages/kit/src/api.ts: only the device directory types the vendored files use.
export type HolderKind = "device" | "passkey" | "recovery_code";

export interface E2eDevice {
  id: string;
  name: string;
  kind?: HolderKind;
  encryptionKey: string;
  signingKey: string | null;
  state: "pending" | "trusted" | "revoked";
  approvedBy: string | null;
  approvalSignature: string | null;
  createdAt: string;
  approvedAt: string | null;
  revokedAt: string | null;
}
