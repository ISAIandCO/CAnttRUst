import type { Settings } from "./types";
import type { UserRule } from "./user-policy";

// Up to 100 public certificates, 10,000 zones and 100,000 exceptions.
export const MAX_BACKUP_BYTES = 64 * 1024 * 1024;

export type SettingsBackup = Omit<Settings, "schema"> & {
  schema: 2;
  // Explicit null distinguishes a legacy fingerprint-only record from a missing field.
  userCertificates: (Omit<UserRule, "derBase64"> & { derBase64: string | null })[];
};
