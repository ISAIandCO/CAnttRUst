import { isHostInAllowedZones, normalizeHostname } from "./hostname";
import type { CertificateInfo } from "./user-certificate";
import type { NormalizedHost } from "./types";

export interface UserException {
  pattern: string;
  incognito: boolean;
  session: boolean;
  expiresAt?: number;
}

export interface UserRule extends CertificateInfo {
  enabled: boolean;
  zones: string[];
  exceptions: UserException[];
}

export function dnsName(input: string, wildcard = false): string {
  const pattern = wildcard && input.startsWith("*.");
  const value = pattern ? input.slice(2) : input;
  const host = normalizeHostname("https://" + value);
  if (!value || /[\s\x00-\x1f\x7f\\/@:?#%*]/.test(value) || host.kind !== "dns" || host.ascii.length > 253 ||
      !host.ascii.split(".").every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) {
    throw new Error("Укажите DNS-имя без протокола, пути, порта или IP.");
  }
  return (pattern ? "*." : "") + host.ascii;
}

export function parseZones(values: string[]): string[] {
  if (!Array.isArray(values) || !values.length || values.length > 100) throw new Error("Укажите от 1 до 100 разрешённых зон.");
  return [...new Set(values.map((value) => dnsName(value.replace(/^\./, ""))))];
}

export function checkZone(rule: UserRule, host: NormalizedHost, incognito: boolean): "user_zone" | "user_exception" | "user_block" {
  if (host.kind !== "dns") return "user_block";
  if (isHostInAllowedZones(host.ascii, rule.zones)) return "user_zone";
  for (const entry of rule.exceptions) {
    if (entry.incognito !== incognito || (entry.expiresAt !== undefined && entry.expiresAt <= Date.now())) continue;
    if (entry.pattern.startsWith("*.") ? host.ascii.endsWith(entry.pattern.slice(1)) : host.ascii === entry.pattern) return "user_exception";
  }
  return "user_block";
}
