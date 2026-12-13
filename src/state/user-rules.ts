import { serializeSettings } from "./storage-queue";
import policy from "../policy/protected-cas.json";
import { normalizeSha256 } from "../core/fingerprint";
import { dnsName, parseZones, type UserRule, type UserException } from "../core/user-policy";
import { certificateFromBackup, type CertificateInfo } from "../core/user-certificate";
import type { ExceptionDuration } from "../core/types";

export const USER_RULES_KEY = "userCertificates";
const MAX_RULES = 100;
const MAX_EXCEPTIONS = 1000;
let cache: Promise<UserRule[]> | undefined;

function metadata(info: CertificateInfo): CertificateInfo {
  const { sha256, subject, issuer, isCA, from, until } = info;
  if (typeof sha256 !== "string" || !sha256 || normalizeSha256(sha256) !== sha256 ||
      typeof isCA !== "boolean" || ![subject, issuer, from, until].every((v) => typeof v === "string" && v.length <= 512) ||
      !Number.isFinite(Date.parse(from)) || !Number.isFinite(Date.parse(until))) throw new Error("Неверные данные сертификата.");
  if (policy.cas.some((ca) => ca.rootDerSha256.some((h) => normalizeSha256(h) === sha256))) {
    throw new Error("Этот сертификат уже защищён встроенной политикой Минцифры.");
  }
  return { sha256, subject, issuer, isCA, from, until,
    ...(typeof info.derBase64 === "string" ? { derBase64: info.derBase64 } : {}) };
}

function restore(value: unknown): UserRule[] {
  if (!Array.isArray(value)) return [];
  const rules = new Map<string, UserRule>();
  for (const raw of value.slice(0, MAX_RULES)) {
    try {
      const info = metadata(raw);
      const rule: UserRule = { ...info, enabled: raw.enabled !== false, zones: [], exceptions: [] };
      if (rules.has(info.sha256)) continue;
      rules.set(info.sha256, rule);
      rule.zones = parseZones(raw.zones);
      if (!Array.isArray(raw.exceptions)) continue;
      for (const entry of raw.exceptions.slice(0, MAX_EXCEPTIONS)) {
        if (entry?.session !== false || entry.incognito !== false ||
            (entry.expiresAt !== undefined && (!Number.isFinite(entry.expiresAt) || entry.expiresAt <= Date.now()))) continue;
        rule.exceptions.push({ pattern: dnsName(entry.pattern, true), session: false, incognito: false,
          ...(entry.expiresAt === undefined ? {} : { expiresAt: entry.expiresAt }) });
      }
    } catch { /* An invalid zone list leaves a known certificate restricted, with no grants. */ }
  }
  return [...rules.values()];
}

export function userRules(): Promise<readonly UserRule[]> {
  cache ??= browser.storage.local.get(USER_RULES_KEY).then((data) => restore(data[USER_RULES_KEY])).catch((error) => {
    cache = undefined;
    throw error;
  });
  return cache;
}

export async function listRules(): Promise<UserRule[]> {
  return (await userRules()).map((rule) => ({ ...rule,
    exceptions: rule.exceptions.filter((e) => e.expiresAt === undefined || e.expiresAt > Date.now()) }));
}

export function persistentRules(rules: UserRule[]): UserRule[] {
  return rules.map((rule) => ({ ...rule, exceptions: rule.exceptions.filter((e) =>
    !e.session && !e.incognito && (e.expiresAt === undefined || e.expiresAt > Date.now())) }));
}

// Unlike local recovery, a backup must pass validation in full before replacing either policy.
export async function parseBackupRules(value: unknown): Promise<UserRule[]> {
  if (!Array.isArray(value) || value.length > MAX_RULES) throw new Error("Некорректный список сертификатов.");
  const rules = new Map<string, UserRule>();
  for (const raw of value) {
    if (!raw || typeof raw.enabled !== "boolean" || !Array.isArray(raw.zones) ||
        !raw.zones.every((zone: unknown) => typeof zone === "string") ||
        !Array.isArray(raw.exceptions) || raw.exceptions.length > MAX_EXCEPTIONS) {
      throw new Error("Неверные настройки сертификата.");
    }
    const info = metadata(raw.derBase64 === null ? raw : await certificateFromBackup(raw.derBase64, raw.sha256));
    if (rules.has(info.sha256)) throw new Error("Сертификат повторяется в файле.");
    const zones = parseZones(raw.zones);
    const exceptions = new Map<string, UserException>();
    for (const entry of raw.exceptions) {
      if (entry?.session !== false || entry.incognito !== false || typeof entry.pattern !== "string" ||
          (entry.expiresAt !== undefined && (!Number.isSafeInteger(entry.expiresAt) || entry.expiresAt > 8640000000000000))) {
        throw new Error("Некорректное исключение сертификата.");
      }
      if (entry.expiresAt !== undefined && entry.expiresAt <= Date.now()) continue;
      const pattern = dnsName(entry.pattern, true);
      if (exceptions.has(pattern)) throw new Error("Исключение повторяется в правиле сертификата.");
      exceptions.set(pattern, { pattern, session: false, incognito: false,
        ...(entry.expiresAt === undefined ? {} : { expiresAt: entry.expiresAt }) });
    }
    rules.set(info.sha256, { ...info, enabled: raw.enabled, zones, exceptions: [...exceptions.values()] });
  }
  return [...rules.values()];
}

export function commitRules(rules: UserRule[]): void {
  cache = Promise.resolve(rules);
}

function change(edit: (rules: UserRule[]) => void | Promise<void>, memoryOnly = false): Promise<UserRule[]> {
  return serializeSettings(async () => {
    const next = structuredClone(await listRules());
    await edit(next);
    if (!memoryOnly) await browser.storage.local.set({ [USER_RULES_KEY]: persistentRules(next) });
    commitRules(next);
    return structuredClone(next);
  });
}

function find(rules: UserRule[], sha256: string): UserRule {
  const rule = rules.find((r) => r.sha256 === sha256);
  if (!rule) throw new Error("Сертификат удалён. Обновите страницу.");
  return rule;
}

export function addRule(info: CertificateInfo, zones: string[]): Promise<UserRule[]> {
  return change((rules) => {
    const cert = metadata(info);
    if (rules.some((r) => r.sha256 === cert.sha256)) throw new Error("Сертификат уже добавлен.");
    if (rules.length >= MAX_RULES) throw new Error("Достигнут предел в 100 сертификатов.");
    rules.push({ ...cert, enabled: true, zones: parseZones(zones), exceptions: [] });
  });
}

export function attachCertificate(sha256: string, derBase64: string): Promise<UserRule[]> {
  return change(async (rules) => {
    const rule = find(rules, sha256);
    if (rule.derBase64) throw new Error("Сертификат уже сохранён.");
    Object.assign(rule, await certificateFromBackup(derBase64, sha256));
  });
}

export function editRule(sha256: string, zones: string[], enabled: boolean): Promise<UserRule[]> {
  return change((rules) => {
    const rule = find(rules, sha256);
    rule.zones = parseZones(zones);
    rule.enabled = enabled;
  });
}

export function deleteRule(sha256: string): Promise<UserRule[]> {
  return change((rules) => { rules.splice(rules.indexOf(find(rules, sha256)), 1); });
}

export function allowUserHosts(sha256: string, hosts: string[], duration: ExceptionDuration, incognito: boolean, wildcard = false): Promise<UserRule[]> {
  return change((rules) => {
    const rule = find(rules, sha256);
    if (!hosts.length || hosts.length > MAX_EXCEPTIONS || !["hour", "session", "permanent"].includes(duration)) throw new Error("Неверные параметры исключения.");
    const patterns = new Set(hosts.map((host) => dnsName(host, wildcard)));
    const remaining = rule.exceptions.filter((e) => e.incognito !== incognito || !patterns.has(e.pattern));
    if (remaining.length + patterns.size > MAX_EXCEPTIONS) throw new Error("Достигнут предел в 1000 исключений для сертификата.");
    for (const pattern of patterns) {
      const entry: UserException = { pattern, incognito, session: incognito || duration === "session" };
      if (duration === "hour") entry.expiresAt = Date.now() + 3600_000;
      remaining.push(entry);
    }
    rule.exceptions = remaining;
  });
}

export function removeUserException(sha256: string, pattern: string, incognito: boolean): Promise<UserRule[]> {
  return change((rules) => {
    const rule = find(rules, sha256);
    rule.exceptions = rule.exceptions.filter((e) => e.pattern !== pattern || e.incognito !== incognito);
  });
}

export function clearPrivateUserExceptions(): Promise<UserRule[]> {
  return change((rules) => {
    for (const rule of rules) rule.exceptions = rule.exceptions.filter((e) => !e.incognito);
  }, true);
}
