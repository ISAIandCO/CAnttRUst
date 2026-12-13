import { MAX_BACKUP_BYTES, type SettingsBackup } from "../core/backup";
import { serializeSettings } from "./storage-queue";
import { commitRules, listRules, parseBackupRules, persistentRules, USER_RULES_KEY } from "./user-rules";
import { normalizeHostname } from "../core/hostname";
import type { AllowlistEntry, CtMode, ExceptionScope, ExceptionDuration, Settings } from "../core/types";

const SESSION_ID = crypto.randomUUID();
const STORAGE_KEY = "settings";
export const DEFAULT_SETTINGS: Settings = { schema: 1, enabled: true, ctMode: "yandex-required", allowlist: [] };

function normalizeAllowlistHost(value: unknown): string | null {
  if (typeof value !== "string" || value.length > 253 || /[\s/@:?#]/.test(value)) return null;
  const host = normalizeHostname(`https://${value}`);
  return host.kind === "dns" ? host.ascii : null;
}

function validateEntry(value: unknown): AllowlistEntry | null {
  if (!value || typeof value !== "object") return null;
  const candidate = value as Partial<AllowlistEntry>;
  const host = normalizeAllowlistHost(candidate.host);
  if (!host || candidate.type !== "exact-host") return null;
  if (candidate.scope !== undefined && !["zone", "ct", "all"].includes(candidate.scope)) return null;
  if (candidate.expiresAt !== undefined && (!Number.isFinite(candidate.expiresAt) || candidate.expiresAt <= Date.now())) return null;
  if (candidate.sessionId !== undefined && candidate.sessionId !== SESSION_ID) return null;
  const createdAt = typeof candidate.createdAt === "string" && Number.isFinite(Date.parse(candidate.createdAt))
    ? candidate.createdAt
    : new Date().toISOString();
  const entry: AllowlistEntry = {
    id: typeof candidate.id === "string" && candidate.id.length <= 100 ? candidate.id : crypto.randomUUID(),
    type: "exact-host",
    host,
    createdAt,
    scope: candidate.scope ?? "all",
    incognito: candidate.incognito === true
  };
  if (candidate.expiresAt !== undefined) entry.expiresAt = candidate.expiresAt;
  if (candidate.sessionId !== undefined) entry.sessionId = candidate.sessionId;
  if (typeof candidate.note === "string" && candidate.note.length <= 256) entry.note = candidate.note;
  return entry;
}

export function parseSettings(value: unknown): Settings {
  if (!value || typeof value !== "object") return structuredClone(DEFAULT_SETTINGS);
  const candidate = value as Partial<Settings>;
  const mode: CtMode = candidate.ctMode === "hardened" ? "hardened" : "yandex-required";
  const unique = new Map<string, AllowlistEntry>();
  if (Array.isArray(candidate.allowlist)) {
    for (const value of candidate.allowlist.slice(0, 1000)) {
      const entry = validateEntry(value);
      if (entry) unique.set(`${entry.host}:${entry.scope}:${entry.incognito}`, entry);
    }
  }
  return { schema: 1, enabled: candidate.enabled !== false, ctMode: mode, allowlist: [...unique.values()] };
}

let current = structuredClone(DEFAULT_SETTINGS);
let ready: Promise<Settings> | undefined;

export function getSettings(): Promise<Settings> {
  ready ??= browser.storage.local.get(STORAGE_KEY).then((stored) => {
    current = parseSettings(stored[STORAGE_KEY]);
    return current;
  });
  return ready.then(() => parseSettings(current));
}

function persistentSettings(settings: Settings): Settings {
  return { ...settings, allowlist: settings.allowlist.filter((entry) => !entry.sessionId && !entry.incognito) };
}

function mutate(change: (settings: Settings) => Settings): Promise<Settings> {
  return serializeSettings(async () => {
    const next = parseSettings(change(await getSettings()));
    await browser.storage.local.set({ [STORAGE_KEY]: persistentSettings(next) });
    current = next;
    return structuredClone(next);
  });
}

export function updateSettings(patch: { enabled?: boolean; ctMode?: CtMode }): Promise<Settings> {
  return mutate((settings) => ({ ...settings, ...patch }));
}

export function addAllowedHost(host: string, scope: ExceptionScope = "all", duration: ExceptionDuration = "permanent", incognito = false): Promise<Settings> {
  return addAllowedHosts([host], scope, duration, incognito);
}

export function addAllowedHosts(hosts: string[], scope: ExceptionScope, duration: ExceptionDuration, incognito = false): Promise<Settings> {
  if (!Array.isArray(hosts) || !hosts.length || hosts.length > 1000) throw new Error("Выберите от 1 до 1000 доменов");
  const normalized = [...new Set(hosts.map((host) => {
    const value = normalizeAllowlistHost(host);
    if (!value) throw new Error("Разрешены только DNS-имена");
    return value;
  }))];
  if (!["zone", "ct", "all"].includes(scope) || !["session", "hour", "permanent"].includes(duration)) throw new Error("Некорректное исключение");
  return mutate((settings) => {
    const entries = normalized.map((host): AllowlistEntry => {
      const entry: AllowlistEntry = { id: crypto.randomUUID(), type: "exact-host", host,
        createdAt: new Date().toISOString(), scope, incognito };
      if (duration === "hour") entry.expiresAt = Date.now() + 3600_000;
      if (duration === "session" || incognito) entry.sessionId = SESSION_ID;
      return entry;
    });
    const remaining = settings.allowlist.filter((item) =>
      !(normalized.includes(item.host) && item.scope === scope && Boolean(item.incognito) === incognito));
    if (remaining.length + entries.length > 1000) throw new Error("Достигнут предел в 1000 исключений");
    return { ...settings, allowlist: [...remaining, ...entries] };
  });
}

export function removeAllowedHost(id: string): Promise<Settings> {
  return mutate((settings) => ({ ...settings, allowlist: settings.allowlist.filter((entry) => entry.id !== id) }));
}

export function clearPrivateExceptions(): Promise<Settings> {
  return mutate((settings) => ({ ...settings, allowlist: settings.allowlist.filter((entry) => !entry.incognito) }));
}

export function exportSettings(): Promise<SettingsBackup> {
  return serializeSettings(async () => ({
    ...persistentSettings(await getSettings()), schema: 2 as const,
    userCertificates: persistentRules(await listRules()).map((rule) => ({ ...rule, derBase64: rule.derBase64 ?? null }))
  }));
}

export function importSettings(value: unknown): Promise<Settings> {
  return serializeSettings(async () => {
    if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Неверный формат настроек.");
    const input = value as Record<string, unknown>;
    const full = input.schema === 2;
    if (!full && input.schema !== undefined && input.schema !== 1) throw new Error("Неизвестная версия настроек.");
    const limit = full ? MAX_BACKUP_BYTES : 256 * 1024;
    if (new TextEncoder().encode(JSON.stringify(value)).length > limit) throw new Error("Файл настроек слишком большой.");
    if (!Array.isArray(input.allowlist) || input.allowlist.length > 1000 ||
        ((full || input.enabled !== undefined) && typeof input.enabled !== "boolean") ||
        ((full || input.ctMode !== undefined) && input.ctMode !== "hardened" && input.ctMode !== "yandex-required")) {
      throw new Error("Некорректные параметры встроенной защиты.");
    }
    if (full) {
      for (const entry of input.allowlist) {
        if (typeof entry?.expiresAt === "number" && entry.expiresAt <= Date.now()) continue;
        if (!validateEntry(entry) || entry.sessionId !== undefined || entry.incognito !== false ||
            !["all", "zone", "ct"].includes(entry.scope)) throw new Error("Некорректное исключение встроенной защиты.");
      }
    }
    const next = persistentSettings(parseSettings(input));
    const rules = full ? await parseBackupRules(input.userCertificates) : undefined;
    // Finish any pending initial read, then publish both caches only after one successful write.
    await getSettings();
    await browser.storage.local.set({ [STORAGE_KEY]: next, ...(rules ? { [USER_RULES_KEY]: rules } : {}) });
    current = next;
    if (rules) commitRules(rules);
    return structuredClone(next);
  });
}

export function isAllowed(settings: Settings, host: string, scope: "zone" | "ct", incognito = false): boolean {
  return settings.allowlist.some((entry) => entry.host === host && Boolean(entry.incognito) === incognito
    && (entry.scope === undefined || entry.scope === "all" || entry.scope === scope)
    && (entry.expiresAt === undefined || entry.expiresAt > Date.now())
    && (entry.sessionId === undefined || entry.sessionId === SESSION_ID));
}
