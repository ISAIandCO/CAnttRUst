import { beforeEach, expect, it, vi } from "vitest";
import { readFileSync } from "node:fs";
import { inspectFiles } from "../src/core/user-certificate";
import { checkZone } from "../src/core/user-policy";
import { normalizeHostname } from "../src/core/hostname";

const fixture = (name: string) => readFileSync(new URL("fixtures/" + name, import.meta.url));
const der = fixture("russian-trusted-sub-ca.der");
const [ca, leaf, root] = (await inspectFiles([der, fixture("check-russian-trusted-leaf.der"), fixture("russian-trusted-root-ca.pem")])).certificates;
let disk: Record<string, unknown>;
let settings: typeof import("../src/state/settings");
let users: typeof import("../src/state/user-rules");
async function restart() {
  vi.resetModules();
  settings = await import("../src/state/settings");
  users = await import("../src/state/user-rules");
}
beforeEach(async () => {
  disk = {};
  vi.stubGlobal("browser", { storage: { local: { get: async () => structuredClone(disk),
    set: vi.fn(async (value) => { Object.assign(disk, structuredClone(value)); }) } } });
  await restart();
});

it("restores both policies, public DER, disabled rules, IDNs, masks and exact exception expiry on a fresh profile", async () => {
  await settings.updateSettings({ ctMode: "hardened" });
  await settings.addAllowedHost("builtin.example", "ct", "hour");
  await settings.addAllowedHost("session.example", "zone", "session");
  await settings.addAllowedHost("private.example", "zone", "permanent", true);
  await users.addRule(ca!, ["пример.рф", "corp.example"]);
  await users.allowUserHosts(ca!.sha256, ["*.vendor.example"], "permanent", false, true);
  await users.allowUserHosts(ca!.sha256, ["one.example"], "hour", false);
  await users.allowUserHosts(ca!.sha256, ["private.example"], "hour", true);
  await users.allowUserHosts(ca!.sha256, ["session.example"], "session", false);
  await users.addRule(leaf!, ["other.example"]);
  await users.editRule(leaf!.sha256, ["other.example"], false);
  const json = JSON.stringify(await settings.exportSettings());
  expect(json).not.toMatch(/(private|session)\.example/);
  const backup = JSON.parse(json);
  expect(backup.schema).toBe(2);
  expect(backup.userCertificates[0].derBase64).toBe(der.toString("base64"));
  expect(backup.userCertificates[0].exceptions).toHaveLength(2);
  expect(backup.userCertificates[1].enabled).toBe(false);
  disk = {};
  await restart();
  await settings.importSettings(backup);
  await restart();
  expect(await settings.exportSettings()).toEqual(backup);
  const [a, b] = await users.listRules();
  const host = normalizeHostname("https://a.vendor.example");
  expect(checkZone(a!, host, false)).toBe("user_exception");
  expect(checkZone(b!, host, false)).toBe("user_block");
  expect(settings.isAllowed(await settings.getSettings(), "builtin.example", "ct")).toBe(true);
  vi.useFakeTimers();
  try {
    vi.advanceTimersByTime(3600001);
    await settings.importSettings(backup);
    expect((await settings.getSettings()).allowlist).toEqual([]);
    expect((await users.listRules())[0]!.exceptions.map((e) => e.pattern)).toEqual(["*.vendor.example"]);
  } finally { vi.useRealTimers(); }
});

it("keeps 0.1.4 rules across a legacy import, backs up metadata, and attaches matching DER without changing policy", async () => {
  const { derBase64, ...old } = ca!;
  disk.userCertificates = [{ ...old, enabled: false, zones: ["old.example"], exceptions: [{ pattern: "a.test", session: false, incognito: false }] }];
  await settings.importSettings({ schema: 1, enabled: true, ctMode: "hardened", allowlist: [{ type: "exact-host", host: "legacy.example" }] });
  const backup = await settings.exportSettings();
  expect(backup.allowlist[0]!.scope).toBe("all");
  expect(backup.userCertificates).toEqual([{ ...(disk.userCertificates as object[])[0], derBase64: null }]);
  await users.deleteRule(old.sha256);
  await settings.importSettings(JSON.parse(JSON.stringify(backup)));
  await expect(users.attachCertificate(old.sha256, leaf!.derBase64!)).rejects.toThrow();
  await users.attachCertificate(old.sha256, derBase64!);
  expect((await settings.exportSettings()).userCertificates).toEqual([{ ...backup.userCertificates[0], derBase64 }]);
});

it("never partially applies invalid, oversized, duplicate or untrusted rules and preserves caches on disk failure", async () => {
  await users.addRule(ca!, ["test"]);
  const before = await settings.exportSettings();
  const saved = structuredClone(disk);
  const rule = before.userCertificates[0]!;
  const changes = { ...before, enabled: false };
  for (const userCertificates of [null, undefined, [rule, rule], [{ ...rule, sha256: leaf!.sha256 }], [{ ...rule, derBase64: "not DER" }], [{ ...rule, derBase64: undefined }],
    [{ ...rule, ...root }], [{ ...rule, zones: ["*.com"] }], [{ ...rule, zones: [] }], [{ ...rule, enabled: "false" }],
    [{ ...rule, exceptions: [{ pattern: "*", session: false, incognito: false }] }],
    [{ ...rule, exceptions: [{ pattern: "test", session: false, incognito: true }] }],
    [{ ...rule, exceptions: [{ pattern: "test", session: true, incognito: false }] }],
    [{ ...rule, exceptions: [{ pattern: "test", session: false, incognito: false, expiresAt: "never" }] }],
    Array(101).fill(rule)]) {
    await expect(settings.importSettings({ ...changes, userCertificates })).rejects.toThrow();
  }
  await expect(settings.importSettings({ ...changes, schema: 99 })).rejects.toThrow();
  await expect(settings.importSettings({ ...changes, allowlist: [{ host: "bad" }] })).rejects.toThrow();
  vi.mocked(browser.storage.local.set).mockRejectedValueOnce(new Error("quota"));
  await expect(settings.importSettings({ ...changes, userCertificates: [] })).rejects.toThrow("quota");
  expect(disk).toEqual(saved);
  expect(await settings.exportSettings()).toEqual(before);
  await settings.importSettings({ ...changes, userCertificates: [] });
  expect(await users.listRules()).toEqual([]);
  expect((await settings.getSettings()).enabled).toBe(false);
});

it("serializes concurrent edits around a complete backup larger than legacy JSON", async () => {
  await users.addRule(ca!, ["corp.example"]);
  const hosts = Array.from({ length: 1000 }, (_, i) => String(i) + "." + ("a".repeat(60) + ".").repeat(3) + "b".repeat(50));
  const [, , backup] = await Promise.all([users.allowUserHosts(ca!.sha256, hosts, "permanent", false),
    settings.addAllowedHost("builtin.test"), settings.exportSettings()]);
  expect(JSON.stringify(backup).length).toBeGreaterThan(256 * 1024);
  expect(backup.allowlist).toHaveLength(1);
  await users.deleteRule(ca!.sha256);
  await Promise.all([settings.importSettings(backup), users.editRule(ca!.sha256, ["new.test"], true)]);
  const [restored] = await users.listRules();
  expect(restored!.zones).toEqual(["new.test"]);
  expect(restored!.exceptions.map((e) => e.pattern)).toEqual(hosts);
});
