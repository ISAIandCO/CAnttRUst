import { beforeEach, describe, expect, it, vi } from "vitest";
import { readFileSync } from "node:fs";
import { X509Certificate } from "node:crypto";
import { inspectFiles, MAX_INPUT } from "../src/core/user-certificate";
import { checkZone, dnsName, parseZones } from "../src/core/user-policy";
import { normalizeHostname } from "../src/core/hostname";

const fixture = (name: string) => readFileSync(new URL("fixtures/" + name, import.meta.url));
const root = fixture("russian-trusted-root-ca.pem");
const ca = fixture("russian-trusted-sub-ca.der");
const leaf = fixture("check-russian-trusted-leaf.der");
const pem = (der: Buffer) => Buffer.from(new X509Certificate(der).toString() + "\n");
const hash = (der: Buffer) => new X509Certificate(der).fingerprint256.replaceAll(":", "").toLowerCase();

describe("local X.509 import", () => {
  it("uses the complete DER, deduplicates PEM and DER and distinguishes an issuer from a root", async () => {
    const { certificates, issuerSha256 } = await inspectFiles([Buffer.concat([pem(leaf), pem(ca), root]), ca]);
    expect(certificates.map((c) => c.sha256)).toEqual([hash(leaf), hash(ca), hash(root)]);
    expect(certificates.map((c) => c.isCA)).toEqual([false, true, true]);
    expect(issuerSha256).toBe(hash(ca));
    expect(certificates[1]!.subject).toContain("Russian Trusted Sub CA");
  });
  it("never infers an issuer from a name, incomplete chain or ambiguous signature", async () => {
    const flipped = (source: Buffer) => {
      const copy = Buffer.from(source);
      copy[copy.length - 1] = copy.at(-1)! ^ 1;
      return copy;
    };
    for (const files of [[leaf], [leaf, root], [flipped(leaf), ca], [leaf, ca, flipped(ca)]]) {
      expect((await inspectFiles(files)).issuerSha256).toBeUndefined();
    }
  });
  it("rejects malformed, oversized, mixed key/cert, truncated and trailing data", async () => {
    for (const bytes of [Buffer.alloc(0), Buffer.alloc(MAX_INPUT + 1), Buffer.from("-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----"),
      Buffer.concat([root, Buffer.from("-----BEGIN PRIVATE KEY-----")]), ca.subarray(0, -1), Buffer.concat([ca, Buffer.of(0)])]) {
      await expect(inspectFiles([bytes])).rejects.toThrow("X.509");
    }
  });
});

describe("independent user rules", () => {
  let disk: Record<string, unknown>;
  beforeEach(() => {
    vi.resetModules();
    disk = { settings: { schema: 1, enabled: true, ctMode: "hardened", allowlist: [] } };
    vi.stubGlobal("browser", { storage: { local: { get: async () => structuredClone(disk),
      set: vi.fn(async (value) => { Object.assign(disk, structuredClone(value)); }) } } });
  });
  it("rejects unsafe zone syntax and normalizes IDNs", () => {
    expect(parseZones([".ПРИМЕР.рф", "пример.рф."])).toEqual(["xn--e1afmkfd.xn--p1ai"]);
    expect(() => parseZones([])).toThrow();
    for (const name of ["*.test", "*", "x..y", "x/y", "x\\y", "127.1", "localhost", "[::1]", "1.2.3.4", "https://x", "x@a.test", "a%2eb", "x:99", "-a.test"]) {
      expect(() => parseZones([name])).toThrow();
    }
    expect(() => dnsName("*.*.com", true)).toThrow();
  });
  it("keeps duplicate names separate, rejects duplicates and built-ins, scopes wildcard grants", async () => {
    const api = await import("../src/state/user-rules");
    const [a, b, builtin] = (await inspectFiles([ca, leaf, root])).certificates;
    await Promise.all([api.addRule(a!, ["corp.test"]), api.addRule({ ...b!, subject: a!.subject }, ["other.test"])]);
    await expect(api.addRule(a!, ["test"])).rejects.toThrow("уже");
    await expect(api.addRule(builtin!, ["test"])).rejects.toThrow("Минцифры");
    const [first, second] = await api.allowUserHosts(a!.sha256, ["*.sub.test"], "permanent", false, true);
    for (const name of ["corp.test", "www.corp.test", "one.two.sub.test"]) {
      const host = normalizeHostname("https://" + name);
      expect(checkZone(first!, host, false)).not.toBe("user_block");
      expect(checkZone(second!, host, false)).toBe("user_block");
    }
    for (const name of ["sub.test", "evilcorp.test", "ev il.test", "evilsub.test", "corp.test.com", "127.0.0.1", "localhost"]) {
      expect(checkZone(first!, normalizeHostname("https://" + name), false)).toBe("user_block");
    }
    await api.removeUserException(a!.sha256, "*.sub.test", false);
    await api.editRule(a!.sha256, ["com"], false);
    await api.deleteRule(b!.sha256);
    expect(await api.listRules()).toMatchObject([{ enabled: false, zones: ["com"], exceptions: [] }]);
  });
  it("survives legacy imports and restarts, isolates session, private and expiring grants", async () => {
    const api = await import("../src/state/user-rules");
    const settings = await import("../src/state/settings");
    const cert = (await inspectFiles([ca])).certificates[0]!;
    await api.addRule(cert, ["test"]);
    await api.allowUserHosts(cert.sha256, ["a.com"], "hour", false);
    await api.allowUserHosts(cert.sha256, ["s.com"], "session", false);
    const [rule] = await api.allowUserHosts(cert.sha256, ["p.com"], "permanent", true);
    expect(checkZone(rule!, normalizeHostname("https://p.com"), true)).toBe("user_exception");
    expect(checkZone(rule!, normalizeHostname("https://p.com"), false)).toBe("user_block");
    expect(JSON.stringify(disk)).not.toMatch(/"(p|s)\.com"/);
    expect((await api.clearPrivateUserExceptions())[0]!.exceptions).toHaveLength(2);
    expect((await settings.getSettings()).ctMode).toBe("hardened");
    await settings.importSettings({ schema: 1, enabled: true, allowlist: [], userCertificates: [] });
    vi.resetModules();
    const restarted = await import("../src/state/user-rules");
    expect((await restarted.listRules())[0]?.exceptions).toMatchObject([{ pattern: "a.com" }]);
    vi.useFakeTimers();
    try {
      vi.setSystemTime(Date.now() + 3600001);
      expect((await restarted.listRules())[0]!.exceptions).toEqual([]);
      expect(checkZone(rule!, normalizeHostname("https://a.com"), false)).toBe("user_block");
    } finally { vi.useRealTimers(); }
  });
  it("does not grant exceptions on failed storage writes", async () => {
    const api = await import("../src/state/user-rules");
    const cert = (await inspectFiles([ca])).certificates[0]!;
    await api.addRule(cert, ["test"]);
    vi.mocked(browser.storage.local.set).mockRejectedValueOnce(new Error("quota"));
    await expect(api.allowUserHosts(cert.sha256, ["example.org"], "permanent", false)).rejects.toThrow("quota");
    expect((await api.listRules())[0]!.exceptions).toEqual([]);
  });
});
