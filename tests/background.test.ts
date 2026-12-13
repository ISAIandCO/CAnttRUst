import { beforeEach, describe, expect, it, vi } from "vitest";
import { readFileSync } from "node:fs";
import { X509Certificate } from "node:crypto";
const tls = vi.hoisted(() => ({ inspect: vi.fn() }));
vi.mock("../src/adapters/firefox/tls-inspector", () => ({ inspectTls: tls.inspect }));
let headers: (details: any) => Promise<any>;
let before: (details: any) => void;
let message: (input: any, sender: any) => Promise<any>;
let stored: any;
const listener = () => ({ addListener: vi.fn() });
const details = (type = "main_frame", url = "https://bad.test/path", tabId = 1) => ({ type, url, tabId, requestId: crypto.randomUUID(), incognito: false });
const cert = (name: string) => {
  const rawDER = name.endsWith("pem") ? new X509Certificate(readFileSync(new URL(`fixtures/${name}`, import.meta.url))).raw : readFileSync(new URL(`fixtures/${name}`, import.meta.url));
  return { rawDER, derSha256: new X509Certificate(rawDER).fingerprint256.replaceAll(":", "").toLowerCase(), subject: "fixture", issuer: "fixture" };
};
const chain = [cert("check-russian-trusted-leaf.der"), cert("russian-trusted-sub-ca.der"), cert("russian-trusted-root-ca.pem")];
async function request(d = details()) { before(d); return headers(d); }
const sender = (page: string, tabId = 1) => ({ id: "test", url: `moz-extension://test/${page}.html`, tab: { id: tabId, incognito: false } });
beforeEach(async () => {
  vi.resetModules(); stored = {};
  tls.inspect.mockReset().mockResolvedValue({ state: "secure", certificates: chain });
  vi.stubGlobal("browser", {
    storage: { local: { get: async () => stored, set: vi.fn(async (value) => { stored = value; }) } },
    webRequest: { onHeadersReceived: { addListener: vi.fn((fn) => { headers = fn; }) }, onBeforeRequest: { addListener: vi.fn((fn) => { before = fn; }) }, onBeforeRedirect: listener(), onCompleted: listener(), onErrorOccurred: listener() },
    browserAction: { setBadgeText: vi.fn(async () => {}) },
    tabs: { onRemoved: listener(), onUpdated: listener(), query: async () => [{ id: 1, incognito: false }], reload: vi.fn(async () => {}) },
    runtime: { id: "test", onConnect: listener(), getURL: (path: string) => `moz-extension://test/${path}`, onMessage: { addListener: (fn: any) => { message = fn; } } }
  });
  await import("../src/adapters/firefox/background");
});
describe("request integration", () => {
  it("registers every HTTPS resource type", () => {
    expect(browser.webRequest.onHeadersReceived.addListener).toHaveBeenCalledWith(expect.any(Function), { urls: ["https://*/*"] }, ["blocking"]);
  });
  it.each(["sub_frame", "script", "xmlhttprequest", "image", "stylesheet"])("cancels %s without redirecting it", async (type) => {
    expect(await request(details(type))).toEqual({ cancel: true });
    expect(await message({ type: "popup:get" }, sender("popup"))).toMatchObject({ blocked: 1, resources: [{ status: "blocked" }] });
  });
  it("redirects main frames and binds warning reads/actions to the originating tab", async () => {
    const result = await request();
    const eventId = new URLSearchParams(new URL(result.redirectUrl).hash.slice(1)).get("event");
    expect(await message({ type: "warning:get", eventId }, sender("warning", 2))).toBe(null);
    await expect(message({ type: "warning:continue", eventId }, sender("warning", 2))).rejects.toThrow();
    expect(await message({ type: "warning:get", eventId }, sender("warning"))).not.toHaveProperty("originalUrl");
    await message({ type: "warning:continue", eventId }, sender("warning"));
    expect(await request(details("script"))).toEqual({ cancel: true });
    expect(await request()).toEqual({});
    expect(await request()).toHaveProperty("redirectUrl");
  });
  it("does not accept pages whose names merely start with warning.html", async () => {
    await expect(message({ type: "warning:get" }, { ...sender("warning"), url: "moz-extension://test/warning.html.evil" })).rejects.toThrow();
  });
  it("shows TLS API failure and empty chains as unavailable", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    tls.inspect.mockRejectedValueOnce(new Error("API failed"));
    expect(await request()).toEqual({});
    expect(await message({ type: "popup:get" }, sender("popup"))).toMatchObject({ unavailable: 1, main: { status: "unavailable" } });
    tls.inspect.mockResolvedValueOnce({ certificates: [] });
    await request();
    expect(await message({ type: "popup:get" }, sender("popup"))).toMatchObject({ main: { status: "unavailable" } });
    vi.restoreAllMocks();
  });
  it("zone and CT exceptions do not disable the other rule", async () => {
    const { addAllowedHost } = await import("../src/state/settings");
    await addAllowedHost("bad.test", "ct", "session");
    expect(await request()).toHaveProperty("redirectUrl");
    await addAllowedHost("bad.test", "zone", "session");
    expect(await request()).toEqual({});
    await addAllowedHost("zone.test", "zone", "session");
    tls.inspect.mockResolvedValue({ certificates: [chain[2], chain[2]] });
    expect(await request(details("script", "https://zone.test/a"))).toEqual({ cancel: true });
  });
  it("ignores diagnostics from an old navigation finishing after a new one", async () => {
    let resolve: (value: unknown) => void = () => {};
    tls.inspect.mockReturnValueOnce(new Promise((done) => { resolve = done; }));
    const first = request();
    await vi.waitFor(() => expect(tls.inspect).toHaveBeenCalled());
    before(details("main_frame", "http://new.test/"));
    resolve({ certificates: chain }); await first;
    expect(await message({ type: "popup:get" }, sender("popup"))).toMatchObject({ blocked: 0, resources: [] });
  });
  it("keeps diagnostics bounded without losing block counts", async () => {
    for (let i = 0; i < 30; i++) await request(details("script", `https://host${i}.test/`));
    const state = await message({ type: "popup:get" }, sender("popup"));
    expect(state.blocked).toBe(30); expect(state.resources).toHaveLength(20);
  });
});


describe("simple popup exceptions", () => {
  it("adds selected blocked hosts atomically and reloads once", async () => {
    await request(details("script", "https://one.test/a"));
    await request(details("script", "https://two.test/b"));
    await message({ type: "popup:allow", tabId: 1, hosts: ["one.test", "two.test"], scope: "all", duration: "permanent" }, sender("popup"));
    expect(stored.settings.allowlist.map((entry: any) => entry.host)).toEqual(["one.test", "two.test"]);
    expect(browser.tabs.reload).toHaveBeenCalledTimes(1);
  });
  it("rejects a stale tab or unobserved domain without adding any exception", async () => {
    await request(details("script", "https://one.test/a"));
    const input = { type: "popup:allow", tabId: 1, hosts: ["one.test", "unobserved.test"], scope: "all", duration: "permanent" };
    await expect(message(input, sender("popup"))).rejects.toThrow();
    await expect(message({ ...input, tabId: 2, hosts: ["one.test"] }, sender("popup"))).rejects.toThrow();
    expect(stored.settings).toBeUndefined();
    expect(browser.tabs.reload).not.toHaveBeenCalled();
  });
  it("retains bulk candidates beyond the 20 diagnostic entries and excludes ordinary CA resources", async () => {
    for (let i = 0; i < 30; i++) await request(details("script", `https://host${i}.test/a`));
    tls.inspect.mockResolvedValue({ certificates: [chain[0]] });
    for (let i = 0; i < 30; i++) await request(details("script", `https://ordinary${i}.test/a`));
    const state = await message({ type: "popup:get" }, sender("popup"));
    expect(state.blockedHosts).toHaveLength(30);
    expect(state.resources).toHaveLength(20);
    expect(state.resources.every((item: any) => item.status === "blocked")).toBe(true);
  });
  it("caps the badge at 99+ while retaining the exact count", async () => {
    for (let i = 0; i < 100; i++) {
      await request(details("script"));
      if ([0, 98, 99].includes(i)) expect(browser.browserAction.setBadgeText).toHaveBeenLastCalledWith({ tabId: 1, text: i === 99 ? "99+" : String(i + 1) });
    }
    expect(await message({ type: "popup:get" }, sender("popup"))).toMatchObject({ blocked: 100 });
  });
});

describe("certificate-bound request handling", () => {
  const sub = chain[1]!.derSha256;
  const site = chain[0]!.derSha256;
  const add = async (sha256: string, zones: string[]) => {
    const certificate = { sha256, isCA: sha256 === sub, subject: "same", issuer: "same", from: "2020-01-01", until: "2030-01-01" };
    return message({ type: "user:add", certificate, zones }, sender("options"));
  };
  const warn = async (sha256: string) => {
    const { redirectUrl } = await request();
    const eventId = new URLSearchParams(new URL(redirectUrl).hash.slice(1)).get("event");
    expect(await message({ type: "warning:get", eventId }, sender("warning"))).toMatchObject({ matchedCaSha256: sha256 });
    return eventId;
  };

  it("checks all matching rules and never presents missing SCT as successful CT", async () => {
    await add(sub, ["test"]);
    await add(site, ["other.test"]);
    tls.inspect.mockResolvedValue({ certificates: chain.slice(0, 2) });
    expect(await request(details("image"))).toEqual({ cancel: true });
    const eventId = await warn(site);
    await message({ type: "warning:allow", scope: "zone", duration: "hour", eventId }, sender("warning"));
    expect(await request()).toEqual({});
    expect(browser.browserAction.setBadgeText).toHaveBeenLastCalledWith({ tabId: 1, text: "" });
    await message({ type: "user:edit", sha256: sub, enabled: true, zones: ["example.org"] }, sender("options"));
    await warn(sub);
    await message({ type: "user:edit", sha256: sub, enabled: false, zones: ["example.org"] }, sender("options"));
    expect(await request()).toEqual({});
    expect((await message({ type: "options:get" }, sender("options"))).allowlist).toEqual([]);
  });

  it("keeps the built-in policy first and scopes every one-time confirmation to its certificate", async () => {
    await add(sub, ["other.test"]);
    const first = await warn(chain[2]!.derSha256);
    await message({ type: "warning:continue", eventId: first }, sender("warning"));
    const second = await warn(sub);
    await message({ type: "warning:continue", eventId: second }, sender("warning"));
    expect(await request()).toEqual({});
    await warn(chain[2]!.derSha256);
    tls.inspect.mockResolvedValue({ certificates: [chain[1], chain[2]] });
    await message({ type: "user:allow", sha256: sub, pattern: "bad.ru", duration: "permanent" }, sender("options"));
    expect(await request(details("script", "https://bad.ru"))).toEqual({ cancel: true });
    expect((await message({ type: "popup:get" }, sender("popup"))).resources[0]).toMatchObject({ reason: "missing_embedded_sct" });
  });

  it("cannot reuse a user bypass on a changed chain or authorize a different certificate from the popup", async () => {
    await add(sub, ["corp"]);
    await add(site, ["org"]);
    tls.inspect.mockResolvedValue({ certificates: [chain[1]] });
    await message({ type: "warning:continue", eventId: await warn(sub) }, sender("warning"));
    tls.inspect.mockResolvedValue({ certificates: [chain[0]] });
    await warn(site);
    const input = { type: "popup:allow", hosts: ["bad.test"], scope: "zone", duration: "permanent", tabId: 1 };
    await expect(message(input, sender("popup"))).rejects.toThrow();
    await expect(message({ ...input, userSha256: sub }, sender("popup"))).rejects.toThrow();
    await message({ ...input, userSha256: site }, sender("popup"));
    expect(await request()).toEqual({});
    tls.inspect.mockResolvedValue({ certificates: chain });
    await warn(chain[2]!.derSha256);
    const { addAllowedHost } = await import("../src/state/settings");
    await addAllowedHost("bad.test", "all", "session");
    await warn(sub);
  });

  it("rejects user rule access from web pages, warnings and popup", async () => {
    for (const page of ["warning", "popup", "options.html.fake"]) {
      await expect(message({ type: "user:list" }, sender(page))).rejects.toThrow();
    }
    await expect(message({ type: "user:delete", sha256: site }, { url: "https://example.test/" })).rejects.toThrow();
  });
});

it("never extends the first one-time grant while waiting at the next warning", async () => {
  vi.useFakeTimers();
  try {
    const { addRule } = await import("../src/state/user-rules");
    await addRule({ sha256: chain[1]!.derSha256, subject: "sub", issuer: "root", isCA: true, from: "2020", until: "2030" }, ["corp"]);
    const warning = async () => new URLSearchParams(new URL((await request()).redirectUrl).hash.slice(1)).get("event");
    await message({ type: "warning:continue", eventId: await warning() }, sender("warning"));
    const second = await warning();
    vi.advanceTimersByTime(60_001);
    await message({ type: "warning:continue", eventId: second }, sender("warning"));
    expect(await message({ type: "warning:get", eventId: await warning() }, sender("warning"))).toMatchObject({ matchedCaSha256: chain[2]!.derSha256 });
  } finally { vi.useRealTimers(); }
});

it("limits issuer lookup to the exact leaf, secure main frame, same privacy mode and a single response", async () => {
  const postMessage = vi.fn();
  const onDisconnect = listener();
  const connect = vi.mocked(browser.runtime.onConnect.addListener).mock.calls[0]![0];
  const port = { sender: sender("options"), name: "issuer:" + chain[0]!.derSha256, onDisconnect, postMessage, disconnect: vi.fn() };
  connect({ ...port, sender: sender("popup") } as any);
  expect(port.disconnect).toHaveBeenCalledOnce();
  connect(port as any);
  await request(details("script"));
  await request({ ...details(), incognito: true });
  tls.inspect.mockResolvedValueOnce({ state: "secure", certificates: chain.slice(1) });
  await request();
  tls.inspect.mockResolvedValueOnce({ state: "broken", certificates: chain });
  await request();
  expect(postMessage).not.toHaveBeenCalled();
  await request();
  await request();
  expect(postMessage).toHaveBeenCalledExactlyOnceWith(chain[1]!.rawDER);
  onDisconnect.addListener.mock.calls[0]![0]();
});
