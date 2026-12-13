import { checkZone } from "../../core/user-policy";
import type { CertificateInfo } from "../../core/user-certificate";
import { addRule, allowUserHosts, attachCertificate, clearPrivateUserExceptions, deleteRule, editRule, listRules, removeUserException, userRules } from "../../state/user-rules";
import caPolicyJson from "../../policy/protected-cas.json";
import ctListJson from "../../policy/ct/yandex-nuc-log-list.json";
import { matchProtectedCA } from "../../core/ca";
import { verifyEmbeddedScts, type CtLog } from "../../core/ct";
import { isHostInAllowedZones, normalizeHostname } from "../../core/hostname";
import type { CtMode, ExceptionScope, ExceptionDuration, ProtectedCa, SecurityEvent, OneTimeGrant } from "../../core/types";
import { clearTabBypasses, consumeBypass, createBypass } from "../../state/bypass";
import { addEvent, clearTabEvents, forgetEvent, getEvent, publicEvent } from "../../state/events";
import { addAllowedHost, addAllowedHosts, clearPrivateExceptions, exportSettings, getSettings, importSettings, isAllowed, removeAllowedHost, updateSettings } from "../../state/settings";
import { badgeText, forgetTab, getTabStatus, recordStatus, resetTab, tabEpoch, type RequestStatus } from "../../state/tab-status";
import { offerIssuer, watchIssuer } from "./issuer-lookup";
import { inspectTls } from "./tls-inspector";

const protectedCas = caPolicyJson.cas as ProtectedCa[];
const ctLogs: CtLog[] = ctListJson.operators.flatMap((operator) => operator.logs.map((log) => ({
  operator: operator.name,
  description: log.description,
  key: log.key,
  logId: log.log_id,
  startInclusive: Date.parse(log.temporal_interval.start_inclusive),
  endExclusive: Date.parse(log.temporal_interval.end_exclusive),
  state: { name: Object.keys(log.state)[0]!, since: Date.parse(Object.values(log.state)[0]!.timestamp) }
})));

function warningRedirect(event: SecurityEvent): browser.webRequest.BlockingResponse {
  return { redirectUrl: `${browser.runtime.getURL("warning.html")}#event=${encodeURIComponent(event.id)}` };
}

async function onHeadersReceived(details: browser.webRequest._OnHeadersReceivedDetails): Promise<browser.webRequest.BlockingResponse> {
  const host = normalizeHostname(details.url);
  if (host.kind === "invalid") return {};
  const epoch = requestEpochs.get(details.requestId) ?? tabEpoch(details.tabId);
  const report = (result: Omit<RequestStatus, "host" | "type">): void => {
    const state = recordStatus(details.tabId, epoch, { host: host.ascii, type: details.type, ...result });
    if (state) void browser.browserAction.setBadgeText({ tabId: details.tabId,
      text: badgeText(state) }).catch(() => undefined);
  };
  const incognito = Boolean(details.incognito);
  const target = { tabId: details.tabId, incognito, host: host.ascii, originalUrl: details.url };
  let grants: OneTimeGrant[] = [];
  type EventData = Omit<SecurityEvent, "id" | "timestamp" | "reason">;
  let checking: EventData | undefined;
  const block = (event: Omit<SecurityEvent, "id" | "timestamp">): browser.webRequest.BlockingResponse => {
    report({ status: "blocked", reason: event.ctSummary?.status ?? event.reason, ca: event.matchedCaId,
      ...(event.userCertificate ? { userSha256: event.matchedCaSha256 } : {}) });
    return details.type === "main_frame" ? warningRedirect(addEvent({ ...event, previousGrants: grants })) : { cancel: true };
  };
  try {
    const settings = await getSettings();
    if (!settings.enabled) { report({ status: "disabled", reason: "disabled" }); return {}; }
    if (details.type === "main_frame") grants = consumeBypass(target);
    const { certificates, state } = await inspectTls(details.requestId);
    const leaf = certificates[0];
    if (!leaf) throw new Error("TLS certificate chain unavailable");
    if (details.type === "main_frame" && state === "secure") offerIssuer(certificates, incognito);
    const base = { ...target, leafSha256: leaf.derSha256, leafSubject: leaf.subject, leafIssuer: leaf.issuer };
    let result: Omit<RequestStatus, "host" | "type"> | undefined;

    // Always finish the built-in policy first. Its grants never authorize another certificate.
    const match = matchProtectedCA(certificates, protectedCas);
    if (match) {
      const ca = match.ca.id;
      checking = { ...base, matchedCaSha256: match.certificate.derSha256, matchedCaId: ca };
      if (grants.some((g) => g.sha256 === match.certificate.derSha256)) {
        result = { status: "exception", reason: "one_time", ca };
      } else {
        const zoneAllowed = isAllowed(settings, host.ascii, "zone", incognito);
        if (!zoneAllowed && (host.kind !== "dns" || !isHostInAllowedZones(host.ascii, match.ca.allowedDnsZones))) {
          return block({ ...checking, reason: "protected_ca_outside_zone" });
        }
        if (isAllowed(settings, host.ascii, "ct", incognito)) {
          result = { status: "exception", reason: "ct_exception", ca };
        } else {
          const verdict = await verifyEmbeddedScts(leaf.rawDER, certificates[1]?.rawDER, ctLogs, settings.ctMode);
          if (verdict.status !== "valid") return block({
            ...checking, reason: verdict.status === "indeterminate" ? "ct_indeterminate" : "ct_invalid",
            ctSummary: { status: verdict.reason, validOperators: [] }
          });
          result = { status: zoneAllowed ? "exception" : "valid", reason: zoneAllowed ? "zone_exception_ct_valid" : "ct_valid",
            ca, operators: [...new Set(verdict.validScts.map((sct) => sct.operator))] };
        }
      }
      checking = undefined;
    }

    const rules = await userRules();
    for (const rule of rules) {
      if (!rule.enabled || !certificates.some((cert) => cert.derSha256 === rule.sha256)) continue;
      checking = { ...base, matchedCaId: rule.subject, matchedCaSha256: rule.sha256, userCertificate: true };
      const reason = grants.some((g) => g.sha256 === rule.sha256) ? "one_time" : checkZone(rule, host, incognito);
      if (reason === "user_block") return block({ ...checking, reason });
      result ??= { status: reason === "user_zone" ? "valid" : "exception", reason, ca: rule.subject, userSha256: rule.sha256 };
    }
    report(result ?? { status: "other_ca", reason: "other_ca", ca: certificates.at(-1)!.subject });
    return {};
  } catch (error) {
    console.error("CAnttRUst request check failed", error);
    if (!checking) { report({ status: "unavailable", reason: "tls_unavailable" }); return {}; }
    if (checking.userCertificate) return block({ ...checking, reason: "user_block" });
    return block({ ...checking, reason: "ct_indeterminate", ctSummary: { status: "internal_error", validOperators: [] } });
  }
}

const requestEpochs = new Map<string, number>();
browser.webRequest.onBeforeRequest.addListener((details) => {
  if (details.type === "main_frame") {
    resetTab(details.tabId);
    if (details.tabId >= 0) void browser.browserAction.setBadgeText({ tabId: details.tabId, text: "" }).catch(() => undefined);
  }
  requestEpochs.set(details.requestId, tabEpoch(details.tabId));
}, { urls: ["http://*/*", "https://*/*"] });
const releaseRequest = (details: { requestId: string }): void => { requestEpochs.delete(details.requestId); };
browser.webRequest.onBeforeRedirect.addListener(releaseRequest, { urls: ["http://*/*", "https://*/*"] });
browser.webRequest.onCompleted.addListener(releaseRequest, { urls: ["http://*/*", "https://*/*"] });
browser.webRequest.onErrorOccurred.addListener(releaseRequest, { urls: ["http://*/*", "https://*/*"] });
browser.tabs.onRemoved.addListener(async (tabId) => {
  forgetTab(tabId);
  clearTabEvents(tabId);
  clearTabBypasses(tabId);
  if (!(await browser.tabs.query({})).some((tab) => tab.incognito)) await Promise.all([clearPrivateExceptions(), clearPrivateUserExceptions()]);
});

browser.tabs.onUpdated.addListener((tabId, change) => {
  if (change.url && !/^https?:/.test(change.url) && change.url.split(/[?#]/)[0] !== browser.runtime.getURL("warning.html")) {
    resetTab(tabId);
    void browser.browserAction.setBadgeText({ tabId, text: "" }).catch(() => undefined);
  }
});

browser.webRequest.onHeadersReceived.addListener(
  onHeadersReceived,
  { urls: ["https://*/*"] },
  ["blocking"]
);


function ownPage(sender: browser.runtime.MessageSender, page: "warning" | "options" | "popup"): boolean {
  return sender.id === browser.runtime.id && sender.url?.split(/[?#]/)[0] === browser.runtime.getURL(`${page}.html`);
}

browser.runtime.onConnect.addListener((port) => {
  if (port.sender && ownPage(port.sender, "options")) watchIssuer(port);
  else port.disconnect();
});

browser.runtime.onMessage.addListener(async (message: unknown, sender): Promise<unknown> => {
  if (!message || typeof message !== "object") throw new Error("Invalid message");
  const input = message as Record<string, unknown>;
  if (input.type === "warning:allow" || input.type === "popup:allow") {
    if (!["zone", "ct", "all"].includes(String(input.scope)) || !["session", "hour", "permanent"].includes(String(input.duration))) throw new Error("Некорректное исключение");
  }
  if (input.type === "warning:get" && ownPage(sender, "warning")) {
    const event = getEvent(String(input.eventId));
    return event && sender.tab?.id === event.tabId && Boolean(sender.tab.incognito) === event.incognito ? publicEvent(event) : null;
  }
  if ((input.type === "warning:continue" || input.type === "warning:allow") && ownPage(sender, "warning")) {
    const event = getEvent(String(input.eventId));
    if (!event || sender.tab?.id !== event.tabId || Boolean(sender.tab.incognito) !== event.incognito) throw new Error("Expired warning event");
    const grants = [...(event.previousGrants ?? [])];
    if (input.type === "warning:allow") {
      if (event.userCertificate) {
        if (input.scope !== "zone") throw new Error("Для этого сертификата доступно только исключение зоны.");
        await allowUserHosts(event.matchedCaSha256, [event.host], input.duration as ExceptionDuration, event.incognito);
      } else await addAllowedHost(event.host, input.scope as ExceptionScope, input.duration as ExceptionDuration, event.incognito);
    } else grants.push({ sha256: event.matchedCaSha256, expiresAt: Date.now() + 60_000 });
    // Keep previously confirmed checks only while stepping through successive warnings for this URL.
    forgetEvent(event.id);
    if (grants.length) createBypass({ tabId: event.tabId, incognito: event.incognito, host: event.host, originalUrl: event.originalUrl, grants });
    return { originalUrl: event.originalUrl };
  }
  if (ownPage(sender, "popup")) {
    const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
    if (tab?.id === undefined) throw new Error("Вкладка недоступна");
    const state = getTabStatus(tab.id);
    if (input.type === "popup:get") return { ...state, tabId: tab.id, enabled: (await getSettings()).enabled };
    if (input.type === "popup:allow") {
      const sha256 = input.userSha256;
      const candidates = sha256 === undefined ? state.blockedHosts
        : state.userBlocks?.filter((b) => b.sha256 === sha256).map((b) => b.host) ?? [];
      if (input.tabId !== tab.id || !Array.isArray(input.hosts) || !input.hosts.length || input.hosts.length > 1000
        || !input.hosts.every((host) => typeof host === "string" && candidates.includes(host))) throw new Error("Список блокировок изменился. Откройте меню заново.");
      if (typeof sha256 === "string") {
        if (input.scope !== "zone") throw new Error("Для этого сертификата доступно только исключение зоны.");
        await allowUserHosts(sha256, input.hosts as string[], input.duration as ExceptionDuration, Boolean(tab.incognito));
      } else await addAllowedHosts(input.hosts as string[], input.scope as ExceptionScope, input.duration as ExceptionDuration, Boolean(tab.incognito));
      await browser.tabs.reload(tab.id);
      return true;
    }
  }
  if (ownPage(sender, "options")) {
    const id = String(input.sha256);
    if (input.type === "user:list") return listRules();
    if (input.type === "user:add") return addRule(input.certificate as CertificateInfo, input.zones as string[]);
    if (input.type === "user:attach") return attachCertificate(id, input.derBase64 as string);
    if (input.type === "user:edit") return editRule(id, input.zones as string[], input.enabled !== false);
    if (input.type === "user:delete") return deleteRule(id);
    if (input.type === "user:allow") return allowUserHosts(id, [String(input.pattern)], input.duration as ExceptionDuration, Boolean(sender.tab?.incognito), true);
    if (input.type === "user:remove") return removeUserException(id, String(input.pattern), input.incognito === true);
    if (input.type === "options:get") return getSettings();
    if (input.type === "options:update") return updateSettings({ enabled: input.enabled === true, ctMode: input.ctMode as CtMode });
    if (input.type === "options:remove") return removeAllowedHost(String(input.id));
    if (input.type === "options:export") return exportSettings();
    if (input.type === "options:import") return importSettings(input.settings);
  }
  throw new Error("Unauthorized message");
});
