import type { CertificateSnapshot } from "../../core/types";

// One explicit, temporary lookup per settings page. No log of visited sites or background fetches.
const lookups = new Map<browser.runtime.Port, { sha256: string; incognito: boolean; expires: number }>();

export function watchIssuer(port: browser.runtime.Port): void {
  const sha256 = port.name.slice("issuer:".length);
  if (!/^issuer:[a-f0-9]{64}$/.test(port.name) || !port.sender?.tab) {
    port.disconnect();
    return;
  }
  const timeout = setTimeout(() => {
    lookups.delete(port);
    port.disconnect();
  }, 120_000);
  lookups.set(port, { sha256, incognito: Boolean(port.sender.tab.incognito), expires: Date.now() + 120_000 });
  port.onDisconnect.addListener(() => {
    clearTimeout(timeout);
    lookups.delete(port);
  });
}

export function offerIssuer(chain: CertificateSnapshot[], incognito: boolean): void {
  if (!lookups.size || chain.length < 2) return;
  for (const [port, lookup] of lookups) {
    if (lookup.incognito !== incognito || lookup.expires <= Date.now() || lookup.sha256 !== chain[0]!.derSha256) continue;
    lookups.delete(port);
    try {
      // The settings page verifies the signature against the original file before offering the CA.
      port.postMessage(chain[1]!.rawDER);
    } catch { /* Settings page closed during the request. */ }
  }
}
