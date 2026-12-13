import { inspectFiles, MAX_INPUT, type CertificateInfo } from "../../core/user-certificate";
import type { UserRule } from "../../core/user-policy";
import policy from "../../policy/protected-cas.json";
import { normalizeSha256 } from "../../core/fingerprint";

const el = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
const zones = (value: string) => value.trim().split(/[,;\s]+/).filter(Boolean);
const title = (cert: CertificateInfo) => (cert.isCA ? "ЦС" : "Сайт") + " · " + cert.sha256.slice(0, 12) + " · " + cert.subject;
const errorText = (error: unknown) => error instanceof Error ? error.message : "Не удалось выполнить действие.";

function info(cert: CertificateInfo): HTMLElement {
  const list = document.createElement("dl");
  const date = (value: string) => new Date(value).toLocaleDateString();
  for (const [label, value] of Object.entries({
    "Владелец": cert.subject, "Издатель": cert.issuer, "Срок действия": date(cert.from) + " — " + date(cert.until), "SHA-256": cert.sha256
  })) {
    const row = document.createElement("div");
    const key = document.createElement("dt");
    key.textContent = label;
    const text = document.createElement("dd");
    text.textContent = value;
    row.append(key, text);
    list.append(row);
  }
  return list;
}

export function setupCertificates(): () => Promise<void> {
  const panel = el<HTMLDetailsElement>("user-panel");
  const preview = el<HTMLFormElement>("preview");
  const files = el<HTMLInputElement>("cert-files");
  const select = el<HTMLSelectElement>("candidate");
  const notice = el("user-status");
  const add = el<HTMLButtonElement>("add-cert");
  const input = el<HTMLInputElement>("new-zones");
  let rules: UserRule[] = [];
  let candidates: CertificateInfo[] = [];
  let generation = 0;
  let leafFile: Uint8Array | undefined;
  let lookup: browser.runtime.Port | undefined;
  const lookupButton = el<HTMLButtonElement>("lookup");
  const lookupStatus = el("lookup-status");

  function stopLookup(): void {
    lookup?.disconnect();
    lookup = undefined;
    lookupButton.disabled = false;
    lookupStatus.textContent = "";
  }

  lookupButton.addEventListener("click", () => {
    if (!leafFile || !candidates[0]) return;
    const original = leafFile;
    const version = generation;
    const port = browser.runtime.connect({ name: "issuer:" + candidates[0].sha256 });
    lookup = port;
    lookupButton.disabled = true;
    lookupStatus.textContent = "В течение двух минут откройте или перезагрузите сайт в другой вкладке этого окна. При точном совпадении сертификата Firefox предоставит издателя. Защита должна быть включена.";
    port.onDisconnect.addListener(() => {
      if (lookup !== port) return;
      lookup = undefined;
      lookupButton.disabled = false;
      lookupStatus.textContent = "Поиск завершён. Совпадающая цепочка не получена.";
    });
    port.onMessage.addListener(async (issuer) => {
      if (lookup !== port) return;
      stopLookup();
      try {
        if (!(issuer instanceof Uint8Array)) throw new Error("Нет данных издателя.");
        const result = await inspectFiles([original, issuer]);
        if (version !== generation) return;
        const cert = result.certificates.find((c) => c.sha256 === result.issuerSha256);
        if (!cert) throw new Error("Подтвердить подпись не удалось. Импортируйте сертификат ЦС напрямую.");
        candidates.push(cert);
        select.add(new Option(title(cert), cert.sha256));
        select.value = cert.sha256;
        lookupButton.hidden = true;
        el("issuer-hint").textContent = "Подпись сайта проверена. Выбран издатель из цепочки Firefox. Сверьте его отпечаток.";
        showCandidate();
      } catch (error) { if (version === generation) lookupStatus.textContent = errorText(error); }
    });
  });

  function showCandidate(): void {
    const cert = candidates[select.selectedIndex];
    if (!cert) {
      add.disabled = true;
      notice.textContent = "Выберите сертификат из списка.";
      return;
    }
    el("preview-info").replaceChildren(info(cert));
    const builtin = policy.cas.some((ca) => ca.rootDerSha256.some((h) => normalizeSha256(h) === cert.sha256));
    const duplicate = rules.find((r) => r.sha256 === cert.sha256);
    const attach = duplicate && !duplicate.derBase64;
    if (input.disabled) input.value = "";
    input.disabled = Boolean(attach);
    add.textContent = attach ? "Сохранить сертификат для экспорта" : "Добавить и включить";
    if (attach) {
      add.disabled = false;
      input.value = duplicate.zones.join(", ");
      notice.textContent = "Найдено старое правило. Настройки и исключения сохранятся.";
      return;
    }
    add.disabled = builtin || Boolean(duplicate);
    notice.textContent = builtin ? "Этот ЦС уже защищён встроенной политикой Минцифры." : duplicate ? "Сертификат уже добавлен." : "";
  }

  function card(rule: UserRule): HTMLDetailsElement {
    const root = el<HTMLTemplateElement>("rule").content.firstElementChild!.cloneNode(true) as HTMLDetailsElement;
    const sha256 = rule.sha256;
    root.querySelector("summary")!.textContent = (rule.enabled ? "Включён" : "Отключён") + " · " + title(rule);
    root.querySelector(".info")!.append(info(rule));
    if (!rule.derBase64) root.querySelector(".info")!.append("Сохранён только отпечаток. Чтобы включить сам сертификат в JSON, выберите его файл повторно.");
    const active = root.querySelector<HTMLInputElement>("[name=active]")!;
    active.checked = rule.enabled;
    const names = root.querySelector<HTMLInputElement>("[name=zones]")!;
    names.value = rule.zones.join(", ");
    const feedback = root.querySelector<HTMLElement>(".feedback")!;
    const apply = async (type: string, data = {}) => {
      try {
        const next: UserRule[] = await browser.runtime.sendMessage({ type, sha256, ...data });
        rules = next;
        const updated = next.find((item) => item.sha256 === sha256);
        if (!updated) {
          root.remove();
          notice.textContent = "Сертификат и его исключения удалены.";
        } else {
          const replacement = card(updated);
          replacement.open = true;
          if (type !== "user:edit") {
            replacement.querySelector<HTMLInputElement>("[name=active]")!.checked = active.checked;
            replacement.querySelector<HTMLInputElement>("[name=zones]")!.value = names.value;
          }
          replacement.querySelector(".feedback")!.textContent = type === "user:edit" ? "Настройки сохранены." : "Исключения обновлены.";
          root.replaceWith(replacement);
        }
        updateCount();
      } catch (error) { feedback.textContent = errorText(error); }
    };
    root.querySelector(".edit")!.addEventListener("submit", (event) => {
      event.preventDefault();
      void apply("user:edit", { enabled: active.checked, zones: zones(names.value) });
    });
    root.querySelector(".delete")!.addEventListener("click", () => {
      if (confirm("Удалить сертификат и все его исключения?\n" + title(rule))) void apply("user:delete");
    });
    const list = root.querySelector("ul")!;
    for (const entry of rule.exceptions) {
      const row = document.createElement("li");
      const remove = document.createElement("button");
      remove.textContent = "Удалить";
      remove.addEventListener("click", () => void apply("user:remove", { pattern: entry.pattern, incognito: entry.incognito }));
      const term = entry.expiresAt ? "до " + new Date(entry.expiresAt).toLocaleString() : entry.session ? "сессия" : "постоянно";
      row.append(entry.pattern + " · " + term + (entry.incognito ? " · приватно" : ""), remove);
      list.append(row);
    }
    root.querySelector(".add-exception")!.addEventListener("submit", (event) => {
      event.preventDefault();
      const form = new FormData(event.currentTarget as HTMLFormElement);
      void apply("user:allow", { pattern: String(form.get("pattern")).trim(), duration: form.get("duration") });
    });
    return root;
  }

  function updateCount(): void {
    el("user-count").textContent = rules.length ? "(" + rules.length + ")" : "";
    if (!preview.hidden) showCandidate();
  }
  function reset(): void {
    generation++;
    stopLookup();
    lookupButton.hidden = true;
    leafFile = undefined;
    candidates = [];
    preview.hidden = true;
    select.replaceChildren();
    input.value = files.value = notice.textContent = "";
    el("preview-info").replaceChildren();
  }
  async function load(batch: File[]): Promise<void> {
    reset();
    panel.open = true;
    const version = generation;
    try {
      if (batch.length > 16 || batch.reduce((sum, file) => sum + file.size, 0) > MAX_INPUT) throw new Error("Выберите до 16 файлов общим размером до 256 КиБ.");
      const bytes = await Promise.all(batch.map(async (file) => new Uint8Array(await file.arrayBuffer())));
      const result = await inspectFiles(bytes);
      if (generation !== version) return;
      candidates = result.certificates;
      if (bytes.length === 1 && candidates.length === 1 && !candidates[0]!.isCA) {
        leafFile = bytes[0];
        lookupButton.hidden = false;
      }
      select.replaceChildren(...candidates.map((cert) => new Option(title(cert), cert.sha256)));
      if (result.issuerSha256) select.value = result.issuerSha256;
      else if (candidates.length > 1) select.selectedIndex = -1;
      el("issuer-hint").textContent = result.issuerSha256 ? "Выбран ЦС, подписавший сертификат сайта. Сверьте отпечаток перед добавлением."
        : candidates.some((cert) => !cert.isCA) ? "Однозначно подтвердить издателя не удалось. Для его определения добавьте сертификат сайта вместе с ЦС. При выборе сайта контролируется только этот сертификат до его замены."
        : "Сверьте отпечаток с данными владельца ЦС. Импорт не добавляет доверия в Firefox.";
      preview.hidden = false;
      showCandidate();
    } catch (error) { if (generation === version) notice.textContent = errorText(error); }
    if (generation === version) panel.scrollIntoView({ block: "nearest" });
  }
  files.addEventListener("change", () => { if (files.files?.length) void load(Array.from(files.files)); });
  document.addEventListener("dragover", (event) => {
    if (!event.dataTransfer?.types.includes("Files")) return;
    event.preventDefault();
    panel.open = true;
    el("drop").classList.add("dragging");
  });
  document.addEventListener("dragleave", (event) => { if (!event.relatedTarget) el("drop").classList.remove("dragging"); });
  document.addEventListener("drop", (event) => {
    event.preventDefault();
    el("drop").classList.remove("dragging");
    if (event.dataTransfer?.files.length) void load(Array.from(event.dataTransfer.files));
  });
  select.addEventListener("change", showCandidate);
  el("cancel-cert").addEventListener("click", reset);
  preview.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (add.disabled) return;
    const certificate = candidates[select.selectedIndex];
    if (!certificate) return;
    try {
      if (input.disabled) {
        await browser.runtime.sendMessage({ type: "user:attach", sha256: certificate.sha256, derBase64: certificate.derBase64 });
        reset();
        await refresh();
        notice.textContent = "Сертификат сохранён для экспорта.";
        return;
      }
      rules = await browser.runtime.sendMessage({ type: "user:add", certificate, zones: zones(input.value) });
      reset();
      el("rules").append(card(rules.find((rule) => rule.sha256 === certificate.sha256)!));
      updateCount();
      notice.textContent = "Контроль включён. Перезагрузите открытые страницы.";
    } catch (error) { notice.textContent = errorText(error); }
  });
  async function refresh(): Promise<void> {
    rules = await browser.runtime.sendMessage({ type: "user:list" });
    el("rules").replaceChildren(...rules.map(card));
    updateCount();
  }
  void refresh().catch((error) => { notice.textContent = errorText(error); });
  return refresh;
}
