import { normalizeHostname } from "../../core/hostname";
import type { TabStatus } from "../../state/tab-status";
import { reasonText } from "../status-text";
const byId = <T extends HTMLElement>(id: string): T => document.getElementById(id) as T;
let tabId: number;
const picker = byId<HTMLSelectElement>("policy");
const choices: HTMLInputElement[] = [];
byId("options").addEventListener("click", () => void browser.runtime.openOptionsPage());
const fail = (error: unknown): void => { byId("error").textContent = error instanceof Error ? error.message : "Действие не удалось"; };
function updateSelection(): void {
  const count = choices.filter((input) => input.checked).length;
  const button = byId<HTMLButtonElement>("allow");
  button.disabled = count === 0;
  button.textContent = count ? `Разрешить выбранные (${count}) и перезагрузить` : "Выберите домены";
  const all = byId<HTMLInputElement>("select-all");
  all.checked = count > 0 && count === choices.length;
  all.indeterminate = count > 0 && count < choices.length;
}
byId<HTMLInputElement>("select-all").addEventListener("change", (event) => {
  for (const input of choices) input.checked = (event.currentTarget as HTMLInputElement).checked;
  updateSelection();
});
byId("exceptions").addEventListener("submit", async (event) => {
  event.preventDefault();
  const hosts = choices.filter((input) => input.checked).map((input) => input.value);
  if (!hosts.length) return;
  byId<HTMLButtonElement>("allow").disabled = true;
  try {
    await browser.runtime.sendMessage({ type: "popup:allow", tabId, hosts, userSha256: picker.value || undefined,
      scope: byId<HTMLSelectElement>("scope").value, duration: byId<HTMLSelectElement>("duration").value });
    window.close();
  } catch (error) { fail(error); updateSelection(); }
});
void browser.runtime.sendMessage({ type: "popup:get" }).then((state: TabStatus & { enabled: boolean; tabId: number }) => {
  tabId = state.tabId;
  const allItems = [state.main, ...state.resources].filter((item) => item !== undefined).filter((item) => item.ca && item.status !== "other_ca");
  const userIds = new Set([...(state.userBlocks ?? []).map((b) => b.sha256), ...allItems.flatMap((item) => item.userSha256 ? [item.userSha256] : [])]);
  if (!userIds.size || state.blockedHosts.length || allItems.some((item) => !item.userSha256)) picker.add(new Option("Минцифры", ""));
  for (const id of userIds) {
    const name = allItems.find((item) => item.userSha256 === id)?.ca ?? "Пользовательский сертификат";
    picker.add(new Option(id.slice(0, 12) + " · " + name, id));
  }
  byId("policy-picker").hidden = !userIds.size;
  const show = () => {
    const id = picker.value || undefined;
    picker.title = id ?? "Минцифры";
    const scope = byId<HTMLSelectElement>("scope");
    scope.value = id ? "zone" : "all";
    scope.disabled = Boolean(id);
    byId("requests").replaceChildren();
    byId("error").textContent = "";
    choices.length = 0;
    const items = allItems.filter((item) => item.userSha256 === id);
    const blocked = new Set(id ? state.userBlocks?.filter((b) => b.sha256 === id).map((b) => b.host) : state.blockedHosts);
    const hosts = [...new Set([...blocked, ...items.map((item) => item.host)])];
    byId("summary").textContent = !state.enabled ? "Защита отключена. Включите её в настройках и перезагрузите вкладку."
      : userIds.size ? `Всего заблокировано во вкладке: ${state.blocked}. Исключения действуют только для выбранного сертификата.`
      : hosts.length ? `Соединения через отслеживаемый CA Минцифры. Заблокировано: ${state.blocked}.`
      : "Соединений через отслеживаемый CA Минцифры не обнаружено. Если страница была открыта до установки расширения, перезагрузите её.";
    if (state.enabled && state.unavailable) byId("summary").textContent += ` Не удалось проверить соединений: ${state.unavailable}.`;
    for (const host of hosts) {
      const row = document.createElement("section");
      const label = document.createElement("label");
      label.className = "host-choice";
      const title = document.createElement("strong"); title.textContent = host;
      if (state.enabled && blocked.has(host) && normalizeHostname(`https://${host}`).kind === "dns") {
        const input = document.createElement("input"); input.type = "checkbox"; input.value = host;
        input.addEventListener("change", updateSelection); choices.push(input); label.append(input);
      }
      label.append(title); row.append(label);
      const matches = items.filter((item) => item.host === host);
      const text = document.createElement("p");
      const reasons = [...new Set(matches.map((item) => reasonText(item.reason)))];
      const operators = [...new Set(matches.flatMap((item) => item.operators ?? []))];
      if (operators.length) reasons.push(`Операторы CT: ${operators.join(", ")}`);
      text.textContent = reasons.join(" · ") || "Соединение заблокировано";
      row.append(text); byId("requests").append(row);
    }
    byId("exception").hidden = !choices.length;
    byId("selection").hidden = !choices.length;
    if (choices.length === 1) choices[0]!.checked = true;
    updateSelection();
  };
  picker.addEventListener("change", show);
  show();
}).catch(fail);
