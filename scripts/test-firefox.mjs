import { mkdtemp, readFile, writeFile, cp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { spawn, execFileSync } from "node:child_process";
import { createServer as httpServer } from "node:http";
import { createServer as httpsServer } from "node:https";
import { X509Certificate, createHash } from "node:crypto";
import { build } from "esbuild";
const root = new URL("../", import.meta.url).pathname;
const temp = await mkdtemp(join(tmpdir(), "canttrust-firefox-"));
let driver, session;
let driverLog = "";
const servers = [];
const webdriver = process.env.GECKODRIVER ?? "geckodriver";
const firefox = process.env.FIREFOX_BINARY;
const portServer = httpServer();
await new Promise((done) => portServer.listen(0, "127.0.0.1", done));
const driverPort = portServer.address().port;
await new Promise((done) => portServer.close(done));
async function api(path, body, method = "POST") {
  const response = await fetch(`http://127.0.0.1:${driverPort}${path}`, { method, ...(body === undefined ? {} : { body: JSON.stringify(body), headers: { "Content-Type": "application/json" } }), signal: AbortSignal.timeout(60_000) });
  const data = await response.json();
  if (!response.ok) throw new Error(JSON.stringify(data));
  return data.value;
}
async function listen(server) {
  servers.push(server);
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  return server.address().port;
}
try {
  async function certificate(name, keyOptions = ["rsa:2048"]) {
    const key = join(temp, `${name}.key`), cert = join(temp, `${name}.pem`);
    execFileSync("openssl", ["req", "-x509", "-newkey", ...keyOptions, "-nodes", "-days", "2", "-keyout", key, "-out", cert, "-subj", `/CN=${name}`, "-addext", "subjectAltName=DNS:a.test"], { stdio: "ignore" });
    const leafKey = join(temp, `${name}-leaf.key`), leafCert = join(temp, `${name}-leaf.pem`), csr = join(temp, `${name}.csr`), ext = join(temp, `${name}.ext`);
    execFileSync("openssl", ["req", "-newkey", "rsa:2048", "-nodes", "-keyout", leafKey, "-out", csr, "-subj", "/CN=a.test"], { stdio: "ignore" });
    await writeFile(ext, "subjectAltName=DNS:a.test\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n");
    execFileSync("openssl", ["x509", "-req", "-in", csr, "-CA", cert, "-CAkey", key, "-CAcreateserial", "-out", leafCert, "-days", "2", "-extfile", ext], { stdio: "ignore" });
    return { key: leafKey, cert: leafCert, root: cert };
  }
  const cert = await certificate("protected-test"), otherCert = await certificate("ordinary-test", ["ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"]);
  let scriptRequests = 0;
  function tlsResponse(req, res) {
    res.setHeader("Access-Control-Allow-Origin", "*");
    res.setHeader("Cache-Control", "public, max-age=3600");
    if (req.url.startsWith("/script")) { scriptRequests++; res.setHeader("Content-Type", "application/javascript"); res.end("document.documentElement.dataset.executed = 'yes';"); }
    else { res.setHeader("Content-Type", "text/html"); res.end("<!doctype html><title>TLS fixture</title><p>fixture</p>"); }
  }
  const tlsPort = await listen(httpsServer({ key: await readFile(cert.key), cert: await readFile(cert.cert) }, tlsResponse));
  const otherPort = await listen(httpsServer({ key: await readFile(otherCert.key), cert: await readFile(otherCert.cert) }, tlsResponse));
  const https = `https://a.test:${tlsPort}`, other = `https://a.test:${otherPort}`;
  let finish;
  const result = new Promise((done) => { finish = done; });
  const httpPort = await listen(httpServer((req, res) => {
    if (req.url === "/stats") { res.setHeader("Content-Type", "application/json"); res.end(JSON.stringify({ scriptRequests })); }
    else if (req.url === "/result") {
      let body = ""; req.on("data", (chunk) => { body += chunk; });
      req.on("end", () => { finish(JSON.parse(body)); res.end("ok"); });
    } else if (req.url === "/redirect") { res.writeHead(302, { Location: `${https}/page?redirect` }); res.end(); }
    else {
      res.setHeader("Content-Type", "text/html"); res.setHeader("Cache-Control", "no-store");
      res.end(`<!doctype html><title>Resource fixture</title><script src="${https}/script"></script><iframe src="${https}/frame"></iframe><script>fetch('${https}/fetch').then(()=>document.documentElement.dataset.fetchBlocked='no').catch(()=>document.documentElement.dataset.fetchBlocked='yes')</script>`);
    }
  }));
  const extension = join(temp, "extension");
  await cp(join(root, "dist/firefox"), extension, { recursive: true });
  const hash = createHash("sha256").update(new X509Certificate(await readFile(cert.root)).raw).digest("hex");
  await build({ absWorkingDir: root, entryPoints: ["tests/firefox/runner.ts"], outfile: join(extension, "background.js"), bundle: true, format: "iife", platform: "browser", target: "firefox142",
    define: { TEST_CONFIG: JSON.stringify({ http: `http://127.0.0.1:${httpPort}`, https, other }) },
    plugins: [{ name: "test-ca-only", setup(plugin) { plugin.onLoad({ filter: /protected-cas\.json$/ }, () => ({ loader: "json", contents: JSON.stringify({ cas: [{ id: "test-root", name: "test-root", rootDerSha256: [hash], allowedDnsZones: ["test"], allowIp: false, ctPolicy: "test" }] }) })); } }] });
  const xpi = join(temp, "test.xpi");
  execFileSync("python3", ["-c", "import sys,zipfile,pathlib; root=pathlib.Path(sys.argv[1]); z=zipfile.ZipFile(sys.argv[2],'w'); [z.write(p,p.relative_to(root)) for p in root.rglob('*') if p.is_file()]; z.close()", extension, xpi]);
  driver = spawn(webdriver, ["--port", String(driverPort)], { stdio: ["ignore", "pipe", "pipe"] });
  driver.on("error", (error) => { driverLog += String(error); });
  driver.stdout.on("data", (data) => { driverLog += data; }); driver.stderr.on("data", (data) => { driverLog += data; });
  let started = false;
  for (let i = 0; i < 100; i++) { try { await api("/status", undefined, "GET"); started = true; break; } catch { await new Promise((done) => setTimeout(done, 100)); } }
  if (!started) throw new Error(`geckodriver failed: ${driverLog}`);
  const created = await api("/session", { capabilities: { alwaysMatch: { browserName: "firefox", acceptInsecureCerts: false,
    "moz:firefoxOptions": { ...(firefox ? { binary: resolve(firefox) } : {}), args: ["-headless", "-remote-allow-system-access"], prefs: { "network.dns.localDomains": "a.test", "network.proxy.type": 0, "network.trr.mode": 5,
      "browser.download.folderList": 2, "browser.download.dir": temp, "browser.download.useDownloadDir": true,
      "browser.helperApps.neverAsk.saveToDisk": "application/json" } } } } });
  session = created.sessionId;
  await api(`/session/${session}/moz/context`, { context: "chrome" });
  for (const path of [cert.root, otherCert.root]) {
    const base64 = new X509Certificate(await readFile(path)).raw.toString("base64");
    await api(`/session/${session}/execute/sync`, { script: "Cc['@mozilla.org/security/x509certdb;1'].getService(Ci.nsIX509CertDB).addCertFromBase64(arguments[0], 'CT,C,C');", args: [base64] });
  }
  await api(`/session/${session}/moz/context`, { context: "content" });
  console.log(`Firefox ${created.capabilities.browserVersion}: local TLS integration tests`);
  await api(`/session/${session}/moz/addon/install`, { path: xpi, temporary: true });
  let timeout;
  const outcome = await Promise.race([result, new Promise((_, reject) => { timeout = setTimeout(() => reject(new Error(`Browser tests timed out\n${driverLog.slice(-5000)}`)), 90_000); })]).finally(() => clearTimeout(timeout));
  if (outcome.error) throw new Error(JSON.stringify(outcome));
  const handles = await api(`/session/${session}/window/handles`, undefined, "GET");
  await api(`/session/${session}/window`, { handle: handles.at(-1) });
  let ui;
  for (let i = 0; i < 50; i++) {
    ui = await api(`/session/${session}/execute/sync`, { script: "return {ready: document.getElementById('details')?.hidden === false, error: document.getElementById('error')?.textContent, scope: document.getElementById('scope')?.value, duration: document.getElementById('duration')?.value};", args: [] });
    if (ui.ready) break;
    await new Promise((done) => setTimeout(done, 100));
  }
  if (!ui.ready || ui.error || ui.scope !== "all" || ui.duration !== "permanent") throw new Error(`Warning UI failed: ${JSON.stringify(ui)}`);
  outcome.passed.push("warning UI receives bound event and defaults to a full exception");
  const optionsUrl = new URL("options.html", await api(`/session/${session}/url`, undefined, "GET")).href;
  await api(`/session/${session}/execute/sync`, { script: "document.getElementById('continue').click();", args: [] });
  let currentUrl;
  for (let i = 0; i < 50; i++) {
    currentUrl = await api(`/session/${session}/url`, undefined, "GET");
    if (currentUrl.startsWith(https)) break;
    await new Promise((done) => setTimeout(done, 100));
  }
  if (!currentUrl.startsWith(https)) throw new Error("Warning continue button did not navigate");
  outcome.passed.push("warning one-time continue button navigates successfully");
  // Drive the actual options and warning pages against the second, non-built-in TLS chain.
  const execute = (script, args = []) => api(`/session/${session}/execute/sync`, { script, args });
  const navigate = (url) => api(`/session/${session}/url`, { url });
  const waitFor = async (script, label) => {
    for (let i = 0; i < 80; i++) {
      if (await execute(script)) return;
      await new Promise((done) => setTimeout(done, 100));
    }
    throw new Error(label + " failed: " + await execute("return document.body.innerText.slice(-1200)"));
  };
  await navigate(optionsUrl);
  const input = await api(`/session/${session}/element`, { using: "css selector", value: "#cert-files" });
  const elementId = input["element-6066-11e4-a52e-4f735466cecf"];
  const upload = [otherCert.cert, otherCert.root].join("\n");
  await execute("document.getElementById('user-panel').open = true");
  const userHash = createHash("sha256").update(new X509Certificate(await readFile(otherCert.root)).raw).digest("hex");
  await api(`/session/${session}/element/${elementId}/value`, { text: otherCert.cert });
  await waitFor("return !document.getElementById('lookup').hidden", "leaf file picker");
  await execute("document.getElementById('lookup').click()");
  const settingsTab = await api(`/session/${session}/window`, undefined, "GET");
  const extra = await api(`/session/${session}/window/new`, { type: "tab" });
  await api(`/session/${session}/window`, { handle: extra.handle });
  await navigate(other + "/page?lookup");
  await api(`/session/${session}/window`, undefined, "DELETE");
  await api(`/session/${session}/window`, { handle: settingsTab });
  await waitFor("return document.getElementById('candidate').value === '" + userHash + "'", "live issuer verification");
  outcome.passed.push("exact leaf match and issuer verification from a real Firefox chain");
  await execute("document.getElementById('cancel-cert').click()");
  await api(`/session/${session}/element/${elementId}/value`, { text: upload });
  await waitFor("return !document.getElementById('preview').hidden", "PEM file picker");
  if (await execute("return document.getElementById('candidate').value") !== userHash) throw new Error("Wrong issuer suggested");
  await execute("document.getElementById('new-zones').value = 'test'; document.getElementById('add-cert').click()");
  await waitFor("return document.querySelectorAll('.rule').length === 1", "save user CA");
  await execute(`
    const dataTransfer = new DataTransfer();
    const der = Uint8Array.from(atob(arguments[0]), c => c.charCodeAt(0));
    dataTransfer.items.add(new File([der], 'duplicate.der'));
    document.body.dispatchEvent(new DragEvent('drop', { bubbles: true, cancelable: true, dataTransfer }));
  `, [new X509Certificate(await readFile(otherCert.root)).raw.toString("base64")]);
  await waitFor("return document.getElementById('add-cert').disabled && !document.getElementById('preview').hidden", "duplicate by DER drop");
  outcome.passed.push("PEM file selection, verified issuer and DER drag-and-drop duplicate");
  await navigate(other + "/page?allowed");
  await waitFor("return document.title === 'TLS fixture'", "user zone without SCT");
  await navigate(optionsUrl);
  await waitFor("return document.querySelector('.rule input[name=zones]')?.value === 'test'", "reopen settings");
  await execute(`
    document.querySelector('.rule').open = true;
    document.querySelector('.rule input[name=zones]').value = 'elsewhere.test';
    document.querySelector('.edit button').click();
  `);
  await waitFor("return document.querySelector('.feedback')?.textContent.includes('сохранены')", "edit user zone");
  await navigate(other + "/page?blocked");
  await waitFor("return document.getElementById('scope')?.disabled && document.getElementById('scope').value === 'zone'", "custom warning");
  if (await execute("return document.getElementById('root').textContent") !== userHash) throw new Error("Wrong warning fingerprint");
  await execute("document.getElementById('allow').click()");
  await waitFor("return document.title === 'TLS fixture'", "user exception");
  await navigate(https + "/page?still-protected");
  await waitFor("return document.getElementById('root')?.textContent === '" + hash + "'", "built-in unaffected by user exception");
  outcome.passed.push("user CA zone without SCT, updated zone, warning, scoped allow and built-in CT on same host");
  // Download the actual blob, delete the rule, restore it through the picker and retry TLS.
  await navigate(optionsUrl);
  await waitFor("return document.querySelectorAll('.rule li').length === 1", "saved exception");
  await execute("document.getElementById('export').click()");
  const backupPath = join(temp, "canttrust-settings.json");
  let backup;
  for (let i = 0; i < 80; i++) {
    try { backup = JSON.parse(await readFile(backupPath, "utf8")); break; }
    catch { await new Promise((done) => setTimeout(done, 100)); }
  }
  const saved = backup?.userCertificates?.[0];
  if (backup?.schema !== 2 || saved?.sha256 !== userHash || saved?.derBase64 !== new X509Certificate(await readFile(otherCert.root)).raw.toString("base64")
      || saved?.zones[0] !== "elsewhere.test" || saved?.exceptions[0]?.pattern !== "a.test") throw new Error("JSON export failed");
  await execute("document.getElementById('user-panel').open = true; document.querySelector('.rule').open = true; document.querySelector('.delete').click()");
  await api(`/session/${session}/alert/accept`, {});
  await waitFor("return !document.querySelector('.rule')", "delete before full restore");
  const picker = await api(`/session/${session}/element`, { using: "css selector", value: "#import" });
  const pickerId = picker["element-6066-11e4-a52e-4f735466cecf"];
  await api(`/session/${session}/element/${pickerId}/value`, { text: backupPath });
  for (let i = 0; i < 50; i++) {
    try { await api(`/session/${session}/alert/accept`, {}); break; }
    catch { await new Promise((done) => setTimeout(done, 100)); }
  }
  await waitFor("return document.querySelector('.rule li')?.textContent.includes('a.test') && document.querySelector('[name=zones]').value === 'elsewhere.test'", "JSON restore");
  const legacyPath = join(temp, "legacy.json");
  await writeFile(legacyPath, JSON.stringify({ schema: 1, enabled: true, ctMode: "hardened", allowlist: [] }));
  await api(`/session/${session}/element/${pickerId}/value`, { text: legacyPath });
  await waitFor("return document.getElementById('ct-mode').value === 'hardened' && document.querySelectorAll('.rule').length === 1", "legacy import");
  await navigate(other + "/page?restored");
  await waitFor("return document.title === 'TLS fixture'", "restored exception");
  await navigate(optionsUrl);
  await waitFor("return document.querySelector('.rule li')?.textContent.includes('a.test')", "persisted after legacy restore");
  outcome.passed.push("JSON download, full restore, legacy import and restored certificate exception");
  for (const test of outcome.passed) console.log(`PASS ${test}`);
} catch (error) {
  console.error(driverLog.slice(-6000));
  throw error;
} finally {
  if (session) await api(`/session/${session}`, undefined, "DELETE").catch(() => {});
  driver?.kill();
  for (const server of servers) { server.closeAllConnections(); server.close(); }
  await rm(temp, { recursive: true, force: true });
}
