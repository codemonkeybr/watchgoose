// watchgoose setup page: SD card config generator and Web Serial flasher.
// Everything runs in the browser; no form value is sent anywhere.
import { SamBA } from "./samba.js";
import { makeZip } from "./zip.js";

const $ = (id) => document.getElementById(id);
const form = $("config");
const WIO_VID = 0x2886, APP_PID = 0x802d, BOOT_PID = 0x002d;

// Files of the SD card that come with the site (copied from sdcard/ at build time).
const CARD_FILES = ["cves/bundle.jsonl", "cves/manifest.json", "cves/update.json", "cves/update.sig"];

// ---- time zones -------------------------------------------------------------------
// POSIX TZ strings: the firmware applies daylight saving rules itself.
const ZONES = [
  ["UTC-10 Hawaii", "HST10"],
  ["UTC-9 Alaska", "AKST9AKDT,M3.2.0,M11.1.0"],
  ["UTC-8 Pacific (US/Canada)", "PST8PDT,M3.2.0,M11.1.0"],
  ["UTC-7 Mountain (US/Canada)", "MST7MDT,M3.2.0,M11.1.0"],
  ["UTC-7 Arizona (no DST)", "MST7"],
  ["UTC-6 Central (US/Canada)", "CST6CDT,M3.2.0,M11.1.0"],
  ["UTC-6 all year (Saskatchewan, Mexico City)", "CST6"],
  ["UTC-5 Eastern (US/Canada)", "EST5EDT,M3.2.0,M11.1.0"],
  ["UTC-4 Atlantic (Canada)", "AST4ADT,M3.2.0,M11.1.0"],
  ["UTC-3 Brasília, Buenos Aires", "<-03>3"],
  ["UTC+0 London, Lisbon", "GMT0BST,M3.5.0/1,M10.5.0"],
  ["UTC+1 Central Europe", "CET-1CEST,M3.5.0,M10.5.0/3"],
  ["UTC+2 Eastern Europe", "EET-2EEST,M3.5.0/3,M10.5.0/4"],
  ["UTC+3 Moscow, Istanbul", "<+03>-3"],
  ["UTC+5:30 India", "IST-5:30"],
  ["UTC+8 China, Singapore, Perth", "<+08>-8"],
  ["UTC+9 Japan, Korea", "JST-9"],
  ["UTC+10 Sydney, Melbourne", "AEST-10AEDT,M10.1.0,M4.1.0/3"],
  ["UTC+12 New Zealand", "NZST-12NZDT,M9.5.0,M4.1.0/3"],
];
{
  const pick = form.tzpick, custom = pick.querySelector('[value="custom"]');
  for (const [label, tz] of ZONES) pick.insertBefore(new Option(label, tz), custom);
  pick.addEventListener("change", () => $("tzcustom").classList.toggle("hidden", pick.value !== "custom"));
}

// ---- alert targets ----------------------------------------------------------------
const FORMATS = {
  ntfy: { label: "ntfy (phone push)", fields: [["url", "Topic URL", "https://ntfy.sh/a-long-random-topic"], ["token", "Access token (optional)", ""]] },
  telegram: { label: "Telegram bot", fields: [["bot_token", "Bot token", "123456789:ABC…"], ["chat_id", "Chat id", "123456789"]] },
  opencanary: { label: "OpenCanary JSON (SIEM)", fields: [["url", "URL", "https://siem.example.org/ingest"], ["token", "Bearer token (optional)", ""]] },
  json: { label: "Plain JSON webhook", fields: [["url", "URL", "https://example.org/hook"], ["token", "Bearer token (optional)", ""]] },
};
const SEVERITIES = ["any", "low", "medium", "high", "critical"];

function addTarget() {
  const box = $("targets");
  if (box.children.length >= 4) return;
  const t = document.createElement("fieldset");
  t.className = "target";
  t.innerHTML = `<label>Send to <select data-k="format">${Object.entries(FORMATS)
      .map(([k, f]) => `<option value="${k}">${f.label}</option>`).join("")}</select></label>
    <div class="fields"></div>
    <label>Only from severity <select data-k="min_severity">${SEVERITIES
      .map((s) => `<option>${s}</option>`).join("")}</select></label>
    <button type="button" class="remove">Remove</button>`;
  const fields = t.querySelector(".fields");
  const draw = () => {
    const f = FORMATS[t.querySelector('[data-k="format"]').value];
    fields.innerHTML = "";
    for (const [key, label, placeholder] of f.fields) {
      const l = document.createElement("label");
      l.textContent = label + " ";
      const input = document.createElement("input");
      input.dataset.k = key;
      input.placeholder = placeholder;
      if (key.includes("token")) input.type = "password";
      l.append(input);
      fields.append(l);
    }
  };
  t.querySelector('[data-k="format"]').addEventListener("change", () => { draw(); render(); });
  t.querySelector(".remove").addEventListener("click", () => { t.remove(); render(); $("addTarget").disabled = false; });
  draw();
  box.append(t);
  $("addTarget").disabled = box.children.length >= 4;
  render();
}
$("addTarget").addEventListener("click", addTarget);

// ---- config files -----------------------------------------------------------------
const ports = (text, max) => text.split(/[\s,;]+/).map(Number)
  .filter((p) => Number.isInteger(p) && p > 0 && p < 65536).slice(0, max);
const num = (v) => (v === "" ? undefined : Number(v));

function configFiles() {
  const v = Object.fromEntries(new FormData(form));
  const wifi = { ssid: v.ssid || "", password: v.password || "" };

  const honeypot = {};
  if (v.name) honeypot.name = v.name;
  const tz = v.tzpick === "custom" ? (v.timezone || "").trim() : v.tzpick;
  if (tz) honeypot.timezone = tz;
  if (v.fixed.trim()) honeypot.fixed = ports(v.fixed, 3);
  if (v.rotate.trim()) honeypot.rotate = ports(v.rotate, 12);
  for (const k of ["rotate_minutes", "hold_minutes", "screen_sleep_minutes"]) {
    if (num(v[k]) !== undefined) honeypot[k] = num(v[k]);
  }
  // Cheap Yellow Display: written only when changed from the defaults.
  if (v.rotate_180) honeypot.rotate_180 = true;
  const touch = { swap_xy: !!v.swap_xy, flip_x: !!v.flip_x, flip_y: !!v.flip_y };
  if (!touch.swap_xy || !touch.flip_x || !touch.flip_y) honeypot.touch = touch;

  let alerts = null;
  const targets = [...$("targets").children].map((t) => {
    const a = {};
    for (const el of t.querySelectorAll("[data-k]")) {
      const val = el.value.trim();
      if (val && !(el.dataset.k === "min_severity" && val === "any")) a[el.dataset.k] = val;
    }
    return a;
  });
  if (targets.length) {
    alerts = {};
    if (v.name) alerts.name = v.name;
    if (num(v.max_per_hour) !== undefined) alerts.max_per_hour = num(v.max_per_hour);
    alerts.alerts = targets;
  }
  return { wifi, honeypot, alerts };
}

// Previews never show secrets.
const mask = (key, value) => (/password|token/.test(key) && value ? "••••••••" : value);
function render() {
  const { wifi, honeypot, alerts } = configFiles();
  $("out-wifi").textContent = JSON.stringify(wifi, mask, 2);
  $("out-honeypot").textContent = JSON.stringify(honeypot, null, 2);
  $("out-alerts").textContent = alerts ? JSON.stringify(alerts, mask, 2) : "(no alerts: file left out)";
}
form.addEventListener("input", render);
form.addEventListener("change", render);
render();

$("download").addEventListener("click", async () => {
  if (!form.reportValidity()) return;
  const status = $("downloadStatus");
  status.textContent = "Collecting the trap files…";
  try {
    const { wifi, honeypot, alerts } = configFiles();
    const enc = new TextEncoder();
    const files = [
      { name: "config/wifi.json", data: enc.encode(JSON.stringify(wifi) + "\n") },
      { name: "config/honeypot.json", data: enc.encode(JSON.stringify(honeypot, null, 2) + "\n") },
    ];
    if (alerts) files.push({ name: "config/alerts.json", data: enc.encode(JSON.stringify(alerts, null, 2) + "\n") });
    for (const name of CARD_FILES) {
      const r = await fetch("sdcard/" + name);
      if (!r.ok) throw new Error(`${name}: HTTP ${r.status}`);
      files.push({ name, data: new Uint8Array(await r.arrayBuffer()) });
    }
    const url = URL.createObjectURL(makeZip(files));
    const a = Object.assign(document.createElement("a"), { href: url, download: "watchgoose-sdcard.zip" });
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
    status.textContent = "Done. Extract it to the root of the card.";
  } catch (e) {
    status.textContent = "Failed: " + e.message;
  }
});

// ---- firmware ---------------------------------------------------------------------
let firmware = null;   // {name, data}

async function sha256hex(data) {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", data));
  return [...d].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function loadFirmware() {
  try {
    const info = await (await fetch("firmware/version.json")).json();
    const commit = info.commit.slice(0, 7);
    $("version").textContent = info.version.startsWith(commit) ? commit : `${info.version} (${commit})`;
    const r = await fetch("firmware/watchgoose-wio-main.bin");
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    const data = new Uint8Array(await r.arrayBuffer());
    const sums = await (await fetch("firmware/SHA256SUMS")).text();
    const want = /^([0-9a-f]{64})\s+\S*watchgoose-wio-main\.bin$/m.exec(sums);
    if (!want || want[1] !== (await sha256hex(data))) throw new Error("checksum does not match");
    firmware = { name: `watchgoose ${info.version}`, data };
  } catch (e) {
    $("version").textContent = `not available here (${e.message}); pick a .bin below`;
  }
}
loadFirmware();

$("binFile").addEventListener("change", async (ev) => {
  const f = ev.target.files[0];
  if (!f) return;
  firmware = { name: f.name, data: new Uint8Array(await f.arrayBuffer()) };
  log(`Using ${f.name} (${firmware.data.length} bytes, sha256 ${(await sha256hex(firmware.data)).slice(0, 16)}…)`);
});

// ---- flashing ---------------------------------------------------------------------
const logBox = $("log");
function log(line) { logBox.textContent += line + "\n"; logBox.scrollTop = logBox.scrollHeight; }
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const pidOf = (port) => port.getInfo().usbProductId;

if (!("serial" in navigator)) {
  $("noSerial").classList.remove("hidden");
  $("flashBtn").disabled = true;
}

// The running firmware restarts into the bootloader when its port is opened at
// 1200 baud and closed (the Arduino convention).
async function touch1200(port) {
  await port.open({ baudRate: 1200 });
  await port.setSignals({ dataTerminalReady: false });
  await port.close();
}

async function findBootPort(waitMs) {
  const end = Date.now() + waitMs;
  do {
    const port = (await navigator.serial.getPorts()).find((p) => pidOf(p) === BOOT_PID);
    if (port) return port;
    await sleep(150);
  } while (Date.now() < end);
  return null;
}

// The user's click on "Pick the bootloader port" (the browser only opens its port
// list from a click).
function askForBootPort() {
  return new Promise((resolve, reject) => {
    const btn = $("pickBoot");
    btn.classList.remove("hidden");
    btn.onclick = async () => {
      btn.classList.add("hidden");
      try {
        resolve(await navigator.serial.requestPort({ filters: [{ usbVendorId: WIO_VID, usbProductId: BOOT_PID }] }));
      } catch (e) { reject(e); }
    };
  });
}

async function flashPort(port) {
  await port.open({ baudRate: 921600, bufferSize: 16384 });
  const reader = port.readable.getReader(), writer = port.writable.getWriter();
  const transport = {
    write: (bytes) => writer.write(bytes),
    read: async () => { const { value, done } = await reader.read(); return done ? null : value; },
  };
  const bar = $("progress");
  bar.classList.remove("hidden");
  try {
    const samba = new SamBA(transport, { log });
    log("Bootloader: " + (await samba.connect()));
    const t0 = performance.now();
    let phase = "";
    await samba.flash(firmware.data, (done, total, p) => {
      if (p !== phase) { log(p === "write" ? "Writing…" : "Verifying…"); phase = p; }
      bar.value = (p === "write" ? 0.85 * done : 0.85 * total + 0.15 * done) / total;
    });
    log(`Written and verified ${firmware.data.length} bytes in ${((performance.now() - t0) / 1000).toFixed(1)} s.`);
    await samba.reset();
    log("Restarting the Wio. Done: the goose is on watch.");
  } finally {
    // The board drops off USB as it restarts: errors from here on mean nothing.
    await reader.cancel().catch(() => {});
    reader.releaseLock();
    writer.releaseLock();
    await port.close().catch(() => {});
  }
}

$("flashBtn").addEventListener("click", async () => {
  if (!firmware) { log("No firmware loaded: pick a .bin file below."); return; }
  const btn = $("flashBtn");
  btn.disabled = true;
  logBox.textContent = "";
  try {
    let port = (await navigator.serial.getPorts()).find((p) => pidOf(p) === BOOT_PID);
    if (!port) {
      log("Pick the Wio Terminal in the list.");
      port = await navigator.serial.requestPort({ filters: [{ usbVendorId: WIO_VID }] });
    }
    if (pidOf(port) !== BOOT_PID) {
      log("Restarting the Wio into its bootloader…");
      await touch1200(port);
      port = await findBootPort(3000);
      if (!port) {
        log("Now pick the Wio Terminal again, quickly: press the button below.");
        port = await askForBootPort();
      }
    }
    await flashPort(port);
  } catch (e) {
    if (e.name === "NotFoundError") log("No port picked.");
    else log("Failed: " + e.message + "\nSlide the power switch off and on, then try again.");
  } finally {
    $("pickBoot").classList.add("hidden");
    btn.disabled = false;
  }
});
