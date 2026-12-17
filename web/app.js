// watchgoose setup page: the board choice, and the Web Serial flasher for the Wio Terminal.
import { SamBA } from "./samba.js";

const $ = (id) => document.getElementById(id);
const WIO_VID = 0x2886, APP_PID = 0x802d, BOOT_PID = 0x002d;

// ---- board ------------------------------------------------------------------------
// Nothing is chosen at first; #wio or #cyd in the address chooses. The stylesheet shows
// the parts marked data-board for the chosen one.
function choose(board) {
  if (board !== "wio" && board !== "cyd") return;
  document.body.dataset.target = board;
  for (const b of document.querySelectorAll("[data-choose]"))
    b.setAttribute("aria-pressed", String(b.dataset.choose === board));
  history.replaceState(null, "", "#" + board);
}
for (const b of document.querySelectorAll("[data-choose]"))
  b.addEventListener("click", () => choose(b.dataset.choose));
addEventListener("hashchange", () => choose(location.hash.slice(1)));
choose(location.hash.slice(1));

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
