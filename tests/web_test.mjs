// Tests web/samba.js against a simulated Wio Terminal bootloader, and web/esp.js
// against a simulated ESP32 ROM loader.
//   node tests/web_test.mjs
import { SamBA, crc16, APP_BASE } from "../web/samba.js";
import { EspLoader, md5hex, slipEncode, ESP32_MAGIC } from "../web/esp.js";
import { createHash } from "node:crypto";
import { inflateSync } from "node:zlib";

let failed = 0;
function check(name, ok) { if (!ok) { failed++; console.log("FAIL", name); } }

// A bootloader in memory: parses the same commands as the UF2 bootloader's SAM-BA
// monitor. Replies are split into small pieces, as USB delivers them.
class FakeBootloader {
  constructor() {
    this.flash = new Uint8Array(0x80000).fill(0xFF);
    this.sram = new Uint8Array(0x10000);
    this.out = [];
    this.waiters = [];
    this.cmd = ""; this.expectData = 0; this.dataAddr = 0;
    this.ySrc = 0; this.nvmAddr = 0; this.erased = []; this.resets = 0;
  }
  reply(bytes) {
    for (let i = 0; i < bytes.length; i += 5) {
      const piece = bytes.slice(i, i + 5);
      this.waiters.length ? this.waiters.shift()(piece) : this.out.push(piece);
    }
  }
  read() { return this.out.length ? Promise.resolve(this.out.shift()) : new Promise((r) => this.waiters.push(r)); }
  word(addr) {
    const regs = { 0xE000ED00: 0x410FC241, 0x41002018: 0x60060301 };
    return regs[addr] ?? 0;
  }
  async write(bytes) {
    for (const b of bytes) {
      if (this.expectData) {
        this.sram[this.dataAddr++ - 0x20000000] = b;
        this.expectData--;
        continue;
      }
      const c = String.fromCharCode(b);
      if (c !== "#") { this.cmd += c; continue; }
      const [op, rest] = [this.cmd[0], this.cmd.slice(1)];
      const [a, v] = rest.split(",").map((x) => parseInt(x || "0", 16) >>> 0);
      this.cmd = "";
      const le = (n) => new Uint8Array([n & 255, (n >> 8) & 255, (n >> 16) & 255, n >>> 24]);
      if (op === "V") this.reply(new TextEncoder().encode("v1.1 [Arduino:XYZ] Mar 12 2020 17:43:33\n\r\0"));
      else if (op === "w") this.reply(le(this.word(a)));
      else if (op === "o") this.reply(new Uint8Array([a === 0x41004012 ? 0x01 : 0x00]));
      else if (op === "S") { this.expectData = v; this.dataAddr = a; }
      else if (op === "W") {
        if (a === 0x41004014) this.nvmAddr = v;
        else if (a === 0x41004004 && v === 0xA501) {
          this.flash.fill(0xFF, this.nvmAddr, this.nvmAddr + 0x2000);
          this.erased.push(this.nvmAddr);
        } else if (a === 0xE000ED0C && v === 0x05FA0004) this.resets++;
      } else if (op === "Y") {
        if (v === 0) this.ySrc = a;
        else {
          for (let i = 0; i < v; i++) {
            // Flash bits only go from 1 to 0: writing without erasing shows up.
            this.flash[a + i] &= this.sram[this.ySrc - 0x20000000 + i];
          }
        }
        this.reply(new TextEncoder().encode("Y\n\r"));
      } else if (op === "Z") {
        const crc = crc16(this.flash.subarray(a, a + v));
        this.reply(new TextEncoder().encode(`Z${crc.toString(16).toUpperCase().padStart(8, "0")}#\n\r`));
      }
    }
  }
}

// CRC-16/XMODEM check value; one block CRC recorded from a real Wio.
check("crc16 check value", crc16(new TextEncoder().encode("123456789")) === 0x31C3);

// Flash an odd-sized image over garbage and check every byte.
{
  const boot = new FakeBootloader();
  boot.flash.fill(0x00, APP_BASE, APP_BASE + 0x9000);   // an old program
  const image = new Uint8Array(0x5432).map((_, i) => (i * 7 + 3) & 255);
  const s = new SamBA(boot, { timeoutMs: 500 });
  const version = await s.connect();
  check("version", version.startsWith("v1.1 [Arduino:XYZ]"));
  let lastWrite = 0, lastVerify = 0;
  await s.flash(image, (done, total, phase) => { if (phase === "write") lastWrite = done / total; else lastVerify = done / total; });
  await s.reset();
  check("image written", image.every((b, i) => boot.flash[APP_BASE + i] === b));
  check("tail of the last chunk is zeros", boot.flash.subarray(APP_BASE + image.length, APP_BASE + 0x6000).every((b) => b === 0));
  check("bootloader untouched", boot.flash.subarray(0, APP_BASE).every((b) => b === 0xFF));
  check("erased 8 KB blocks", JSON.stringify(boot.erased) === JSON.stringify([0x4000, 0x6000, 0x8000].slice(0, 2 + (image.length > 0x4000 ? 1 : 0))));
  check("progress reaches 100%", lastWrite === 1 && lastVerify === 1);
  check("reset sent", boot.resets === 1);
}

// A corrupted write must fail verification.
{
  const boot = new FakeBootloader();
  const origWrite = boot.write.bind(boot);
  boot.write = async (bytes) => { await origWrite(bytes); boot.flash[APP_BASE + 100] ^= 1; };
  const s = new SamBA(boot, { timeoutMs: 500 });
  await s.connect();
  let error = "";
  try { await s.flash(new Uint8Array(3000).fill(0x55)); } catch (e) { error = e.message; }
  check("verify catches corruption", error.startsWith("verify failed"));
}

// Not the expected chip.
{
  const boot = new FakeBootloader();
  boot.word = () => 0x12345678;
  let error = "";
  try { await new SamBA(boot, { timeoutMs: 500 }).connect(); } catch (e) { error = e.message; }
  check("refuses another chip", error.includes("not a Cortex-M4"));
}

// The ESP32's ROM loader in memory. It only answers after the reset-into-bootloader
// sequence, and at the speed it was told.
class FakeRom {
  constructor({ magic = ESP32_MAGIC, corrupt = false } = {}) {
    this.magic = magic; this.corrupt = corrupt;
    this.flash = new Uint8Array(0x400000);
    this.out = []; this.waiters = []; this.buf = [];
    this.lines = { dataTerminalReady: false, requestToSend: false };
    this.boot = false; this.baud = 115200; this.romBaud = 115200; this.resets = 0;
    this.packed = []; this.blocks = 0;
  }
  async setSignals(s) {
    const was = this.lines;
    this.lines = { ...was, ...s };
    const inReset = (l) => l.requestToSend && !l.dataTerminalReady;
    if (inReset(was) && !inReset(this.lines)) {  // EN released: IO0 low means bootloader
      this.boot = this.lines.dataTerminalReady;
      this.romBaud = 115200;
      this.resets++;
    }
  }
  async setBaud(baud) { this.baud = baud; }
  send(bytes) {
    for (let i = 0; i < bytes.length; i += 7) {
      const piece = bytes.slice(i, i + 7);
      this.waiters.length ? this.waiters.shift()(piece) : this.out.push(piece);
    }
  }
  read() { return this.out.length ? Promise.resolve(this.out.shift()) : new Promise((r) => this.waiters.push(r)); }
  answer(op, value = 0, data = [], error = 0) {
    const body = [...data, error ? 1 : 0, error, 0, 0];
    const head = new Uint8Array(8);
    const v = new DataView(head.buffer);
    v.setUint8(0, 1); v.setUint8(1, op); v.setUint16(2, body.length, true); v.setUint32(4, value, true);
    this.send(slipEncode(new Uint8Array([...head, ...body])));
  }
  async write(bytes) {
    if (!this.boot || this.baud !== this.romBaud) return;
    // One whole SLIP frame per write.
    const raw = [];
    for (let i = 1; i < bytes.length - 1; i++)
      raw.push(bytes[i] === 0xDB ? (bytes[++i] === 0xDC ? 0xC0 : 0xDB) : bytes[i]);
    const p = new Uint8Array(raw), v = new DataView(p.buffer);
    const op = p[1], data = p.subarray(8), word = (i) => v.getUint32(8 + 4 * i, true);
    if (op === 0x08) for (let i = 0; i < 8; i++) this.answer(op);
    else if (op === 0x0A) this.answer(op, word(0) === 0x40001000 ? this.magic : 0);
    else if (op === 0x0F) { this.answer(op); this.romBaud = word(0); }
    else if (op === 0x10) {
      this.eraseSize = word(0); this.expected = word(1); this.blocks = 0; this.packed = [];
      this.flash.fill(0xFF, word(3), word(3) + word(0));
      this.answer(op);
    } else if (op === 0x11) {
      const piece = data.subarray(16);
      const sum = piece.reduce((x, b) => x ^ b, 0xEF);
      if (word(0) !== piece.length || word(1) !== this.blocks || sum !== v.getUint32(4, true)) {
        this.answer(op, 0, [], 7);
        return;
      }
      this.packed.push(...piece);
      if (++this.blocks === this.expected) {
        const image = inflateSync(new Uint8Array(this.packed));
        this.flash.set(image);
        if (this.corrupt) this.flash[100] ^= 1;
      }
      this.answer(op);
    } else if (op === 0x13) {
      const sum = createHash("md5").update(this.flash.subarray(word(0), word(0) + word(1))).digest("hex");
      this.answer(op, 0, new TextEncoder().encode(sum));
    } else this.answer(op);
  }
}

for (const n of [0, 1, 55, 56, 64, 1000, 4096 + 3]) {
  const d = new Uint8Array(n).map((_, i) => (i * 31 + n) & 255);
  check(`md5 of ${n} bytes`, md5hex(d) === createHash("md5").update(d).digest("hex"));
}

// An image with every byte that SLIP escapes, some noise and a blank stretch.
const espImage = new Uint8Array(300000).fill(0xFF);
for (let i = 0; i < 20000; i++) espImage[0x1000 + i] = (i * 7919 + (i >> 5)) & 255;
espImage[0x1000] = 0xE9;

{
  const rom = new FakeRom();
  const esp = new EspLoader(rom, { syncMs: 30 });
  await esp.connect();
  const steps = [];
  await esp.flash(espImage, (d, t) => steps.push([d, t]));
  check("esp image written", Buffer.from(rom.flash.subarray(0, espImage.length)).equals(Buffer.from(espImage)));
  check("esp faster speed", rom.romBaud === 460800 && rom.baud === 460800);
  check("esp erase covers the image", rom.eraseSize >= espImage.length && rom.eraseSize % 0x400 === 0);
  check("esp progress reaches the end", steps.length > 1 && steps.at(-1)[0] === steps.at(-1)[1]);
  const before = rom.resets;
  await esp.hardReset();
  check("esp restarts into the firmware", rom.resets === before + 1 && !rom.boot);
}
{
  const esp = new EspLoader(new FakeRom({ corrupt: true }), { syncMs: 30 });
  await esp.connect();
  let error = "";
  try { await esp.flash(espImage); } catch (e) { error = e.message; }
  check("esp bad flash is reported", error.includes("verification failed"));
}
{
  let error = "";
  try { await new EspLoader(new FakeRom({ magic: 0x6921506F }), { syncMs: 30 }).connect(); } catch (e) { error = e.message; }
  check("esp refuses another chip", error.includes("not an ESP32"));
  error = "";
  try { await new EspLoader(new FakeRom(), { syncMs: 30 }).flash(new Uint8Array(100)); } catch (e) { error = e.message; }
  check("esp refuses an app-only image", error.includes("not a full ESP32 image"));
}

console.log(`web: ${failed} failed`);
process.exit(failed ? 1 : 0);
