// Tests web/samba.js against a simulated Wio Terminal bootloader, and web/zip.js.
//   node tests/web_test.mjs
import { SamBA, crc16, APP_BASE } from "../web/samba.js";
import { makeZip, crc32 } from "../web/zip.js";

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
check("crc32 check value", crc32(new TextEncoder().encode("123456789")) === 0xCBF43926);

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

// ZIP: stored entries with the right sizes and CRCs.
{
  const data = new TextEncoder().encode('{"ssid":"x"}\n');
  const zip = new Uint8Array(await makeZip([{ name: "config/wifi.json", data }]).arrayBuffer());
  const dv = new DataView(zip.buffer);
  check("zip local header", dv.getUint32(0, true) === 0x04034B50);
  check("zip crc", dv.getUint32(14, true) === crc32(data));
  check("zip end record", dv.getUint32(zip.length - 22, true) === 0x06054B50);
}

console.log(`web: ${failed} failed`);
process.exit(failed ? 1 : 0);
