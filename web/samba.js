// SAM-BA client for the Wio Terminal's bootloader (UF2 Bootloader v3.7 for the
// ATSAMD51P19, which reports "v1.1 [Arduino:XYZ]"). It does what bossac does when
// arduino-cli uploads, with the same commands and addresses, recorded from a real
// upload to this board:
//
//   S<addr>,<len>#  + raw bytes   copy bytes into SRAM
//   Y<src>,0#                     set the SRAM source for the next flash write
//   Y<dst>,<len>#                 write len bytes from SRAM into flash (reply "Y\n\r")
//   Z<addr>,<len>#                CRC16 of a memory range (reply "Z%08X#\n\r")
//   W<addr>,<value>#  w<addr>,4#  o<addr>,4#   write a word, read a word / byte
//
// Flash is erased in 8 KB blocks through the NVM controller's registers, as bossac
// does. The transport is anything with write(Uint8Array) and read(): the browser's
// Web Serial port or, for testing, a tty opened from Node.

export const APP_BASE = 0x4000;       // the bootloader owns the first 16 KB
export const FLASH_SIZE = 0x80000;    // 512 KB
const SRAM_BUFFER = 0x20004034;       // where bossac stages data (after its applet)
const CHUNK = 0x1000;                 // bytes per S/Y round trip
const BLOCK = 0x2000;                 // erase granularity of the SAMD51
const NVM_CTRLB = 0x41004004, NVM_INTFLAG = 0x41004010, NVM_STATUS = 0x41004012,
      NVM_ADDR = 0x41004014;
const NVM_ERASE_BLOCK = 0xA501;       // CMDEX key 0xA5, command EB
const INTFLAG_ERRORS = 0x4E;          // ADDRE, PROGE, LOCKE, NVME
const AIRCR = 0xE000ED0C, SYSRESETREQ = 0x05FA0004;

const hex8 = (n) => (n >>> 0).toString(16).toUpperCase().padStart(8, "0");

// CRC-16/XMODEM (poly 0x1021, init 0): what the bootloader's Z command returns.
export function crc16(bytes) {
  let crc = 0;
  for (const b of bytes) {
    crc ^= b << 8;
    for (let i = 0; i < 8; i++) crc = crc & 0x8000 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
  }
  return crc;
}

export class SamBA {
  constructor(transport, { timeoutMs = 2000, log = () => {} } = {}) {
    this.io = transport;
    this.timeoutMs = timeoutMs;
    this.log = log;
    this.pending = new Uint8Array(0);
    this.inflight = null;   // one read at a time: a read given up on would eat bytes
  }

  // The next chunk from the transport, or null after `ms`. A read that times out
  // stays pending and is reused by the next call, so no data is lost; it is dropped
  // only once a caller has its chunk (it may complete while nobody is waiting).
  async nextChunk(ms) {
    if (!this.inflight) this.inflight = this.io.read();
    const TIMEOUT = Symbol("timeout");
    let timer;
    const timeout = new Promise((resolve) => { timer = setTimeout(() => resolve(TIMEOUT), ms); });
    const chunk = await Promise.race([this.inflight, timeout]);
    clearTimeout(timer);
    if (chunk === TIMEOUT) return null;
    this.inflight = null;
    return chunk;
  }

  async send(text, data) {
    await this.io.write(new TextEncoder().encode(text));
    if (data) await this.io.write(data);
  }

  // Next n bytes, waiting for more from the transport as needed.
  async readBytes(n) {
    const deadline = Date.now() + this.timeoutMs;
    while (this.pending.length < n) {
      const left = deadline - Date.now();
      if (left <= 0) throw new Error(`bootloader did not answer (wanted ${n} bytes, got ${this.pending.length})`);
      const chunk = await this.nextChunk(left);
      if (chunk && chunk.length) {
        const joined = new Uint8Array(this.pending.length + chunk.length);
        joined.set(this.pending);
        joined.set(chunk, this.pending.length);
        this.pending = joined;
      }
    }
    const out = this.pending.slice(0, n);
    this.pending = this.pending.slice(n);
    return out;
  }

  // Bytes up to and including `end` (a string such as "\n\r").
  async readUntil(end) {
    const marker = new TextEncoder().encode(end);
    let out = [];
    for (;;) {
      const [b] = await this.readBytes(1);
      out.push(b);
      if (out.length >= marker.length && marker.every((m, i) => out[out.length - marker.length + i] === m)) {
        return new TextDecoder().decode(new Uint8Array(out));
      }
    }
  }

  async drain(ms = 50) {
    await new Promise((r) => setTimeout(r, ms));
    const deadline = Date.now() + ms;
    while (Date.now() < deadline) {
      if (!(await this.nextChunk(10))) break;
    }
    this.pending = new Uint8Array(0);
  }

  async readWord(addr) {
    await this.send(`w${hex8(addr)},4#`);
    const b = await this.readBytes(4);
    return (b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24)) >>> 0;
  }

  async readByte(addr) {
    await this.send(`o${hex8(addr)},4#`);
    return (await this.readBytes(1))[0];
  }

  writeWord(addr, value) { return this.send(`W${hex8(addr)},${hex8(value)}#`); }

  // Binary mode, then the version string; checks that this is the expected chip.
  async connect() {
    await this.send("N#");
    await this.drain();
    await this.send("V#");
    const version = (await this.readUntil("\n\r")).replace(/\0/g, "").trim();
    await this.drain();   // the reply ends with a NUL after "\n\r"
    if (!version.includes("[Arduino:XYZ]")) throw new Error(`unexpected bootloader: ${version}`);
    const cpuid = await this.readWord(0xE000ED00);   // Cortex-M4: 0x410FC24x
    const did = await this.readWord(0x41002018);      // DSU device id
    if (((cpuid & 0xFF0FFFF0) >>> 0) !== 0x410FC240) throw new Error(`not a Cortex-M4 (CPUID ${hex8(cpuid)})`);
    if (did >>> 28 !== 6 || (did >>> 16 & 0x3F) !== 6) {  // Cortex-M4 SAMD5x/E5x
      throw new Error(`not a SAMD51 (device id ${hex8(did)})`);
    }
    this.version = version;
    return version;
  }

  async waitNvmReady() {
    const deadline = Date.now() + this.timeoutMs;
    while (!((await this.readByte(NVM_STATUS)) & 1)) {
      if (Date.now() > deadline) throw new Error("flash controller stayed busy");
    }
  }

  async eraseBlock(addr) {
    await this.waitNvmReady();
    await this.writeWord(NVM_ADDR, addr);
    await this.writeWord(NVM_CTRLB, NVM_ERASE_BLOCK);
    await this.waitNvmReady();
    const flags = await this.readByte(NVM_INTFLAG);
    if (flags & INTFLAG_ERRORS) throw new Error(`erase of ${hex8(addr)} failed (flags ${flags.toString(16)})`);
  }

  async expect(reply) {
    const got = await this.readUntil("\n\r");
    if (got !== reply + "\n\r") throw new Error(`bootloader said ${JSON.stringify(got)}, wanted ${reply}`);
  }

  async crc(addr, len) {
    await this.send(`Z${hex8(addr)},${hex8(len)}#`);
    const reply = await this.readUntil("#\n\r");
    const m = /^Z([0-9A-F]{8})#/.exec(reply);
    if (!m) throw new Error(`bad CRC reply ${JSON.stringify(reply)}`);
    return parseInt(m[1], 16);
  }

  // Writes `image` (the application .bin) at APP_BASE and verifies it.
  // progress(done, total, phase) is called as it goes.
  async flash(image, progress = () => {}) {
    if (image.length === 0 || APP_BASE + image.length > FLASH_SIZE) throw new Error("image does not fit");
    const padded = new Uint8Array(Math.ceil(image.length / CHUNK) * CHUNK);
    padded.set(image);   // the tail of the last chunk is written as zeros, as bossac does
    for (let off = 0; off < padded.length; off += CHUNK) {
      const addr = APP_BASE + off;
      await this.send(`S${hex8(SRAM_BUFFER)},${hex8(CHUNK)}#`, padded.subarray(off, off + CHUNK));
      if (addr % BLOCK === 0) await this.eraseBlock(addr);
      await this.send(`Y${hex8(SRAM_BUFFER)},0#`);
      await this.expect("Y");
      await this.send(`Y${hex8(addr)},${hex8(CHUNK)}#`);
      await this.expect("Y");
      progress(off + CHUNK, padded.length, "write");
    }
    for (let off = 0; off < image.length; off += CHUNK) {
      const len = Math.min(CHUNK, image.length - off);
      const want = crc16(image.subarray(off, off + len));
      const got = await this.crc(APP_BASE + off, len);
      if (got !== want) throw new Error(`verify failed at ${hex8(APP_BASE + off)}: ${got.toString(16)} != ${want.toString(16)}`);
      progress(off + len, image.length, "verify");
    }
  }

  // Starts the new firmware. The port goes away, so nothing is read back.
  reset() { return this.writeWord(AIRCR, SYSRESETREQ); }
}
