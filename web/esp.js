// Client for the ESP32's serial bootloader, the one in its ROM, for the Cheap Yellow
// Display. It does what `esptool --no-stub write-flash 0 image.bin` does, following
// Espressif's "Serial Protocol" description:
//
//   frames are SLIP: C0 ... C0, with C0 -> DB DC and DB -> DB DD inside
//   request   00 cmd len(2) checksum(4) data
//   response  01 cmd len(2) value(4)    data, ending in 4 status bytes (ROM)
//
// The image is sent compressed (the ROM inflates it) and checked with the ROM's MD5 of
// the flash. The transport is anything with write(Uint8Array), read(),
// setSignals({dataTerminalReady, requestToSend}) and setBaud(rate): the browser's Web
// Serial port or, for testing, a simulated loader.

const FLASH_DEFL_BEGIN = 0x10, FLASH_DEFL_DATA = 0x11, SYNC = 0x08, READ_REG = 0x0A,
      SPI_SET_PARAMS = 0x0B, SPI_ATTACH = 0x0D, CHANGE_BAUDRATE = 0x0F, SPI_FLASH_MD5 = 0x13;
const CHIP_MAGIC_REG = 0x40001000;
export const ESP32_MAGIC = 0x00F01D83;   // the original ESP32 (not S2, S3, C3...)
export const ESP_FLASH_SIZE = 0x400000;  // 4 MB
const BLOCK = 0x400;                     // the ROM's flash write block
const ROM_BAUD = 115200;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function words(...values) {
  const out = new Uint8Array(values.length * 4);
  const view = new DataView(out.buffer);
  values.forEach((v, i) => view.setUint32(i * 4, v >>> 0, true));
  return out;
}

export function slipEncode(bytes) {
  const out = [0xC0];
  for (const b of bytes) {
    if (b === 0xC0) out.push(0xDB, 0xDC);
    else if (b === 0xDB) out.push(0xDB, 0xDD);
    else out.push(b);
  }
  out.push(0xC0);
  return new Uint8Array(out);
}

export async function deflate(data) {  // zlib format, what the ROM inflates
  const stream = new Blob([data]).stream().pipeThrough(new CompressionStream("deflate"));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

// MD5 (RFC 1321): browsers' crypto has none, and it is what the ROM computes.
export function md5hex(data) {
  const S = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
  const K = Array.from({ length: 64 }, (_, i) => Math.floor(Math.abs(Math.sin(i + 1)) * 2 ** 32) >>> 0);
  const padded = new Uint8Array((((data.length + 8) >> 6) + 1) << 6);
  padded.set(data);
  padded[data.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padded.length - 8, (data.length * 8) >>> 0, true);
  view.setUint32(padded.length - 4, Math.floor(data.length / 0x20000000), true);
  let a = 0x67452301, b = 0xEFCDAB89, c = 0x98BADCFE, d = 0x10325476;
  for (let at = 0; at < padded.length; at += 64) {
    let [A, B, C, D] = [a, b, c, d];
    for (let i = 0; i < 64; i++) {
      const round = i >> 4;
      const F = round === 0 ? (B & C) | (~B & D) : round === 1 ? (D & B) | (~D & C)
        : round === 2 ? B ^ C ^ D : C ^ (B | ~D);
      const g = round === 0 ? i : round === 1 ? (5 * i + 1) & 15 : round === 2 ? (3 * i + 5) & 15 : (7 * i) & 15;
      const x = (A + F + K[i] + view.getUint32(at + g * 4, true)) | 0;
      const s = S[round * 4 + (i & 3)];
      [A, D, C, B] = [D, C, B, (B + ((x << s) | (x >>> (32 - s)))) | 0];
    }
    a = (a + A) | 0; b = (b + B) | 0; c = (c + C) | 0; d = (d + D) | 0;
  }
  return [...words(a, b, c, d)].map((x) => x.toString(16).padStart(2, "0")).join("");
}

export class EspLoader {
  constructor(transport, { log = () => {}, syncMs = 200 } = {}) {
    this.io = transport;
    this.log = log;
    this.syncMs = syncMs;
    this.inflight = null;  // one read at a time: a read given up on would eat bytes
    this.clear();
  }

  clear() {
    this.frame = [];
    this.frames = [];
    this.escaped = false;
    this.inside = false;
  }

  unslip(chunk) {
    for (const b of chunk) {
      if (b === 0xC0) {
        if (this.inside && this.frame.length) { this.frames.push(new Uint8Array(this.frame)); this.inside = false; }
        else this.inside = true;
        this.frame = [];
      } else if (!this.inside) {
        continue;  // the ROM's boot messages
      } else if (this.escaped) {
        this.frame.push(b === 0xDC ? 0xC0 : 0xDB);
        this.escaped = false;
      } else if (b === 0xDB) this.escaped = true;
      else this.frame.push(b);
    }
  }

  // The next frame, or null after `ms`.
  async nextFrame(ms) {
    const deadline = Date.now() + ms;
    while (!this.frames.length) {
      const left = deadline - Date.now();
      if (left <= 0) return null;
      if (!this.inflight) this.inflight = this.io.read();
      let timer;
      const TIMEOUT = Symbol("timeout");
      const chunk = await Promise.race([this.inflight,
        new Promise((resolve) => { timer = setTimeout(() => resolve(TIMEOUT), left); })]);
      clearTimeout(timer);
      if (chunk === TIMEOUT) return null;
      this.inflight = null;
      if (chunk === null) throw new Error("the port closed");
      this.unslip(chunk);
    }
    return this.frames.shift();
  }

  async command(op, data = new Uint8Array(0), { checksum = 0, timeoutMs = 3000 } = {}) {
    const packet = new Uint8Array(8 + data.length);
    const view = new DataView(packet.buffer);
    view.setUint8(1, op);
    view.setUint16(2, data.length, true);
    view.setUint32(4, checksum, true);
    packet.set(data, 8);
    await this.io.write(slipEncode(packet));
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const f = await this.nextFrame(Math.max(deadline - Date.now(), 0));
      if (!f) throw new Error(`the board did not answer command 0x${op.toString(16)}`);
      if (f.length < 12 || f[0] !== 1 || f[1] !== op) continue;  // an earlier answer
      const reply = new DataView(f.buffer);
      const body = f.subarray(8, 8 + reply.getUint16(2, true));
      const status = body.subarray(body.length - 4);
      if (status[0]) throw new Error(`command 0x${op.toString(16)} failed (error ${status[1]})`);
      return { value: reply.getUint32(4, true), data: body.subarray(0, body.length - 4) };
    }
  }

  // The USB serial chip's DTR and RTS lines drive the ESP32's EN (reset) and IO0
  // (boot mode) pins through two transistors: RTS alone holds it in reset, DTR alone
  // holds IO0 low.
  async enterBootloader(holdMs) {
    await this.io.setSignals({ dataTerminalReady: false, requestToSend: true });
    await sleep(100);
    await this.io.setSignals({ dataTerminalReady: true, requestToSend: false });
    await sleep(holdMs);
    await this.io.setSignals({ dataTerminalReady: false, requestToSend: false });
  }

  async hardReset() {
    await this.io.setSignals({ dataTerminalReady: false, requestToSend: true });
    await sleep(100);
    await this.io.setSignals({ dataTerminalReady: false, requestToSend: false });
  }

  // Restarts the board into its bootloader and checks that it is an ESP32.
  async connect() {
    const hello = new Uint8Array(36).fill(0x55);
    hello.set([0x07, 0x07, 0x12, 0x20]);
    let synced = false;
    for (let attempt = 0; attempt < 6 && !synced; attempt++) {
      await this.enterBootloader(attempt % 2 ? 500 : 50);
      this.clear();
      for (let i = 0; i < 5 && !synced; i++) {
        try {
          await this.command(SYNC, hello, { timeoutMs: this.syncMs });
          synced = true;
        } catch { /* not there yet */ }
      }
    }
    if (!synced) throw new Error("no bootloader answered. Hold the BOOT button and try again");
    while (await this.nextFrame(100));  // the ROM answers a sync several times
    const magic = (await this.command(READ_REG, words(CHIP_MAGIC_REG))).value;
    if (magic !== ESP32_MAGIC) throw new Error(`this is not an ESP32 (chip id 0x${magic.toString(16)})`);
  }

  async changeBaud(baud) {
    await this.command(CHANGE_BAUDRATE, words(baud, 0));
    await this.io.setBaud(baud);
    this.inflight = null;
    this.clear();
    await sleep(50);
  }

  // Writes `image` at address 0 and verifies it. progress(done, total) in blocks.
  async flash(image, progress = () => {}, { baud = 460800 } = {}) {
    if (image.length > ESP_FLASH_SIZE) throw new Error("the image is larger than the flash");
    if (image[0x1000] !== 0xE9) throw new Error("not a full ESP32 image (no bootloader at 0x1000)");
    const packed = await deflate(image);
    const blocks = Math.ceil(packed.length / BLOCK);
    if (baud !== ROM_BAUD) await this.changeBaud(baud);
    await this.command(SPI_ATTACH, words(0, 0));
    await this.command(SPI_SET_PARAMS, words(0, ESP_FLASH_SIZE, 0x10000, 0x1000, 0x100, 0xFFFF));
    this.log("Erasing…");
    await this.command(FLASH_DEFL_BEGIN, words(Math.ceil(image.length / BLOCK) * BLOCK, blocks, BLOCK, 0),
                       { timeoutMs: 120000 });
    this.log("Writing…");
    for (let seq = 0; seq < blocks; seq++) {
      const piece = packed.subarray(seq * BLOCK, (seq + 1) * BLOCK);
      const data = new Uint8Array(16 + piece.length);
      data.set(words(piece.length, seq, 0, 0));
      data.set(piece, 16);
      // A block of a mostly blank image inflates to a lot of writing: wait long.
      await this.command(FLASH_DEFL_DATA, data,
                         { checksum: piece.reduce((x, b) => x ^ b, 0xEF), timeoutMs: 60000 });
      progress(seq + 1, blocks);
    }
    this.log("Verifying…");
    const sum = await this.command(SPI_FLASH_MD5, words(0, image.length, 0, 0), { timeoutMs: 60000 });
    if (new TextDecoder().decode(sum.data.subarray(0, 32)).toLowerCase() !== md5hex(image))
      throw new Error("verification failed: the flash does not hold the image");
  }
}
