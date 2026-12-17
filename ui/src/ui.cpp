#include "ui.h"

#include "goose.h"

// ---- look ---------------------------------------------------------------------------

static constexpr uint16_t rgb(uint8_t r, uint8_t g, uint8_t b) {
  return ((r & 0xF8) << 8) | ((g & 0xFC) << 3) | (b >> 3);
}

static const uint16_t BG = rgb(10, 16, 26);
static const uint16_t PANEL = rgb(22, 32, 46);
static const uint16_t PANEL2 = rgb(32, 46, 64);
static const uint16_t EDGE = rgb(48, 66, 90);
static const uint16_t TEXT = rgb(230, 236, 242);
static const uint16_t DIM = rgb(130, 146, 166);
static const uint16_t ACCENT = rgb(90, 190, 240);
static const uint16_t GREEN = rgb(46, 204, 113);
static const uint16_t AMBER = rgb(245, 166, 35);
static const uint16_t RED = rgb(231, 76, 60);
static const uint16_t YELLOW = rgb(241, 214, 70);

static const int W = 320, H = 240;
static const int TOP = 22, BOTTOM = 18;
static const int BODY = TOP + 2, BODY_H = H - TOP - BOTTOM - 4;

static const GFXfont *const BOLD = &FreeSansBold9pt7b;
static const GFXfont *const BOLD12 = &FreeSansBold12pt7b;
static const GFXfont *const BOLD18 = &FreeSansBold18pt7b;

static uint16_t severityColor(uint8_t s) {
  return s >= 5 ? RED : s == 4 ? AMBER : s == 3 ? YELLOW : s == 2 ? ACCENT : s ? DIM : DIM;
}

static const char *severityText(uint8_t s) {
  static const char *names[] = {"no trap", "info", "low", "medium", "high", "critical"};
  return names[s > 5 ? 5 : s];
}

// ---- state --------------------------------------------------------------------------

enum Screen : uint8_t { SCR_BOOT, SCR_BREAKERS, SCR_HISTORY, SCR_STATS, SCR_SYSTEM, SCR_DETAIL };
static const Screen CYCLE[] = {SCR_BREAKERS, SCR_HISTORY, SCR_STATS, SCR_SYSTEM};
static const int N_CYCLE = 4;

static TFT_eSPI *tft;
static void (*setBacklight)(bool);
static Screen screen = SCR_BOOT;
static bool displayOn = true;
static unsigned long lastInputMs = 0;
static unsigned long sleepMs = 0;  // 0 = the screen stays on

static char name[32] = "watchgoose";
static char ip[16] = "";
static bool joined = false;
static char clockText[6] = "";
static bool muted = false;

struct BootLine {
  StepState state;
  char detail[40];
};
static BootLine boot[BOOT_STEPS];
static int bootDone = -1, bootTotal = 0;
static const char *const BOOT_LABELS[BOOT_STEPS] = {"SD card", "Config", "Traps", "Wi-Fi", "Clock", "Decoys"};

struct Breaker {
  uint16_t port;
  bool rotating;
  uint8_t state;     // 0 armed, 1 recent connection, 2 tripped
  uint8_t severity;  // of the trip
  char at[6];        // when it tripped / last connection
  unsigned long activityMs;
  int lever;         // 0 = up (on) .. 20 = down (tripped); animated
};
static Breaker breakers[5];
static int nBreakers = 0;
static uint16_t nextPorts[5] = {};  // by tile
static long rotationLeft = -1, rotationPeriod = 600;
static bool rotationHeld = false;

// Events kept for the history screen (~400 bytes each). A board short of RAM builds
// with a smaller -DUI_HISTORY.
#ifndef UI_HISTORY
#define UI_HISTORY 48
#endif
static const int HISTORY = UI_HISTORY;
static UiEvent history[HISTORY];
static int historyCount = 0, historyHead = 0;  // head = newest
static int historyTop = 0, historySel = 0;     // scroll position and cursor
static UiEvent detail;

struct Count {
  char key[24];
  int count;
};
static Count portCounts[12], srcCounts[16], trapCounts[16];
static int hourly[24];

static UiSystem sys;

static bool alarmUp = false;
static UiEvent alarmEvent;
static unsigned long alarmStart = 0;
static const unsigned long ALARM_MS = 60000;

static char notice[60] = "";
static uint16_t noticeColor = TEXT;
static unsigned long noticeUntil = 0;

static uint32_t updatedVersion = 0;  // 0: no new bundle to announce
static int updatedTraps = 0, updatedDelta = 0;
static char updatedAt[16] = "";

static UiHints hints = {"C hold: screen off  B mute  A reset", "up/down scroll  press: details",
                        "press or left: back", "C home  B mute", "A: acknowledge"};

void uiSetSleep(unsigned long ms) { sleepMs = ms; }

void uiSetHints(const UiHints &h) { hints = h; }

static bool touchMode = false;
static const int SCROLL_W = 40;  // the scroll buttons beside the history on a touch screen

void uiSetTouch(bool on) { touchMode = on; }

// ---- drawing helpers ------------------------------------------------------------------

static void useFont(const GFXfont *f) { tft->setFreeFont(f); }
static void useFont(int n) { tft->setTextFont(n); }

static void text(const char *s, int x, int y, uint16_t color, uint8_t datum = TL_DATUM) {
  tft->setTextColor(color);
  tft->setTextDatum(datum);
  tft->drawString(s, x, y);
}

// Copies s into out, cut with ".." so it fits width pixels in the current font.
static void fit(const char *s, char *out, size_t size, int width) {
  snprintf(out, size, "%s", s);
  size_t n = strlen(out);
  while (n > 0 && tft->textWidth(out) > width) {
    out[--n] = 0;
    if (n > 2) {
      out[n - 1] = out[n - 2] = '.';
    }
  }
}

// Word-wrapped text; returns the y after the last line.
static int wrap(const char *s, int x, int y, int width, int maxLines, int lineH, uint16_t color) {
  char line[80], word[80];
  line[0] = 0;
  int lines = 0;
  const char *p = s;
  while (*p && lines < maxLines) {
    const char *end = p;
    while (*end && *end != ' ') end++;
    snprintf(word, sizeof(word), "%.*s", (int)(end - p), p);
    char trial[80];
    snprintf(trial, sizeof(trial), "%s%s%s", line, line[0] ? " " : "", word);
    if (tft->textWidth(trial) <= width || !line[0]) {
      snprintf(line, sizeof(line), "%s", trial);
      p = *end ? end + 1 : end;
      continue;
    }
    if (lines == maxLines - 1) break;
    text(line, x, y + lines * lineH, color);
    lines++;
    line[0] = 0;
  }
  if (line[0] && lines < maxLines) {
    char cut[80];
    fit(*p ? (String(line) + " " + p).c_str() : line, cut, sizeof(cut), width);
    text(cut, x, y + lines * lineH, color);
    lines++;
  }
  return y + lines * lineH;
}

// Text broken to width at any character, preferring a break after / ? & = or space
// (paths and user agents have few spaces). Returns the y after the last line.
static int wrapChars(const char *s, int x, int y, int width, int maxLines, int lineH, uint16_t color) {
  char line[96];
  int lines = 0;
  while (*s && lines < maxLines) {
    int n = 0, lastBreak = 0;
    while (s[n] && n < (int)sizeof(line) - 1) {
      line[n] = s[n];
      line[n + 1] = 0;
      if (tft->textWidth(line) > width) break;
      if (strchr("/?&= ", s[n])) lastBreak = n + 1;
      n++;
    }
    if (s[n] && lastBreak > n / 2) n = lastBreak;  // a natural break point near the end
    if (!n) n = 1;
    if (lines == maxLines - 1 && s[n]) {  // last line and still more: cut with ".."
      char rest[96];
      fit(s, rest, sizeof(rest), width);
      text(rest, x, y + lines * lineH, color);
      return y + (lines + 1) * lineH;
    }
    snprintf(line, sizeof(line), "%.*s", n, s);
    text(line, x, y + lines * lineH, color);
    lines++;
    s += n;
  }
  return y + lines * lineH;
}

// The goose, with a grey outline so its black head shows on a dark background.
struct Sprite {
  const char *const *rows;
  int w, h;
};
static const Sprite IDLE = {GOOSE_IDLE, GOOSE_W, GOOSE_H};
static const Sprite HONK = {GOOSE_HONK, GOOSE_W, GOOSE_H};
static const Sprite ATTACK_UP = {GOOSE_ATTACK_UP, ATTACK_W, ATTACK_H};
static const Sprite ATTACK_DOWN = {GOOSE_ATTACK_DOWN, ATTACK_W, ATTACK_H};

static char goosePixel(const Sprite &g, int x, int y) {
  if (x < 0 || y < 0 || x >= g.w || y >= g.h) return '.';
  return g.rows[y][x];
}

static uint16_t gooseColor(char c) {
  switch (c) {
    case 'K': return rgb(34, 34, 34);
    case 'W': return rgb(245, 245, 240);
    case 'B': return rgb(122, 94, 68);
    case 'D': return rgb(82, 62, 46);
    case 'L': return rgb(214, 200, 176);
    case 'E': return rgb(90, 90, 90);
    case 'H': return rgb(236, 228, 212);
    case 'S': return rgb(178, 160, 136);
    case 'O': return rgb(170, 30, 30);
    default: return 0;
  }
}

static void drawSprite(const Sprite &art, int x0, int y0, int scale, uint16_t bg) {
  const uint16_t edge = rgb(110, 118, 128);
  for (int y = -1; y <= art.h; y++) {
    for (int x = -1; x <= art.w; x++) {
      const char c = goosePixel(art, x, y);
      uint16_t color;
      if (c != '.') {
        color = gooseColor(c);
      } else {
        const bool near = goosePixel(art, x + 1, y) != '.' || goosePixel(art, x - 1, y) != '.' ||
                          goosePixel(art, x, y + 1) != '.' || goosePixel(art, x, y - 1) != '.';
        color = near ? edge : bg;
      }
      tft->fillRect(x0 + (x + 1) * scale, y0 + (y + 1) * scale, scale, scale, color);
    }
  }
}

static void drawGoose(int x0, int y0, int scale, bool honk, uint16_t bg) {
  drawSprite(honk ? HONK : IDLE, x0, y0, scale, bg);
}

static void pill(const char *s, int x, int y, uint16_t bg, uint16_t fg) {
  useFont(1);
  const int w = tft->textWidth(s) + 8;
  tft->fillRoundRect(x, y, w, 12, 4, bg);
  text(s, x + 4, y + 2, fg);
}

// ---- frame ----------------------------------------------------------------------------

static void drawTop() {
  tft->fillRect(0, 0, W, TOP, PANEL);
  tft->drawFastHLine(0, TOP, W, EDGE);
  useFont(BOLD);
  text("watchgoose", 6, 3, ACCENT);
  const int nameX = 6 + tft->textWidth("watchgoose") + 8;
  useFont(2);
  const char *addr = joined ? ip : "offline";
  const int ipRight = 222;
  const int ipX = ipRight - tft->textWidth(addr);
  char s[40];
  fit(name, s, sizeof(s), ipX - nameX - 8);
  text(s, nameX, 4, DIM);
  text(addr, ipRight, 4, joined ? TEXT : AMBER, TR_DATUM);
  if (muted) {  // a crossed speaker
    tft->fillRect(232, 8, 4, 6, DIM);
    tft->fillTriangle(235, 11, 241, 5, 241, 17, DIM);
    tft->drawLine(244, 6, 252, 16, RED);
    tft->drawLine(252, 6, 244, 16, RED);
  }
  useFont(BOLD);
  text(clockText[0] ? clockText : "--:--", W - 6, 3, TEXT, TR_DATUM);
}

static void drawBottom(const char *left) {
  const int y = H - BOTTOM;
  tft->fillRect(0, y, W, BOTTOM, PANEL);
  tft->drawFastHLine(0, y - 1, W, EDGE);
  useFont(1);
  text(left, 6, y + 5, DIM);
  // page dots for the screens the joystick cycles through
  for (int i = 0; i < N_CYCLE; i++) {
    const bool here = CYCLE[i] == screen || (screen == SCR_DETAIL && CYCLE[i] == SCR_HISTORY);
    tft->fillCircle(W - 52 + i * 12, y + 9, here ? 3 : 2, here ? ACCENT : EDGE);
  }
}

static void clearBody(uint16_t color = BG) { tft->fillRect(0, TOP + 1, W, H - TOP - BOTTOM - 2, color); }

// ---- boot -----------------------------------------------------------------------------

// The build scripts set the version (the git tag); it is the ground the goose stands on.
#ifndef WG_VERSION
#define WG_VERSION "dev"
#endif

// The goose stands to the right of the checklist, its ground ending above the last line,
// which gets the whole width: the decoys line lists up to five ports.
static const int BOOT_GOOSE_X = W - 3 * GOOSE_W - 6, BOOT_GOOSE_Y = 82;

static void drawBootLine(int i) {
  const int x = 10, y = 78 + i * 24;
  const int right = i < BOOT_STEPS - 1 ? BOOT_GOOSE_X - 4 : W - 4;
  const int room = right - x - 84;  // for the detail
  tft->fillRect(x, y - 2, right - x, 22, BG);
  const BootLine &b = boot[i];
  const uint16_t color = b.state == STEP_OK ? GREEN : b.state == STEP_FAIL ? RED : b.state == STEP_BUSY ? AMBER
                         : DIM;
  if (b.state == STEP_OK) {  // a tick
    tft->drawLine(x + 2, y + 9, x + 6, y + 13, color);
    tft->drawLine(x + 3, y + 9, x + 7, y + 13, color);
    tft->drawLine(x + 6, y + 13, x + 13, y + 3, color);
    tft->drawLine(x + 7, y + 13, x + 14, y + 3, color);
  } else if (b.state == STEP_FAIL) {
    tft->drawLine(x + 3, y + 3, x + 12, y + 12, color);
    tft->drawLine(x + 12, y + 3, x + 3, y + 12, color);
  } else {
    tft->drawCircle(x + 8, y + 8, 6, color);
    if (b.state == STEP_BUSY) tft->fillCircle(x + 8, y + 8, 3, color);
  }
  useFont(2);
  text(BOOT_LABELS[i], x + 22, y, b.state == STEP_WAIT ? DIM : TEXT);
  char s[40];
  fit(b.detail, s, sizeof(s), room);
  text(s, x + 84, y, color == DIM ? DIM : color);
  if (i == BOOT_TRAPS && bootDone >= 0 && bootTotal > 0 && b.state == STEP_BUSY) {
    const int bw = room;
    tft->drawRect(x + 84, y + 16, bw, 4, EDGE);
    tft->fillRect(x + 84, y + 16, bw * bootDone / bootTotal, 4, AMBER);
  }
}

static void drawBoot() {
  tft->fillScreen(BG);
  useFont(BOLD18);
  text("watchgoose", W / 2, 10, TEXT, TC_DATUM);
  useFont(2);
  text("a goose for your network", W / 2, 46, DIM, TC_DATUM);
  drawGoose(BOOT_GOOSE_X, BOOT_GOOSE_Y, 3, false, BG);
  const int ground = BOOT_GOOSE_Y + 3 * GOOSE_H + 1;
  tft->drawFastHLine(BOOT_GOOSE_X, ground, 3 * GOOSE_W, EDGE);
  useFont(1);
  char v[24];
  fit(WG_VERSION, v, sizeof(v), 3 * GOOSE_W);
  text(v, BOOT_GOOSE_X + 3 * GOOSE_W / 2, ground + 4, DIM, TC_DATUM);
  for (int i = 0; i < BOOT_STEPS; i++) drawBootLine(i);
}

// ---- breakers -------------------------------------------------------------------------

static const int TILE_Y = 28, TILE_H = 124;
// Four breakers are wide; a fifth makes them all narrower.
static bool narrow() { return nBreakers > 4; }
static int tileW() { return narrow() ? 60 : 74; }
static int tileX(int i) { return (narrow() ? 4 : 6) + i * (tileW() + (narrow() ? 3 : 4)); }

static void drawLever(int i) {
  const Breaker &b = breakers[i];
  const int x = tileX(i) + (tileW() - 40) / 2, y = TILE_Y + 46;
  tft->fillRoundRect(x, y, 40, 50, 4, rgb(14, 20, 30));  // housing
  tft->drawRoundRect(x, y, 40, 50, 4, EDGE);
  tft->fillRect(x + 18, y + 6, 4, 38, rgb(4, 8, 14));      // slot
  const int ly = y + 4 + b.lever;                          // lever: 0 up .. 20 down
  const bool down = b.lever >= 10;
  const uint16_t color = b.state == 2 ? severityColor(b.severity) : GREEN;
  tft->fillRoundRect(x + 6, ly, 28, 22, 3, down ? color : GREEN);
  tft->drawRoundRect(x + 6, ly, 28, 22, 3, TEXT);
  useFont(1);
  text(down ? "TRIP" : "ON", x + 20, ly + 7, BG, TC_DATUM);
}

static void drawTileFooter(int i) {
  const Breaker &b = breakers[i];
  const int x = tileX(i), y = TILE_Y + TILE_H - 26;
  tft->fillRect(x + 3, y, tileW() - 6, 23, PANEL);
  useFont(1);
  char s[24];
  if (b.rotating && b.state != 2) {
    if (rotationHeld) {
      text("HELD", x + tileW() / 2, y + 2, AMBER, TC_DATUM);
    } else if (rotationLeft >= 0) {
      snprintf(s, sizeof(s), "%ld:%02ld", rotationLeft / 60, rotationLeft % 60);
      text(s, x + tileW() / 2, y + 2, TEXT, TC_DATUM);
    }
    const int bw = tileW() - 16;
    tft->drawRect(x + 8, y + 12, bw, 4, EDGE);
    if (rotationPeriod > 0 && rotationLeft >= 0 && !rotationHeld)
      tft->fillRect(x + 8, y + 12, bw * (rotationPeriod - rotationLeft) / rotationPeriod, 4, ACCENT);
    if (nextPorts[i]) {
      snprintf(s, sizeof(s), narrow() ? "> %u" : "next %u", nextPorts[i]);
      text(s, x + tileW() / 2, y + 17, DIM, TC_DATUM);
    }
    return;
  }
  if (b.state == 2) {
    snprintf(s, sizeof(s), "TRIP %s", b.at);
    text(s, x + tileW() / 2, y + 4, severityColor(b.severity), TC_DATUM);
    text(severityText(b.severity), x + tileW() / 2, y + 14, DIM, TC_DATUM);
  } else if (b.state == 1) {
    snprintf(s, sizeof(s), "seen %s", b.at);
    text(s, x + tileW() / 2, y + 8, AMBER, TC_DATUM);
  } else {
    text("armed", x + tileW() / 2, y + 8, GREEN, TC_DATUM);
  }
}

static const char *serviceOf(uint16_t port) {
  switch (port) {
    case 80: case 8080: return "http";
    case 443: return "https";
    case 22: return "ssh";
    case 23: return "telnet";
    case 21: return "ftp";
    case 25: return "smtp";
    case 445: return "smb";
    case 3306: return "mysql";
    case 3389: return "rdp";
    case 5900: return "vnc";
    case 7547: return "tr-069";
    case 37215: case 52869: return "upnp";
    default: return "tcp";
  }
}

static void drawTile(int i) {
  const Breaker &b = breakers[i];
  const int x = tileX(i);
  const uint16_t border = b.state == 2 ? severityColor(b.severity) : b.state == 1 ? AMBER : EDGE;
  tft->fillRoundRect(x, TILE_Y, tileW(), TILE_H, 6, PANEL);
  tft->drawRoundRect(x, TILE_Y, tileW(), TILE_H, 6, border);
  if (b.state == 2) tft->drawRoundRect(x + 1, TILE_Y + 1, tileW() - 2, TILE_H - 2, 5, border);
  char s[8];
  snprintf(s, sizeof(s), "%u", b.port);
  useFont(b.port > 9999 ? BOLD : BOLD12);
  text(s, x + tileW() / 2, TILE_Y + 8, TEXT, TC_DATUM);
  useFont(2);
  text(serviceOf(b.port), x + tileW() / 2, TILE_Y + 29, DIM, TC_DATUM);
  const uint16_t light = b.state == 2 ? severityColor(b.severity) : b.state == 1 ? AMBER : GREEN;
  const int markY = TILE_Y + (narrow() ? 68 : 37);
  tft->fillCircle(x + tileW() - (narrow() ? 5 : 10), markY, narrow() ? 3 : 4, light);
  if (b.rotating) {  // a small circular arrow: this decoy rotates
    const int cx = x + (narrow() ? 5 : 10), cy = markY;
    tft->drawCircle(cx, cy, 5, ACCENT);
    tft->fillRect(cx, cy - 6, 6, 5, PANEL);
    tft->fillTriangle(cx, cy - 8, cx, cy - 2, cx + 4, cy - 5, ACCENT);
    tft->drawFastHLine(x + 6, TILE_Y + 1, tileW() - 12, ACCENT);
    tft->drawFastHLine(x + 6, TILE_Y + 2, tileW() - 12, ACCENT);
  }
  drawLever(i);
  drawTileFooter(i);
}

static bool anyTripped() {
  for (int i = 0; i < nBreakers; i++)
    if (breakers[i].state == 2) return true;
  return false;
}

// The button that dismisses the update banner, right of it.
static const int OK_X = W - 54, OK_Y = TILE_Y + TILE_H + 10, OK_W = 50, OK_H = 48;

static void drawOkButton() {
  tft->fillRoundRect(OK_X, OK_Y, OK_W, OK_H, 6, PANEL2);
  tft->drawRoundRect(OK_X, OK_Y, OK_W, OK_H, 6, GREEN);
  useFont(BOLD);
  text("OK", OK_X + OK_W / 2, OK_Y + (touchMode ? 14 : 7), GREEN, TC_DATUM);
  if (!touchMode) {
    useFont(1);
    text("key A", OK_X + OK_W / 2, OK_Y + 32, DIM, TC_DATUM);
  }
}

static void drawLastCapture() {
  const int y = TILE_Y + TILE_H + 6;
  tft->fillRect(0, y, W, H - BOTTOM - y - 1, BG);
  const UiEvent *last = nullptr;
  for (int k = 0; k < historyCount; k++) {
    const UiEvent &e = history[(historyHead - k + HISTORY) % HISTORY];
    if (e.trap[0]) {
      last = &e;
      break;
    }
  }
  const bool tripped = anyTripped();
  // the screen bezel hides the first pixels: start 2 in
  if (tripped) drawSprite(ATTACK_UP, 2, y - 3, 2, BG);  // on guard until the breakers are reset
  else drawGoose(2, y - 2, 2, false, BG);
  const int tx = tripped ? 90 : 76;
  const bool announce = updatedVersion && !tripped;  // an attack comes first
  useFont(1);
  text(announce ? "TRAPS UPDATED" : "LAST CAPTURE", tx, y + 2, announce ? GREEN : DIM);
  char s[64];
  if (announce) {
    useFont(BOLD);
    const unsigned long d = updatedVersion / 100;  // YYYYMMDD
    snprintf(s, sizeof(s), "bundle %04lu-%02lu-%02lu", d / 10000, d / 100 % 100, d % 100);
    text(s, tx, y + 14, GREEN);
    useFont(2);
    int n = snprintf(s, sizeof(s), "%d traps", updatedTraps);
    if (updatedDelta) n += snprintf(s + n, sizeof(s) - n, " (%+d)", updatedDelta);
    if (updatedAt[0]) snprintf(s + n, sizeof(s) - n, ", %s", updatedAt);
    text(s, tx, y + 34, TEXT);
  } else if (!last) {
    useFont(BOLD);
    text("all quiet", tx, y + 14, GREEN);
  } else {
    useFont(BOLD);
    fit(last->trap, s, sizeof(s), W - tx - 6);
    text(s, tx, y + 14, severityColor(last->severity));
    useFont(2);
    snprintf(s, sizeof(s), "%s from %s", last->clock[0] ? last->clock : "--:--", last->src);
    text(s, tx, y + 34, TEXT);
  }
  useFont(1);
  if (announce) {
    drawOkButton();
  } else if (noticeUntil && (long)(noticeUntil - millis()) > 0) {
    fit(notice, s, sizeof(s), W - 170);
    text(s, W - 6, y + 2, noticeColor, TR_DATUM);
  } else {
    snprintf(s, sizeof(s), "%d event%s, %d on traps", sys.events, sys.events == 1 ? "" : "s", sys.hits);
    text(s, W - 6, y + 2, sys.hits ? AMBER : DIM, TR_DATUM);
  }
}

static void drawBreakers() {
  clearBody();
  for (int i = 0; i < nBreakers; i++) drawTile(i);
  if (!nBreakers) {
    useFont(BOLD);
    text(joined ? "opening decoys..." : "waiting for Wi-Fi...", W / 2, 80, DIM, TC_DATUM);
  }
  drawLastCapture();
}

// ---- history and detail ---------------------------------------------------------------

static const int ROW_H = 22, ROWS = 8;

static const UiEvent &historyAt(int k) { return history[(historyHead - k + HISTORY * 2) % HISTORY]; }

static void drawHistoryRow(int row) {
  const int k = historyTop + row, y = BODY + 2 + row * ROW_H;
  const bool sel = k == historySel;
  const int trapW = touchMode ? 66 : 106;
  tft->fillRect(0, y, touchMode ? W - SCROLL_W : W, ROW_H, sel ? PANEL2 : BG);
  if (k >= historyCount) return;
  const UiEvent &e = historyAt(k);
  tft->fillRect(0, y + 2, 3, ROW_H - 4, e.trap[0] ? severityColor(e.severity) : EDGE);
  useFont(2);
  char s[64];
  text(e.clock[0] ? e.clock : "--:--", 8, y + 3, DIM);
  snprintf(s, sizeof(s), "%u", e.port);
  text(s, 50, y + 3, TEXT);
  text(e.src, 96, y + 3, TEXT);
  if (e.trap[0]) {
    fit(e.trap, s, sizeof(s), trapW);
    text(s, 210, y + 3, severityColor(e.severity));
  } else if (e.user[0]) {
    snprintf(s, sizeof(s), "login %s", e.user);
    char t[40];
    fit(s, t, sizeof(t), trapW);
    text(t, 210, y + 3, DIM);
  } else {
    snprintf(s, sizeof(s), "%s %s", e.method[0] ? e.method : e.service, e.path);
    char t[40];
    fit(s, t, sizeof(t), trapW);
    text(t, 210, y + 3, DIM);
  }
}

// Page up / page down buttons in a column on the right, dim at either end.
static void drawScrollButtons() {
  if (!touchMode) return;
  const int x = W - SCROLL_W, h = H - BOTTOM - 2 - BODY, half = h / 2;
  tft->fillRect(x, BODY, SCROLL_W, h, BG);
  tft->drawFastVLine(x, BODY, h, EDGE);
  for (int i = 0; i < 2; i++) {
    const bool up = i == 0;
    const bool can = up ? historyTop > 0 : historyTop + ROWS < historyCount;
    const int y0 = BODY + i * half, cx = x + SCROLL_W / 2, cy = y0 + half / 2;
    tft->fillRoundRect(x + 5, y0 + 5, SCROLL_W - 9, half - 10, 6, PANEL);
    const uint16_t c = can ? ACCENT : EDGE;
    if (up)
      tft->fillTriangle(cx - 10, cy + 6, cx + 10, cy + 6, cx, cy - 7, c);
    else
      tft->fillTriangle(cx - 10, cy - 6, cx + 10, cy - 6, cx, cy + 7, c);
  }
}

static void drawHistory() {
  clearBody();
  if (!historyCount) {
    useFont(BOLD);
    text("nothing captured yet", W / 2, 90, DIM, TC_DATUM);
    return;
  }
  for (int r = 0; r < ROWS; r++) drawHistoryRow(r);
  drawScrollButtons();
}

static void drawDetail() {
  clearBody();
  const UiEvent &e = detail;
  int y = BODY + 4;
  useFont(BOLD);
  char s[96];
  fit(e.trap[0] ? e.trap : "connection", s, sizeof(s), 220);
  text(s, 8, y, e.trap[0] ? severityColor(e.severity) : TEXT);
  pill(severityText(e.severity), W - 8 - 60, y + 2, e.trap[0] ? severityColor(e.severity) : EDGE, BG);
  y += 22;
  useFont(2);
  if (e.title[0]) y = wrap(e.title, 8, y, W - 16, 2, 16, TEXT) + 4;
  // A label and its value; long values wrap onto the lines left above the bottom bar.
  auto row = [&](const char *label, const char *value, int maxLines = 1) {
    if (!value[0] || y > H - BOTTOM - 18) return;
    text(label, 8, y, DIM);
    const int room = (H - BOTTOM - 4 - y) / 17;
    y = wrapChars(value, 88, y, W - 96, max(1, min(maxLines, room)), 17, TEXT);
  };
  row("when", e.clock[0] ? e.clock : "--:--");
  row("from", e.src);
  snprintf(s, sizeof(s), "%u (%s)", e.port, e.service);
  row("port", s);
  if (e.method[0]) {
    char request[160];
    snprintf(request, sizeof(request), "%s %s", e.method, e.path);
    row("request", request, 4);
  }
  row("agent", e.userAgent, 3);
  if (e.user[0] || e.pass[0]) {
    snprintf(s, sizeof(s), "%s / %s", e.user, e.pass);
    row("login", s);
  }
}

// ---- stats ----------------------------------------------------------------------------

static void bump(Count *table, int n, const char *key) {
  int empty = -1, least = 0;
  for (int i = 0; i < n; i++) {
    if (table[i].count && !strcmp(table[i].key, key)) {
      table[i].count++;
      return;
    }
    if (!table[i].count && empty < 0) empty = i;
    if (table[i].count < table[least].count) least = i;
  }
  const int slot = empty >= 0 ? empty : least;  // forget the least seen
  snprintf(table[slot].key, sizeof(table[slot].key), "%s", key);
  table[slot].count = 1;
}

// The k-th largest entry (k from 0), or nullptr.
static const Count *top(const Count *table, int n, int k) {
  static bool used[16];
  memset(used, 0, sizeof(used));
  const Count *best = nullptr;
  for (int round = 0; round <= k; round++) {
    best = nullptr;
    int bi = -1;
    for (int i = 0; i < n; i++)
      if (table[i].count && !used[i] && (!best || table[i].count > best->count)) {
        best = &table[i];
        bi = i;
      }
    if (!best) return nullptr;
    used[bi] = true;
  }
  return best;
}

static void drawStats() {
  clearBody();
  char s[48];
  int y = BODY + 4;
  useFont(1);
  text("BY PORT", 8, y, DIM);
  text("TOP SOURCES", 168, y, DIM);
  y += 12;
  int maxPort = 1;
  for (const Count &c : portCounts) maxPort = max(maxPort, c.count);
  useFont(2);
  for (int k = 0; k < 5; k++) {
    const Count *c = top(portCounts, 12, k);
    if (!c) break;
    text(c->key, 8, y + k * 17, TEXT);
    const int bw = 70 * c->count / maxPort;
    tft->fillRect(56, y + k * 17 + 4, max(bw, 2), 8, ACCENT);
    snprintf(s, sizeof(s), "%d", c->count);
    text(s, 132, y + k * 17, DIM);
  }
  for (int k = 0; k < 5; k++) {
    const Count *c = top(srcCounts, 16, k);
    if (!c) break;
    text(c->key, 168, y + k * 17, TEXT);
    snprintf(s, sizeof(s), "%d", c->count);
    text(s, W - 8, y + k * 17, DIM, TR_DATUM);
  }
  y = BODY + 104;
  useFont(1);
  text("LAST 24 HOURS", 8, y, DIM);
  text("TOP TRAPS", 168, y, DIM);
  int maxHour = 1;
  for (int h : hourly) maxHour = max(maxHour, h);
  const int baseY = y + 70;
  for (int h = 0; h < 24; h++) {
    const int bh = 56 * hourly[h] / maxHour;
    tft->fillRect(8 + h * 6, baseY - bh, 4, max(bh, 1), hourly[h] ? AMBER : EDGE);
  }
  useFont(1);
  text("0h", 8, baseY + 3, DIM);
  text("12h", 80, baseY + 3, DIM);
  text("23h", 146, baseY + 3, DIM, TR_DATUM);
  useFont(2);
  for (int k = 0; k < 4; k++) {
    const Count *c = top(trapCounts, 16, k);
    if (!c) {
      if (!k) text("none yet", 168, y + 12, DIM);
      break;
    }
    fit(c->key, s, sizeof(s), 120);
    text(s, 168, y + 12 + k * 17, TEXT);
    snprintf(s, sizeof(s), "%d", c->count);
    text(s, W - 8, y + 12 + k * 17, DIM, TR_DATUM);
  }
}

// ---- system ---------------------------------------------------------------------------

static void drawSystem() {
  clearBody();
  char s[64];
  int y = BODY + 4;
  useFont(2);
  auto row = [&](const char *label, const char *value, uint16_t color = TEXT) {
    text(label, 8, y, DIM);
    char v[64];
    fit(value, v, sizeof(v), W - 112);
    text(v, 104, y, color);
    y += 18;
  };
  row("name", name);
  row("address", joined ? ip : "offline", joined ? TEXT : AMBER);
  if (sys.rssi) snprintf(s, sizeof(s), "%s, %d dBm", sys.ssid, sys.rssi);
  else snprintf(s, sizeof(s), "%s", sys.ssid);
  row("Wi-Fi", s);
  snprintf(s, sizeof(s), "%lud %luh %lum", sys.uptimeS / 86400, sys.uptimeS / 3600 % 24, sys.uptimeS / 60 % 60);
  row("up", s);
  snprintf(s, sizeof(s), "%d, version %lu", sys.traps, (unsigned long)sys.trapsVersion);
  row("traps", s);
  row("last update", sys.lastUpdate[0] ? sys.lastUpdate : "not yet");
  if (sys.alertTargets)
    snprintf(s, sizeof(s), "%d target%s, %d sent, %d failed", sys.alertTargets, sys.alertTargets > 1 ? "s" : "",
             sys.alertsSent, sys.alertsFailed);
  else
    snprintf(s, sizeof(s), "off (no alerts.json)");
  row("alerts", s, sys.alertsFailed ? AMBER : TEXT);
  snprintf(s, sizeof(s), "%d, %d on traps, %d dropped", sys.events, sys.hits, sys.dropped);
  row("events", s);
  if (sys.radioHeap >= 0) {
    snprintf(s, sizeof(s), "%ld KB free", sys.radioHeap / 1024);
    row("radio", s);
  }
  row("version", WG_VERSION);
}

// ---- alarm ----------------------------------------------------------------------------

static bool honkFrame = false;
static unsigned long lastHonk = 0;

static void drawAlarm() {
  const uint8_t sev = alarmEvent.severity;
  const uint16_t color = severityColor(sev);
  const uint16_t back = sev >= 5 ? rgb(60, 8, 8) : sev == 4 ? rgb(60, 32, 4) : rgb(14, 24, 44);
  tft->fillScreen(back);
  tft->fillRect(0, 0, W, 30, color);
  useFont(BOLD12);
  text("INTRUSION", W / 2, 4, BG, TC_DATUM);
  drawSprite(ATTACK_UP, 2, 48, 3, back);
  int y = 40;
  const int x = 132;
  useFont(BOLD18);
  text("HONK!", x, y, YELLOW);
  y += 36;
  useFont(BOLD);
  char s[80];
  fit(alarmEvent.trap, s, sizeof(s), W - x - 6);
  text(s, x, y, TEXT);
  y += 20;
  useFont(2);
  y = wrap(alarmEvent.title, x, y, W - x - 6, 2, 16, TEXT) + 4;
  snprintf(s, sizeof(s), "from %s", alarmEvent.src);
  text(s, x, y, TEXT);
  y += 17;
  snprintf(s, sizeof(s), "port %u (%s)", alarmEvent.port, alarmEvent.service);
  text(s, x, y, DIM);
  y += 17;
  snprintf(s, sizeof(s), "at %s, %s", alarmEvent.clock[0] ? alarmEvent.clock : "--:--", severityText(sev));
  text(s, x, y, color);
  useFont(1);
  text(hints.alarm, W / 2, H - 12, TEXT, TC_DATUM);
}

// ---- screens --------------------------------------------------------------------------

static void drawScreen() {
  if (alarmUp) return drawAlarm();
  if (screen == SCR_BOOT) return drawBoot();
  drawTop();
  const char *hint;
  switch (screen) {
    case SCR_BREAKERS:
      drawBreakers();
      hint = hints.breakers;
      break;
    case SCR_HISTORY:
      drawHistory();
      hint = hints.history;
      break;
    case SCR_DETAIL:
      drawDetail();
      hint = hints.detail;
      break;
    case SCR_STATS:
      drawStats();
      hint = "since the goose started";
      break;
    default:
      drawSystem();
      hint = hints.system;
      break;
  }
  drawBottom(hint);
}

static void show(Screen s) {
  screen = s;
  drawScreen();
}

static void wake() {
  lastInputMs = millis();
  if (!displayOn) {
    displayOn = true;
    if (setBacklight) setBacklight(true);
  }
}

// ---- API ------------------------------------------------------------------------------

void uiBegin(TFT_eSPI &display, void (*backlight)(bool on)) {
  tft = &display;
  setBacklight = backlight;
  tft->setRotation(3);
  for (BootLine &b : boot) {
    b.state = STEP_WAIT;
    b.detail[0] = 0;
  }
  lastInputMs = millis();
  show(SCR_BOOT);
}

void uiBootStep(BootStep step, StepState state, const char *d) {
  boot[step].state = state;
  snprintf(boot[step].detail, sizeof(boot[step].detail), "%s", d);
  if (screen == SCR_BOOT && !alarmUp) drawBootLine(step);
}

void uiBootProgress(int done, int total) {
  const bool redraw = bootTotal == 0 || done * 20 / max(total, 1) != bootDone * 20 / max(bootTotal, 1);
  bootDone = done;
  bootTotal = total;
  if (redraw && screen == SCR_BOOT && !alarmUp) drawBootLine(BOOT_TRAPS);
}

void uiBootDone() {
  if (screen == SCR_BOOT) show(SCR_BREAKERS);
}

void uiSetName(const char *n) {
  snprintf(name, sizeof(name), "%s", n);
  if (screen != SCR_BOOT && !alarmUp) drawTop();
}

void uiSetNetwork(bool j, const char *addr) {
  const bool changed = j != joined || strcmp(ip, addr);
  joined = j;
  snprintf(ip, sizeof(ip), "%s", addr);
  if (changed && screen != SCR_BOOT && !alarmUp) drawScreen();
}

void uiSetClock(const char *hhmm) {
  if (!strcmp(clockText, hhmm)) return;
  snprintf(clockText, sizeof(clockText), "%s", hhmm);
  if (screen != SCR_BOOT && !alarmUp) drawTop();
}

void uiSetMuted(bool m) {
  muted = m;
  if (screen != SCR_BOOT && !alarmUp) drawTop();
}

void uiSetPorts(const uint16_t *ports, int n, int rotating, const uint16_t *next) {
  Breaker old[5];
  memcpy(old, breakers, sizeof(old));
  const int oldN = nBreakers;
  nBreakers = min(n, 5);
  for (int i = 0; i < nBreakers; i++) {
    Breaker b = {};
    b.port = ports[i];
    b.rotating = rotating >= 0 && i >= rotating;
    for (int j = 0; j < oldN; j++)  // keep the state of ports that stay
      if (old[j].port == b.port) {
        b = old[j];
        b.rotating = rotating >= 0 && i >= rotating;
      }
    breakers[i] = b;
  }
  for (int i = 0; i < nBreakers; i++)
    nextPorts[i] = rotating >= 0 && i >= rotating ? next[i - rotating] : 0;
  if (screen == SCR_BREAKERS && !alarmUp) drawBreakers();
}

void uiSetRotation(long left, long period, bool held) {
  const bool changed = left != rotationLeft || held != rotationHeld;
  rotationLeft = left;
  rotationPeriod = period;
  rotationHeld = held;
  if (!changed || screen != SCR_BREAKERS || alarmUp) return;
  for (int i = 0; i < nBreakers; i++)
    if (breakers[i].rotating) drawTileFooter(i);
}

void uiSetSystem(const UiSystem &s) {
  sys = s;
  if (screen == SCR_SYSTEM && !alarmUp) drawSystem();
}

void uiEvent(const UiEvent &e) {
  historyHead = (historyHead + 1) % HISTORY;
  history[historyHead] = e;
  if (historyCount < HISTORY) historyCount++;
  if (screen == SCR_HISTORY && historySel > 0) {  // keep the cursor on the same event
    historySel = min(historySel + 1, historyCount - 1);
    historyTop = min(historyTop + 1, max(historyCount - ROWS, 0));
  }

  char key[24];
  snprintf(key, sizeof(key), "%u", e.port);
  bump(portCounts, 12, key);
  bump(srcCounts, 16, e.src);
  if (e.trap[0]) bump(trapCounts, 16, e.trap);
  const int hour = e.clock[0] ? atoi(e.clock) : (int)(millis() / 3600000UL % 24);
  hourly[hour % 24]++;

  for (int i = 0; i < nBreakers; i++) {
    Breaker &b = breakers[i];
    if (b.port != e.port) continue;
    snprintf(b.at, sizeof(b.at), "%s", e.clock[0] ? e.clock : "--:--");
    b.activityMs = millis();
    if (e.trap[0]) {
      if (b.state != 2 || e.severity > b.severity) b.severity = e.severity;
      b.state = 2;  // the lever falls in uiLoop
    } else if (b.state == 0) {
      b.state = 1;
    }
  }

  if (e.trap[0]) {
    alarmUp = true;
    alarmEvent = e;
    alarmStart = millis();
    lastHonk = 0;
    wake();
    drawAlarm();
  } else if (!alarmUp && screen == SCR_BREAKERS) {
    drawBreakers();
  } else if (!alarmUp && screen == SCR_HISTORY) {
    drawHistory();
  }
}

bool uiUpdatePending() { return updatedVersion != 0; }

void uiTrapsUpdated(uint32_t version, int traps, int delta, const char *when) {
  updatedVersion = version;
  updatedTraps = traps;
  updatedDelta = delta;
  snprintf(updatedAt, sizeof(updatedAt), "%s", when);
  if (screen == SCR_BREAKERS && !alarmUp) drawLastCapture();
}

void uiNotice(const char *t, uint16_t color) {
  snprintf(notice, sizeof(notice), "%s", t);
  noticeColor = color;
  noticeUntil = millis() + 8000;
  if (screen == SCR_BREAKERS && !alarmUp) drawLastCapture();
}

bool uiAlarmActive() { return alarmUp; }

void uiInput(UiInput in) {
  if (in == IN_NONE) return;
  const bool wasOff = !displayOn;
  wake();
  if (wasOff && in != IN_DISPLAY) return;  // the first press only wakes the screen
  if (in == IN_DISPLAY) {
    displayOn = !wasOff ? false : true;
    if (setBacklight) setBacklight(displayOn);
    return;
  }
  if (in == IN_MUTE) return;  // the board toggles its buzzer and calls uiSetMuted
  if (alarmUp) {
    if (in == IN_ACK || in == IN_PRESS) {
      alarmUp = false;
      drawScreen();
    }
    return;
  }
  if (screen == SCR_BOOT) return;
  if (in == IN_HOME) {
    if (screen != SCR_BREAKERS) show(SCR_BREAKERS);
    return;
  }
  if (in == IN_ACK) {  // reset tripped breakers, dismiss the update banner
    // Only a banner that is showing counts as seen: a tripped breaker hides it.
    if (screen == SCR_BREAKERS && !anyTripped()) updatedVersion = 0;
    for (int i = 0; i < nBreakers; i++)
      if (breakers[i].state) breakers[i].state = 0;
    if (screen == SCR_BREAKERS) drawBreakers();
    return;
  }
  if (screen == SCR_DETAIL) {
    if (in == IN_PRESS || in == IN_LEFT) show(SCR_HISTORY);
    return;
  }
  if (in == IN_LEFT || in == IN_RIGHT) {
    int i = 0;
    while (i < N_CYCLE && CYCLE[i] != screen) i++;
    i = (i + (in == IN_RIGHT ? 1 : N_CYCLE - 1)) % N_CYCLE;
    show(CYCLE[i]);
    return;
  }
  if (screen == SCR_HISTORY && historyCount) {
    const int old = historySel, oldTop = historyTop;
    if (in == IN_DOWN) historySel = min(historySel + 1, historyCount - 1);
    if (in == IN_UP) historySel = max(historySel - 1, 0);
    if (in == IN_PAGE_DOWN) historySel = historyTop = min(historyTop + ROWS, max(historyCount - ROWS, 0));
    if (in == IN_PAGE_UP) historySel = historyTop = max(historyTop - ROWS, 0);
    if (historySel < historyTop) historyTop = historySel;
    if (historySel >= historyTop + ROWS) historyTop = historySel - ROWS + 1;
    if (in == IN_PRESS) {
      detail = historyAt(historySel);
      show(SCR_DETAIL);
      return;
    }
    if (historyTop != oldTop) {
      drawHistory();
    } else if (old != historySel) {
      drawHistoryRow(old - historyTop);
      drawHistoryRow(historySel - historyTop);
      drawScrollButtons();
    }
  }
}

bool uiDisplayOn() { return displayOn; }

UiInput uiTouchAt(int x, int y) {
  if (!displayOn) return IN_PRESS;  // only wakes the screen
  if (alarmUp) return IN_ACK;
  if (y < TOP + 10) return IN_MUTE;
  if (screen == SCR_BOOT) return IN_NONE;
  if (screen == SCR_DETAIL) return IN_PRESS;  // back to the list
  if (screen == SCR_HISTORY && touchMode && historyCount) {
    if (x >= W - SCROLL_W) return y < BODY + (H - BOTTOM - 2 - BODY) / 2 ? IN_PAGE_UP : IN_PAGE_DOWN;
    const int row = (y - BODY - 2) / ROW_H, k = historyTop + row;
    if (y < BODY + 2 || row >= ROWS || k >= historyCount) return IN_NONE;
    historySel = k;
    return IN_PRESS;
  }
  if (screen == SCR_BREAKERS && updatedVersion && !anyTripped() && x >= OK_X - 8 && y >= OK_Y - 8 &&
      y < H - BOTTOM)
    return IN_ACK;
  if (x < 80) return IN_LEFT;
  if (x >= W - 80) return IN_RIGHT;
  return IN_NONE;
}

void uiLoop() {
  const unsigned long now = millis();
  if (alarmUp) {
    // Honk fast for 6 s, then now and then; leave after a minute without a press.
    const unsigned long every = now - alarmStart < 6000 ? 300 : 2000;
    if (now - lastHonk >= every) {
      lastHonk = now;
      honkFrame = !honkFrame;
      const uint8_t sev = alarmEvent.severity;
      const uint16_t back = sev >= 5 ? rgb(60, 8, 8) : sev == 4 ? rgb(60, 32, 4) : rgb(14, 24, 44);
      drawSprite(honkFrame ? ATTACK_DOWN : ATTACK_UP, 2, 48, 3, back);  // flapping
    }
    if (now - alarmStart > ALARM_MS) {
      alarmUp = false;
      drawScreen();
    }
    return;
  }
  if (screen == SCR_BREAKERS) {
    static unsigned long lastFrame = 0;
    if (now - lastFrame >= 40) {
      lastFrame = now;
      for (int i = 0; i < nBreakers; i++) {
        Breaker &b = breakers[i];
        const int target = b.state == 2 ? 20 : 0;
        if (b.lever != target) {  // the lever snaps down when a breaker trips
          b.lever += b.lever < target ? 5 : -5;
          if (b.lever >= 20 || b.lever <= 0) drawTile(i);
          else drawLever(i);
        }
        if (b.state == 1 && now - b.activityMs > 60000) {  // the amber light fades back to armed
          b.state = 0;
          drawTile(i);
        }
      }
    }
    static bool noticeShown = false;
    const bool noticeNow = noticeUntil && (long)(noticeUntil - now) > 0;
    if (noticeShown != noticeNow) {
      noticeShown = noticeNow;
      drawLastCapture();
    }
  }
  if (sleepMs && displayOn && now - lastInputMs > sleepMs) {
    displayOn = false;
    if (setBacklight) setBacklight(false);
  }
}
