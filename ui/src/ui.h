// The watchgoose screens, for any board with a 320x240 TFT_eSPI display.
//
// The board's firmware owns the data and feeds it in (network, ports, events...);
// the UI owns what is on screen. Input arrives as abstract actions, so the Wio's
// buttons and the CYD's touch screen drive the same screens.
//
// Screens: boot, breakers (ports as circuit breakers that trip on an attack),
// history (and the detail of one event), stats, system. An attack on a trap also
// raises a full-screen alarm with the goose honking.
#pragma once
#include <Arduino.h>
#include <TFT_eSPI.h>

enum UiInput : uint8_t {
  IN_LEFT,     // previous screen
  IN_RIGHT,    // next screen
  IN_UP,       // scroll
  IN_DOWN,
  IN_PRESS,    // open / back
  IN_ACK,      // acknowledge the alarm, reset tripped breakers
  IN_MUTE,     // buzzer on/off
  IN_DISPLAY,  // screen on/off
  IN_HOME,     // back to the breakers
  IN_PAGE_UP,  // scroll a page (touch)
  IN_PAGE_DOWN,
  IN_NONE,     // a touch that means nothing where it landed
};

enum BootStep : uint8_t { BOOT_SD, BOOT_CONFIG, BOOT_TRAPS, BOOT_WIFI, BOOT_TIME, BOOT_PORTS, BOOT_STEPS };
enum StepState : uint8_t { STEP_WAIT, STEP_BUSY, STEP_OK, STEP_FAIL, STEP_SKIP };

// One captured connection.
struct UiEvent {
  char clock[6];      // "14:52" local time, "" while the time is unknown
  char src[16];       // attacker
  uint16_t port;
  char service[12];
  uint8_t severity;   // 0 no trap, then 1 info .. 5 critical (as in core/src/traps.h)
  char trap[24];      // first trap hit, "" if none
  char title[64];
  char method[8];
  char path[128];
  char userAgent[96];
  char user[24];      // login typed into Telnet/FTP
  char pass[24];
};

struct UiSystem {
  char ssid[33];
  int rssi;            // dBm, 0 unknown
  unsigned long uptimeS;
  int traps;
  uint32_t trapsVersion;
  char lastUpdate[40];  // result of the last online trap check
  int alertTargets, alertsSent, alertsFailed;
  long radioHeap;       // bytes, -1 unknown
  int events, hits, dropped;
};

// Display control (backlight on/off) belongs to the board.
void uiBegin(TFT_eSPI &tft, void (*backlight)(bool on));

void uiBootStep(BootStep step, StepState state, const char *detail = "");
void uiBootProgress(int done, int total);  // trap loading
void uiBootDone();                         // leave the boot screen

void uiSetName(const char *name);
void uiSetNetwork(bool joined, const char *ip);
void uiSetClock(const char *hhmm);  // "" while unknown
void uiSetMuted(bool muted);
// ports[0..n) are listening (n <= 5); those from index `rotating` on rotate (-1 none),
// and next[i] is what follows the i-th of them (0: it does not change).
void uiSetPorts(const uint16_t *ports, int n, int rotating, const uint16_t *next);
void uiSetRotation(long secondsLeft, long periodS, bool held);
void uiSetSystem(const UiSystem &s);

void uiEvent(const UiEvent &e);          // every logged connection
void uiNotice(const char *text, uint16_t color);  // one-line message (update result...)

// A new trap bundle was installed: stays on the main screen until dismissed there
// (IN_ACK, or a tap on its OK button). version: YYYYMMDDNN; when: local time or "".
void uiTrapsUpdated(uint32_t version, int traps, int delta, const char *when);
bool uiUpdatePending();  // not dismissed yet

void uiInput(UiInput in);
void uiLoop();  // animations and timed redraws: call it often

bool uiAlarmActive();
bool uiDisplayOn();  // false while the screen sleeps (the next input only wakes it)
// The footer hints, in the board's own words (keys on the Wio, touch on the CYD). The
// defaults are the Wio's. Keep each under ~44 characters.
struct UiHints {
  const char *breakers;  // the main screen: screen off, mute, reset breakers
  const char *history;   // scroll, open an event
  const char *detail;    // back
  const char *system;    // home, mute
  const char *alarm;     // acknowledge
};
void uiSetHints(const UiHints &hints);
// A touch screen: the history gets scroll buttons and rows that open with a tap.
void uiSetTouch(bool on);
// What a tap at (x, y) means on the screen as it is now (a tap on a history row also
// moves the cursor there). Pass the result to the app's input handler.
UiInput uiTouchAt(int x, int y);
// Turn the screen off after this long without input; 0 (the default) = never. An alarm
// always turns it on.
void uiSetSleep(unsigned long ms);
