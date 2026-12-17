// The watchgoose app: reads the SD card (config, traps), judges what the decoys
// (decoys/) report, answers HTTP, logs every event to the card, raises alarms on the
// screen (ui/), sends remote alerts and installs signed trap updates. It talks to
// the decoys only through rows on `link`: a UART on the Wio, memory on the CYD.
//
// The board sets up its screen (uiBegin, uiSetHints) and passes its keys or
// touches to appInput().
#pragma once
#include <Arduino.h>
#include <TFT_eSPI.h>

#include "ui.h"

struct AppBoard {
  Stream *link;          // rows to and from the decoys
  Stream *usb;           // "!" commands, the #EV feed, rows relayed for debugging
  bool (*usbOpen)();     // someone is listening on USB (relaying costs time)
  TFT_eSPI *tft;         // for !shot
  bool (*sdBegin)();     // mount the card
  void (*beep)(int ms);  // one short alarm tone
  void (*reboot)();
  void (*startDecoys)(); // called once the traps are loaded
  int rotating;          // rotating ports open at once: 0 = 1 (the Wio), at most 2
};

void appBegin(const AppBoard &board);  // loads config and traps: takes a few seconds
void appLoop();                        // call it often
void appInput(UiInput in);             // a key or touch (IN_MUTE also toggles the buzzer)
