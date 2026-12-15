// SAMD51 side of the Wio Terminal: runs the app (app/) and reaches the decoys on the
// RTL8720DN (radio/) over Serial2. This file only supplies the board: keys, buzzer,
// screen, SD card and the radio's enable pin.
//
//   A        acknowledge the alarm, reset tripped breakers
//   B        mute / unmute the buzzer
//   C        tap: back to the breakers; hold 2 s: screen off (any key or alarm wakes it)
//   5-way    left/right: screens, up/down: scroll, press: open / back
#include <Seeed_Arduino_FS.h>
#include <TFT_eSPI.h>
#include <initializer_list>

#include "app.h"
#include "ui.h"

static_assert(SERIAL_BUFFER_SIZE >= 2048, "build with boards/wio/build.sh (bigger serial buffer)");

static TFT_eSPI tft;

static void backlight(bool on) { digitalWrite(LCD_BACKLIGHT, on ? HIGH : LOW); }

static bool sdBegin() { return SD.begin(SDCARD_SS_PIN, SDCARD_SPI, 4000000UL); }

// 4 kHz is the buzzer's resonance (Seeed: 78 dB at 10 cm), its loudest pitch.
static void beep(int ms) { tone(WIO_BUZZER, 4000, ms); }

static void reboot() {
  Serial.flush();
  delay(100);
  NVIC_SystemReset();
}

static bool usbOpen() { return Serial.dtr(); }

static void startRadio() {
  RTL8720D.begin(115200);
  digitalWrite(RTL8720D_CHIP_PU, HIGH);
}

static bool pressed(int pin) {
  static bool down[64];
  static unsigned long changed[64];
  const bool now = digitalRead(pin) == LOW;
  if (now == down[pin] || millis() - changed[pin] < 30) return false;
  down[pin] = now;
  changed[pin] = millis();
  return now;
}

void setup() {
  Serial.begin(115200);
  for (int pin : {WIO_KEY_A, WIO_KEY_B, WIO_KEY_C, WIO_5S_UP, WIO_5S_DOWN, WIO_5S_LEFT, WIO_5S_RIGHT,
                  WIO_5S_PRESS})
    pinMode(pin, INPUT_PULLUP);
  pinMode(WIO_BUZZER, OUTPUT);
  pinMode(LCD_BACKLIGHT, OUTPUT);
  backlight(true);
  tft.begin();
  uiSetKeyLabels("C", "B", "A");
  uiBegin(tft, backlight);

  // Hold the radio in reset while the traps load, so its rows do not pile up.
  pinMode(RTL8720D_CHIP_PU, OUTPUT);
  digitalWrite(RTL8720D_CHIP_PU, LOW);

  AppBoard board = {&RTL8720D, &Serial, usbOpen, &tft, sdBegin, beep, reboot, startRadio};
  appBegin(board);
}

void loop() {
  // C: a tap goes home; held for 2 s it turns the screen off (any key or alarm wakes it).
  static unsigned long cDown = 0;
  static bool cHeld = false;
  const bool c = digitalRead(WIO_KEY_C) == LOW;
  if (c && !cDown) {
    cDown = millis();
    cHeld = false;
  } else if (c && !cHeld && millis() - cDown >= 2000) {
    cHeld = true;
    appInput(IN_DISPLAY);
  } else if (!c && cDown) {
    if (!cHeld && millis() - cDown > 30) appInput(IN_HOME);
    cDown = 0;
  }
  if (pressed(WIO_KEY_B)) appInput(IN_MUTE);
  if (pressed(WIO_KEY_A)) appInput(IN_ACK);
  if (pressed(WIO_5S_LEFT)) appInput(IN_LEFT);
  if (pressed(WIO_5S_RIGHT)) appInput(IN_RIGHT);
  if (pressed(WIO_5S_UP)) appInput(IN_UP);
  if (pressed(WIO_5S_DOWN)) appInput(IN_DOWN);
  if (pressed(WIO_5S_PRESS)) appInput(IN_PRESS);
  appLoop();
}
