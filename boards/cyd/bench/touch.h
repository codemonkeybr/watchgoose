// XPT2046 resistive touch controller of the CYD, bit-banged: it sits on pins of its
// own (CLK 25, MOSI 32, MISO 39, CS 33, IRQ 36) while both hardware SPI buses are
// taken by the screen and the SD card. The controller is slow (2 MHz max), so
// software SPI costs nothing noticeable.
#pragma once
#include <Arduino.h>

struct TouchPoint {
  int x, y;        // screen coordinates, 320x240 landscape
  int rawX, rawY;  // 12-bit readings
  int z;           // pressure
};

class Touch {
 public:
  static const int CLK = 25, MOSI_ = 32, MISO_ = 39, CS = 33, IRQ = 36;
  // Calibration for landscape (setRotation(1)), from taps at the four corners of a
  // CYD: the panel's axes are swapped and both run backwards. Raw readings at the
  // left/right and top/bottom edges.
  int xMin = 350, xMax = 3700, yMin = 600, yMax = 3550;
  bool swapXY = true, flipX = true, flipY = true;

  void begin() {
    pinMode(CLK, OUTPUT);
    pinMode(MOSI_, OUTPUT);
    pinMode(CS, OUTPUT);
    pinMode(MISO_, INPUT);
    pinMode(IRQ, INPUT);
    digitalWrite(CS, HIGH);
    digitalWrite(CLK, LOW);
  }

  // One tap: true once per touch, when the finger goes down.
  bool tapped(TouchPoint &p) {
    bool down = read(p);
    bool edge = down && !wasDown && millis() - lastUp > 80;
    if (!down && wasDown) lastUp = millis();
    wasDown = down;
    return edge;
  }

  bool read(TouchPoint &p) {
    if (digitalRead(IRQ) == HIGH) return false;  // PENIRQ is low while pressed
    digitalWrite(CS, LOW);
    int z1 = transfer(0xB1), z2 = transfer(0xC1);
    int z = z1 + 4095 - z2;
    long sx = 0, sy = 0;
    const int samples = 4;
    transfer(0x91);  // first reading after switching is noisy: discard
    for (int i = 0; i < samples; i++) {
      sy += transfer(0x91);
      sx += transfer(0xD1);
    }
    transfer(0x90);  // power down, PENIRQ enabled
    digitalWrite(CS, HIGH);
    if (z < 300) return false;
    p.rawX = sx / samples;
    p.rawY = sy / samples;
    p.z = z;
    int rx = swapXY ? p.rawY : p.rawX, ry = swapXY ? p.rawX : p.rawY;
    p.x = constrain(map(rx, xMin, xMax, 0, 319), 0, 319);
    p.y = constrain(map(ry, yMin, yMax, 0, 239), 0, 239);
    if (flipX) p.x = 319 - p.x;
    if (flipY) p.y = 239 - p.y;
    return true;
  }

 private:
  bool wasDown = false;
  unsigned long lastUp = 0;

  // Sends a command byte and returns the 12-bit result that follows.
  int transfer(uint8_t cmd) {
    for (int i = 7; i >= 0; i--) {
      digitalWrite(MOSI_, (cmd >> i) & 1);
      digitalWrite(CLK, HIGH);
      delayMicroseconds(1);
      digitalWrite(CLK, LOW);
      delayMicroseconds(1);
    }
    // DIN must stay low while the result comes out: a high bit here is taken as the
    // start of a new command, which restarts the conversion.
    digitalWrite(MOSI_, LOW);
    int v = 0;
    for (int i = 0; i < 16; i++) {
      digitalWrite(CLK, HIGH);
      delayMicroseconds(1);
      v = (v << 1) | digitalRead(MISO_);
      digitalWrite(CLK, LOW);
      delayMicroseconds(1);
    }
    return (v >> 3) & 0xFFF;  // 1 busy bit, 12 data bits, 3 zeros
  }
};
