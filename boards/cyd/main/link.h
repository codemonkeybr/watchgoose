// The rows between the app and the decoys, in memory: on the Wio they cross a UART
// between two chips, on the CYD both run in the same loop. Each end is a Stream;
// what one end writes, the other reads. Both run on the same task, so no locking.
#pragma once
#include <Arduino.h>

class LinkEnd : public Stream {
 public:
  // Allocates the buffer (on the heap: static RAM is scarce on the ESP32).
  void connect(LinkEnd *other) {
    peer = other;
    if (!buf) buf = (uint8_t *)malloc(SIZE);
  }

  int available() override { return (int)(count); }
  int peek() override { return count ? buf[tail] : -1; }
  int read() override {
    if (!count) return -1;
    const uint8_t c = buf[tail];
    tail = (tail + 1) % SIZE;
    count--;
    return c;
  }
  size_t write(uint8_t c) override { return peer->push(&c, 1); }
  size_t write(const uint8_t *data, size_t len) override { return peer->push(data, len); }
  int availableForWrite() override { return (int)(SIZE - peer->count); }
  void flush() override {}

 private:
  // Large enough for a burst of requests (a $REQ is at most ~1.6 KB) or an alert
  // ($POST, ~2.6 KB) between two turns of the loop, and no larger: TLS needs the
  // heap. When full, bytes are dropped: the row's checksum then rejects it.
  static const size_t SIZE = 6144;
  uint8_t *buf = nullptr;
  size_t head = 0, tail = 0, count = 0;
  LinkEnd *peer = nullptr;

  size_t push(const uint8_t *data, size_t len) {
    size_t n = 0;
    for (; buf && n < len && count < SIZE; n++) {
      buf[head] = data[n];
      head = (head + 1) % SIZE;
      count++;
    }
    return n;
  }
};
