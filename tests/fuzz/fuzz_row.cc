// A row from the radio's serial port ("$REQ,id,port,ip,wait,hex*XX" and the others).
// Checksums make garbage unlikely, but a damaged or forged row must never hurt.
#include "common.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
  const char *root = getenv("WATCHGOOSE_SDCARD");
  SD_ROOT = root ? root : "sdcard";
  if (!trapsLoad(nullptr)) abort();
  return 0;
}

static void handleRow(char *row) {
  char *fields[8] = {};
  const int n = splitRow(row, fields, 8);
  if (n > 4 && !strcmp(fields[0], "REQ")) {
    static char buf[CAPTURE + 1];
    const int len = hexDecode(n > 5 ? fields[5] : "", buf, CAPTURE);
    buf[len] = 0;
    handleRequest(buf, len);
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static char row[CAPTURE * 2 + 64];  // main's line buffer
  if (size + 3 >= sizeof(row)) return 0;  // main drops longer lines
  memcpy(row, data, size);
  row[size] = 0;
  handleRow(row);  // as it came: almost always a bad checksum

  // Again with a valid checksum, so mutations reach the code behind the check.
  memcpy(row, data, size);
  row[size] = 0;
  char *star = strrchr(row, '*');
  if (row[0] == '$' && star) {
    uint8_t sum = 0;
    for (char *p = row + 1; p < star; p++) sum ^= *p;
    snprintf(star + 1, 3, "%02X", sum);
    handleRow(row);
  }
  return 0;
}
