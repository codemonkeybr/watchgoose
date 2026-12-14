// An attacker's request, as the radio hands it over: up to 768 arbitrary bytes.
#include "common.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
  const char *root = getenv("WATCHGOOSE_SDCARD");
  SD_ROOT = root ? root : "sdcard";
  if (!trapsLoad(nullptr)) abort();  // no traps: the run would prove nothing
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static char buf[CAPTURE + 1];
  const int len = size < (size_t)CAPTURE ? (int)size : CAPTURE;
  memcpy(buf, data, len);
  buf[len] = 0;
  handleRequest(buf, len);
  return 0;
}
