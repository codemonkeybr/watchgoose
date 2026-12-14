// What the update check reads from the network and the SD card: update.json (with and
// without a signature) and the update URL from the config.
#include "common.h"
#include "update.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  UpdateInfo info;
  updateParse((const char *)data, size, info);
  if (size >= 64) {  // first 64 bytes as a signature, the rest as update.json
    static const uint8_t key[32] = {1, 2, 3};
    updateCheck((const char *)data + 64, size - 64, data, key, info);
  }
  char url[300];
  const size_t n = size < sizeof(url) - 1 ? size : sizeof(url) - 1;
  memcpy(url, data, n);
  url[n] = 0;
  Url u;
  parseUrl(url, u);
  return 0;
}
