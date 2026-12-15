// The SD card file system: Seeed's on the Wio Terminal, the core's SD library on the
// ESP32. Both offer the same SD object and File class (open, read, write, rename,
// remove, mkdir, openNextFile), so this is the only place that tells them apart.
#pragma once
#if __has_include(<Seeed_Arduino_FS.h>)
#include <Seeed_Arduino_FS.h>
#else
#include <FS.h>
#include <SD.h>
#endif
