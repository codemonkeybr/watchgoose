#pragma once
// Host stand-in for the SD library: serves sdcard/ from the PC's disk.
#include <cstdio>
#include <cstdint>
#include <string>
#include <dirent.h>
#include <sys/stat.h>
#define FILE_READ 1
extern std::string SD_ROOT;
struct File {
  FILE *f = nullptr; DIR *d = nullptr; std::string path; char nm[256] = "";
  explicit operator bool() const { return f || d; }
  int read() { return f ? fgetc(f) : -1; }
  size_t readBytes(char *b, size_t n) { return f ? fread(b, 1, n, f) : 0; }
  char *name() { return nm; }
  uint32_t position() { return f ? ftell(f) : 0; }
  uint32_t size() { if (!f) return 0; long at = ftell(f); fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, at, SEEK_SET); return n; }
  // Like the real library: returns the error code, so 0 (false) means success.
  bool seek(uint32_t pos) { return f ? fseek(f, pos, SEEK_SET) != 0 : true; }
  bool isDirectory() { return d != nullptr; }
  void close() { if (f) fclose(f); if (d) closedir(d); f = nullptr; d = nullptr; }
  File openNextFile() {
    File out;
    for (dirent *e; d && (e = readdir(d));) {
      if (e->d_name[0] == '.') continue;
      std::string full = path + "/" + e->d_name; struct stat st; stat(full.c_str(), &st);
      out.path = full; snprintf(out.nm, sizeof(out.nm), "%s", e->d_name);
      if (S_ISDIR(st.st_mode)) out.d = opendir(full.c_str()); else out.f = fopen(full.c_str(), "rb");
      return out;
    }
    return out;
  }
};
struct SDClass {
  File open(const char *p, int = FILE_READ) {
    File out; out.path = SD_ROOT + p; struct stat st;
    if (stat(out.path.c_str(), &st)) return out;
    if (S_ISDIR(st.st_mode)) out.d = opendir(out.path.c_str()); else out.f = fopen(out.path.c_str(), "rb");
    return out;
  }
};
extern SDClass SD;
