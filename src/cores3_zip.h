// A small ZIP writer (stored, no compression) for the log bundle, as the
// Tab5 makes: /logs.zip in a browser and the Discord send use the same files.
// Each entry is written with a data descriptor, so files are streamed from the
// SD card without knowing their CRC first.
#pragma once
#include <Arduino.h>
#include <FS.h>
#include <vector>
#include "rom/crc.h"

struct ZipW {
  // sink: called with each piece of the archive; return false to stop
  std::function<bool(const uint8_t *, size_t)> sink;
  bool ok = true;
  uint32_t off = 0;
  struct Ent { String name; uint32_t crc, size, off; uint16_t dt, dd; bool desc; };
  std::vector<Ent> ents;

  void put(const void *p, size_t n) {
    if (!ok || !n) return;
    ok = sink((const uint8_t *)p, n);
    off += n;
  }
  void u16(uint16_t v) { uint8_t b[2] = {(uint8_t)v, (uint8_t)(v >> 8)}; put(b, 2); }
  void u32(uint32_t v) { uint8_t b[4] = {(uint8_t)v, (uint8_t)(v >> 8), (uint8_t)(v >> 16), (uint8_t)(v >> 24)}; put(b, 4); }
  static void dosTime(time_t t, uint16_t &dt, uint16_t &dd) {
    struct tm tm;
    if (t < 1700000000 || !localtime_r(&t, &tm)) { dt = 0; dd = (1 << 5) | 1; return; }
    dt = (tm.tm_hour << 11) | (tm.tm_min << 5) | (tm.tm_sec / 2);
    dd = ((tm.tm_year - 80) << 9) | ((tm.tm_mon + 1) << 5) | tm.tm_mday;
  }
  // one entry from memory
  void addMem(const String &name, const uint8_t *p, size_t n, time_t when) {
    Ent e{name, 0, (uint32_t)n, off, 0, 0, false};
    dosTime(when, e.dt, e.dd);
    e.crc = crc32_le(0, p, n);
    header(e, false);
    put(p, n);
    ents.push_back(e);
  }
  // one entry streamed from a file
  void addFile(const String &name, File &f) {
    Ent e{name, 0, 0, off, 0, 0, true};
    dosTime(f.getLastWrite(), e.dt, e.dd);
    header(e, true);
    static uint8_t buf[2048];
    uint32_t crc = 0, n = 0;
    while (ok) {
      int k = f.read(buf, sizeof(buf));
      if (k <= 0) break;
      crc = crc32_le(crc, buf, k);
      put(buf, k);
      n += k;
    }
    e.crc = crc;
    e.size = n;
    u32(0x08074b50);  // data descriptor
    u32(e.crc);
    u32(e.size);
    u32(e.size);
    ents.push_back(e);
  }
  void header(const Ent &e, bool desc) {
    u32(0x04034b50);
    u16(20);
    u16(desc ? 0x0808 : 0x0800);  // UTF-8 names (+ data descriptor)
    u16(0);                       // stored
    u16(e.dt);
    u16(e.dd);
    u32(desc ? 0 : e.crc);
    u32(desc ? 0 : e.size);
    u32(desc ? 0 : e.size);
    u16(e.name.length());
    u16(0);
    put(e.name.c_str(), e.name.length());
  }
  void finish() {
    uint32_t cd = off;
    for (auto &e : ents) {
      u32(0x02014b50);
      u16(20);
      u16(20);
      u16(e.desc ? 0x0808 : 0x0800);
      u16(0);
      u16(e.dt);
      u16(e.dd);
      u32(e.crc);
      u32(e.size);
      u32(e.size);
      u16(e.name.length());
      u16(0);
      u16(0);
      u16(0);
      u16(0);
      u32(0);
      u32(e.off);
      put(e.name.c_str(), e.name.length());
    }
    uint32_t cdLen = off - cd;
    u32(0x06054b50);
    u16(0);
    u16(0);
    u16(ents.size());
    u16(ents.size());
    u32(cdLen);
    u32(cd);
    u16(0);
  }
};
