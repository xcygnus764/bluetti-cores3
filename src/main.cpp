// BLUETTI power station controller for the M5Stack CoreS3.
// Connects over BLE, runs the V2 encryption handshake and polls charge, AC/DC
// input/output power and the AC/DC output switches over Modbus-over-BLE.
//
// Controls (all on the touch screen):
//   Tap AC ........................ AC output on/off
//   Tap DC ........................ DC on; turning DC OFF needs a 5 s hold
//   Tap the top-left "[n] MODEL" .. show the next registered station (No.1 -> 4)
//
// Every registered station (up to 4) stays connected at the same time and is
// read in the background, so switching the display is instant.
//   Hold the top-left 2 s ......... station list: register (max 4) / delete
//   Power button, short press ..... screen on/off
// Sounds: short "pi" on every tap, a rising chime for AC, a lower falling one
// for DC, a low "boo" when something fails. SOUND_VOLUME = 0 silences it.
//
// Two tasks: the Bluetooth side (scan, connect, handshake, poll) runs on core 0
// next to the NimBLE host; loop() on core 1 is the UI (touch, drawing).
//
// Protocol and BLE logic ported from nicpottier/bluetti-esp32-controller
// (MIT License, Copyright (c) 2026 Nic Pottier).

#include <M5Unified.h>
#include <NimBLEDevice.h>
#include <Preferences.h>
#include <SPI.h>
#include <SD.h>
#include <esp_sntp.h>
#include <algorithm>
#include <time.h>
#include <sys/time.h>
#include <WiFi.h>
#include <WebServer.h>
#include <ESPmDNS.h>
#include <mdns.h>
#include <math.h>
#include <esp_task_wdt.h>
#include <esp_system.h>
#include <vector>

#include "bluetti_crypto.h"
#include "bluetti_ota.h"
#include "cores3_zip.h"
#include <esp_http_client.h>
#include <esp_crt_bundle.h>
#include <mbedtls/md.h>
#if __has_include("secret_webhook.h")
#include "secret_webhook.h"  // #define LOGSEND_WEBHOOK "https://discord.com/api/webhooks/..." (not in git)
#endif
#ifndef LOGSEND_WEBHOOK
#define LOGSEND_WEBHOOK ""
#endif

// The build must match MAX_SLOTS (platformio.ini build_flags). Without these
// a build with an old platformio.ini registers 9 but connects only 4 or 5.
#if !defined(CONFIG_BT_NIMBLE_MAX_CONNECTIONS) || CONFIG_BT_NIMBLE_MAX_CONNECTIONS < 9
#error "platformio.ini: build_flags needs -DCONFIG_BT_NIMBLE_MAX_CONNECTIONS=9 (use the platformio.ini from this repo)"
#endif
#if !defined(NIMBLE_MAX_ACT) || NIMBLE_MAX_ACT < 10
#error "platformio.ini: build_flags needs -DNIMBLE_MAX_ACT=10 and extra_scripts pre:scripts/nimble_max_act.py"
#endif
#include "fonts.h"

SET_LOOP_TASK_STACK_SIZE(16 * 1024);

// ---- BLE / protocol ----
static const NimBLEUUID SVC_UUID((uint16_t)0xFF00);
static const NimBLEUUID NOTIFY_UUID((uint16_t)0xFF01);
static const NimBLEUUID WRITE_UUID((uint16_t)0xFF02);

static const uint32_t POLL_INTERVAL_MS = 5000;      // normal read interval
static const uint32_t FAST_POLL_MS = 1000;          // right after an AC/DC switch...
static const uint32_t FAST_POLL_WINDOW_MS = 10000;  // ...for this long
static const uint32_t FIRST_REREAD_MS = 500;        // first re-read after a switch
static const uint32_t RESPONSE_TIMEOUT_MS = 3000;
static const uint32_t CHALLENGE_WAIT_MS = 4000;  // no challenge by then => unencrypted device
static const uint32_t HANDSHAKE_TIMEOUT_MS = 20000;
static const uint32_t SESSION_SETTLE_MS = 1500;
static const int MAX_FAILED_POLLS = 3;

static const uint16_t REG_AC = 2011, REG_DC = 2012, REG_LED = 2007;


// ---- notifications (BLE host task -> Bluetooth task), one queue per link ----
struct Chunk {
  uint16_t len;
  uint8_t data[512];
};
static QueueHandle_t cmdQueue;  // UI -> Bluetooth task commands (see struct Cmd)

// ---- shared state (guarded by dataLock) ----
static SemaphoreHandle_t dataLock;
struct Lock {
  bool held = true;
  Lock() { xSemaphoreTakeRecursive(dataLock, portMAX_DELAY); }
  ~Lock() { release(); }
  void release() {
    if (held) xSemaphoreGiveRecursive(dataLock);
    held = false;
  }
};

static volatile bool needRender = true;
static void requestRender() { needRender = true; }
static volatile bool listOpen = false;  // station list screen is shown
enum ListPage : uint8_t { PAGE_REG, PAGE_NEAR, PAGE_WIFI, PAGE_SD };
static volatile ListPage listPage = PAGE_REG;  // registered stations / nearby stations

struct Status {
  bool valid = false;
  String model;
  int soc = -1;
  int acIn = -1, dcIn = -1, acOut = -1, dcOut = -1;
  int acOn = -1, dcOn = -1;  // 1 on, 0 off, -1 unknown
  // the station's own battery figures (registers 100-105, names from the BLUETTI app):
  int packV100 = -1;   // 100 pack voltage, 0.01 V (AORA300 3S 314 Ah: 9.93 V, AORA10 2S: 6.68 V)
  int packI = -1;      // 101 pack current, 0.1 A (800 W charge on AORA300: 74.4 A)
  int chgState = -1;   // 103 0 idle / 1 charging / 2 discharging (to be confirmed)
  int minFull = -1;    // 104 minutes until full, the station's own estimate
  int minEmpty = -1;   // 105 minutes until empty, the station's own estimate
  int packSoc = -1;    // 6005 the battery pack's (BMS) own %, read once a minute
  int packTemp = -100; // battery temperature in C (raw 6007 - 41); -100 = unknown
  int ledMode = -1;    // 2007 built-in light: 0 off, 1 cool white, 2 warm white, 3 SOS; -1 none
  bool hasLed = false;
  // old-layout units with expansion batteries (AC200L / AC300 / AC240 + B300 ...):
  int packCount = 0;   // R91 packs incl. the internal one
  int packCur = 0;     // R96 the pack R92-99 describe now
  int expSoc = -1;     // R99 that pack's own %
  // BLUETTI Charger 1 / 2 (DC chargers), registers 15500-15631 as on the Tab5
  int cgKind = 0;      // 0 = a power station, 1 / 2 = Charger 1 / 2
  int cgSolarW = 0, cgSolarDV = 0, cgOutW = 0, cgOutDV = 0, cgOutCA = 0, cgAltW = 0, cgAltDV = 0;
  int cgBatW = 0, cgBatDV = 0, cgSetDV = 0, cgSetW = 0, cgTopUpW = 0, cgRev = -1, cgRevMode = 0;
  int cgDplus = -1;    // Charger 2: R15514 bit 5 = D+ seen (engine running), masapp 2026-12-22
  int cgState = 0, cgFault = 0, cgBatType = 0, cgCarDV = 0, cgR511 = 0, cgR512 = 0, cgR513 = 0;
  int cgPortDV[6] = {}, cgPortW[6] = {};
  int cgEnIn = 0, cgEnOut = 0;  // Charger 1 totals, 0.1 kWh
  uint16_t cgEnRaw[4] = {};     // 15553-15556 as read (for the A/B choice on /charger)
  // cell voltages, read only while someone looks at them (/api/cells, the Tab5's CELL screen)
  int cellN = 0;
  int cellMv[16] = {};
  uint32_t cellAt = 0;  // millis() of the last read, 0 = never
};
static const char *flash = nullptr;              // short error shown in the header
static volatile bool errorSoundPending = false;  // set by the Bluetooth task, played by the UI
static uint32_t flashUntil = 0;

struct Device {
  String addr;
  uint8_t type = BLE_ADDR_PUBLIC;
  String name;
  int rssi = 0;
  uint32_t seen = 0;  // millis() of the last advert (scan results only)
  bool valid() const { return addr.length() > 0; }
};
static std::vector<Device> found;  // everything seen while scanning (no limit)
static volatile uint32_t nearWantAt = 0;  // the Tab5 asked for the nearby list (scan fully for a while)
static Preferences prefs;

// ---- registered stations: slots No.1-No.8 (index 0-7), kept in flash ----
// MAX_SLOTS is what the firmware can hold; slotLimit (set on the REGISTERED
// page, saved) is how many the user lets it register and connect at once.
// The controller holds 9 links (its 10 activities minus the scan; measured: the
// 10th refused with HCI 0x07). One is kept for the Tab5 link, so 8 units.
static const int MAX_SLOTS = 8;
static int slotLimit = MAX_SLOTS;
extern int cg1Type;  // Charger 1 reading choices (below)
static Device slots[MAX_SLOTS];
static int activeSlot = -1;  // index of the station shown on the main screen, -1 = none

// ---- standby power per registered station (counted in the energy totals) ----
// The station's own consumption never shows in its output watts. Counted:
// AC standby while AC is on, DC standby while DC is on. Set per station from
// the station list (W button). The rated capacity (CAP button) feeds the
// remaining-energy meter.
static const uint8_t SB_AC_DEFAULT = 10, SB_DC_DEFAULT = 5, SB_MAX = 99;
static uint8_t sbAC[MAX_SLOTS];  // set by loadStandby()
static uint8_t sbDC[MAX_SLOTS];

static const uint32_t CAP_MAX = 99999;  // 5 digits, Wh
static uint32_t capWh[MAX_SLOTS] = {};  // rated capacity, 0 = not set

static String modelOf(const String &name);

// Model names: "AORA100mini2639...", "EB3A234400156384", "Elite 200 V2" -> upper
// case, no spaces. A table entry matches the whole key, or the key followed
// only by digits (the serial number, whatever its length), so "AORA10" never
// catches "AORA100..." and "AC60" never catches "AC60P...". Longest entry wins.
static String modelKey(const String &name) {
  String k;
  for (size_t i = 0; i < name.length(); i++) {
    char c = name[i];
    if (c == ' ' || c == '_' || c == '-') continue;
    k += (char)toupper((unsigned char)c);
  }
  return k;
}
static bool keyIs(const String &key, const char *model) {
  size_t n = strlen(model);
  if (!key.startsWith(model)) return false;
  for (size_t i = n; i < key.length(); i++)
    if (!isdigit((unsigned char)key[i])) return false;
  return true;
}

// Rated capacities (Wh), same table as the Tab5 version.
static const struct { const char *key; uint16_t wh; } CAP_TABLE[] = {
    // AORA / Elite / Apex (new layout)
    {"AORA300", 3014}, {"ELITE300", 3014}, {"EL300", 3014}, {"ELITE200V2", 2074}, {"EL200V2", 2074},
    {"AORA200V2", 2074}, {"AP300", 2765}, {"APEX300", 2765}, {"AORA100", 1152}, {"AORA100V2", 1024},
    {"AORA100MINI", 1005}, {"AORA80", 768}, {"AORA30MINI", 288}, {"AORA30V2", 288}, {"AORA30", 288},
    {"AORA10", 128}, {"PINA", 900}, {"HANDSFREE1", 269}, {"HANDSFREE2", 512},
    // AC / EB
    {"AC60", 403}, {"AC60P", 504}, {"AC70", 768}, {"AC2A", 205}, {"AC50B", 448}, {"EB3A", 269},
    {"AC180", 1152}, {"AC240", 1536}, {"AC200L", 2048}, {"AC200MAX", 2048}, {"AC500", 5120},
};
static uint32_t capDefaultFor(const String &name) {  // known models, 0 = unknown
  if (!name.length()) return 0;
  String k = modelKey(name);
  size_t best = 0;
  uint32_t wh = 0;
  for (const auto &e : CAP_TABLE)
    if (strlen(e.key) > best && keyIs(k, e.key)) {
      best = strlen(e.key);
      wh = e.wh;
    }
  return wh;
}

// "CHARGER 1..." / "Charger1..." -> 1, any other CHARGER -> 2, else 0
static int chargerKind(const String &name) {
  String k = modelKey(name);
  int p = k.indexOf("CHARGER");
  if (p < 0) return 0;
  return k.length() > (unsigned)(p + 7) && k[p + 7] == '1' ? 1 : 2;
}

// Models with the old register layout (bluetti-bt-lib's BaseDeviceV1, and the
// AC240 seen on the Tab5): model R10, powers R36-39, SOC R43, AC/DC R3007/3008.
// Plain or encrypted link either way.
static bool isV1Layout(const String &name) {
  static const char *const V1[] = {"AC200L", "AC200M", "AC200MAX", "AC200PL", "AC300",
                                   "AC500",  "EB3A",   "EP500",    "EP500P",  "AC240"};
  String k = modelKey(name);
  for (const char *m : V1)
    if (keyIs(k, m)) return true;
  return false;
}

// Which models have a built-in light (register 2007). The BLUETTI app decides
// this per model from a big capability table; rather than trust a guessed copy
// of it, this is an explicit allow-list of models confirmed to have the light,
// so a LIGHT button never appears (or reg 2007 is written) on a model without
// one. AORA10 is confirmed on hardware; EL10V2 is its rebadged twin. Add more
// as they are confirmed.
static bool modelHasLight(const String &model) {
  String m = modelOf(model);
  return m == "AORA10" || m == "EL10V2";
}

// a setting / the energy meters changed: the SD card copy is rewritten from the UI loop
static volatile bool sdSettingsDirty = false, sdEnergyDirty = false;

static void saveStandby(int i) {
  Preferences p;
  p.begin("standby", false);
  char k[4] = {'a', (char)('0' + i), 0};
  p.putUChar(k, sbAC[i]);
  k[0] = 'd';
  p.putUChar(k, sbDC[i]);
  k[0] = 'c';
  p.putUInt(k, capWh[i]);
  p.end();
  sdSettingsDirty = true;
}

static void loadStandby() {
  Preferences p;
  p.begin("standby", true);
  for (int i = 0; i < MAX_SLOTS; i++) {
    char k[4] = {'a', (char)('0' + i), 0};
    sbAC[i] = p.getUChar(k, SB_AC_DEFAULT);
    k[0] = 'd';
    sbDC[i] = p.getUChar(k, SB_DC_DEFAULT);
    k[0] = 'c';
    capWh[i] = p.getUInt(k, UINT32_MAX);  // missing = use the model's value (set below)
  }
  p.end();
}

static void resetStandby(int i) {  // standard values for the station now in slot i
  sbAC[i] = SB_AC_DEFAULT;
  sbDC[i] = SB_DC_DEFAULT;
  capWh[i] = capDefaultFor(slots[i].name);
  saveStandby(i);
}

// ---- Wi-Fi (remote control from an iPhone shortcut / a phone browser) ----
// Off until a network is set. Setup: list > WIFI > SETUP starts the access
// point BLUETTI-SETUP; the phone joins it and opens http://192.168.4.1
static const char *SETUP_SSID = "BLUETTI-SETUP", *SETUP_PASS = "bluetti1234";
static const char *MDNS_NAME = "bluetti-cores3";  // http://bluetti-cores3.local (the Tab5 uses bluetti.local)
static String wifiSsid, wifiPass;    // network 1 (master)
static String wifiSsid2, wifiPass2;  // network 2 (slave), as on the Tab5
// 0 network 1 only, 1 network 2 only, 2 network 1 first, 3 network 2 first
static int wifiPref = 0;
static int wifiCur = 0;              // the network being used now (0 / 1)
static bool wifiOn = false;     // user switch (saved)
static const String &netSsid(int k) { return k ? wifiSsid2 : wifiSsid; }
static const String &netPass(int k) { return k ? wifiPass2 : wifiPass; }
static int wifiPrefNet() { return (wifiPref == 1 || wifiPref == 3) ? 1 : 0; }
static bool wifiAny() { return wifiSsid.length() || wifiSsid2.length(); }

// ---- operation history (EVENTS.TXT on the SD card), as on the Tab5 ----
// Lines are kept in memory and written by the main loop (sdLoop).
static std::vector<String> evPending;
static const char *SD_EVENTS = "/bluetti/logs/events.txt", *SD_EVENTS_OLD = "/bluetti/logs/events.old";
static const char *SD_ENERGY = "/bluetti/energy.txt";
static const char *SD_LOGDIR = "/bluetti/log";
static String clockText(const char *fmt);
// The same lines since the start, also without a card: the last 48 KB, in PSRAM
// (in the log ZIP as logs/events-now.txt).
static char *evRam = nullptr;
static size_t evRamLen = 0;
static const size_t EVRAM_CAP = 48 * 1024;
// The newest 4 KB of them also in RTC memory: there after a watchdog or crash
// restart (not after a power cut), so the lines before it are not lost.
struct EvKeep { uint32_t magic; uint16_t len; char buf[4000]; };
RTC_NOINIT_ATTR static EvKeep g_evKeep;
static const uint32_t EVKEEP_MAGIC = 0xE7E27501;
static void evKeepAdd(const char *t, size_t k) {  // k bytes and a line end
  if (g_evKeep.magic != EVKEEP_MAGIC || g_evKeep.len > sizeof g_evKeep.buf) {
    g_evKeep.magic = EVKEEP_MAGIC;
    g_evKeep.len = 0;
  }
  if (k + 1 > 400) return;
  if (g_evKeep.len + k + 1 > sizeof g_evKeep.buf) {
    size_t cut = sizeof g_evKeep.buf / 2;
    while (cut < g_evKeep.len && g_evKeep.buf[cut - 1] != '\n') cut++;
    memmove(g_evKeep.buf, g_evKeep.buf + cut, g_evKeep.len - cut);
    g_evKeep.len -= cut;
  }
  memcpy(g_evKeep.buf + g_evKeep.len, t, k);
  g_evKeep.buf[g_evKeep.len + k] = '\n';
  g_evKeep.len += k + 1;
}
static void evRamAdd(const String &t) {  // under Lock
  evKeepAdd(t.c_str(), t.length());
  if (!evRam && !(evRam = (char *)ps_malloc(EVRAM_CAP))) return;
  size_t k = t.length() + 1;
  if (k > 1024) return;
  if (evRamLen + k > EVRAM_CAP) {  // drop the older half, from a line start
    size_t cut = EVRAM_CAP / 2;
    while (cut < evRamLen && evRam[cut - 1] != '\n') cut++;
    memmove(evRam, evRam + cut, evRamLen - cut);
    evRamLen -= cut;
  }
  memcpy(evRam + evRamLen, t.c_str(), k - 1);
  evRam[evRamLen + k - 1] = '\n';
  evRamLen += k;
}
// At start: the lines from before a restart go first (none after a power cut).
static void evKeepRestore(bool powerOn) {
  if (powerOn || g_evKeep.magic != EVKEEP_MAGIC || g_evKeep.len > sizeof g_evKeep.buf) {
    g_evKeep.magic = EVKEEP_MAGIC;
    g_evKeep.len = 0;
    return;
  }
  if (!g_evKeep.len || !(evRam || (evRam = (char *)ps_malloc(EVRAM_CAP)))) return;
  memcpy(evRam, g_evKeep.buf, g_evKeep.len);
  evRamLen = g_evKeep.len;
  static const char sep[] = "---- restart ----";
  evKeepAdd(sep, sizeof sep - 1);
  memcpy(evRam + evRamLen, sep, sizeof sep - 1);
  evRam[evRamLen + sizeof sep - 1] = '\n';
  evRamLen += sizeof sep;
}
static void evLog(const String &line) {
  String t = clockText("%Y-%m-%d %H:%M:%S") + " " + line;
  Serial.println("[event] " + line);
  Lock l;
  evRamAdd(t);
  if (evPending.size() < 64) evPending.push_back(t);
}
// ---- black box, as on the Tab5: what each part was doing, kept in RTC memory
// over every restart except a power cut, written to EVENTS after an abnormal one.
enum { BB_MAIN = 0, BB_BLE, BB_WEB, BB_SD, BB_SLOTS };
struct BbSlot { uint32_t ms; uint16_t code, arg; };
struct BlackBox { uint32_t magic, now; BbSlot s[BB_SLOTS]; };
RTC_NOINIT_ATTR static BlackBox g_bb;
static const uint32_t BB_MAGIC = 0xB1ACB0C5;
static inline void bbMark(int slot, uint16_t code, uint16_t arg = 0) {
  uint32_t ms = millis();
  g_bb.s[slot] = {ms, code, arg};
  if ((int32_t)(ms - g_bb.now) > 0) g_bb.now = ms;
}
// codes - main: 1 input, 2 wifi/web, 3 sd, 4 render, 5 idle; ble: unit*10 + 1 send, 2 wait, 3 ok, 4 no reply,
// 5 connect; web: 1 request; sd: 1 write
static String bbName(int slot, int code) {
  static const char *m[] = {"?", "input", "wifi/web", "sd", "render", "idle"};
  static const char *b[] = {"?", "send", "wait reply", "reply ok", "no reply", "connect"};
  if (slot == BB_MAIN) return code < 6 ? m[code] : "?";
  if (slot == BB_BLE) return (code >= 10 ? "No." + String(code / 10) + " " : String("")) + (code % 10 < 6 ? b[code % 10] : "?");
  return code == 1 ? (slot == BB_WEB ? "request" : "write") : "?";
}

// Wi-Fi history names the saved network, never its name (logs are shared)
static String wname(int k) { return String("network ") + (k + 1) + (k == wifiPrefNet() && wifiPref >= 2 ? " (preferred)" : ""); }
static volatile uint32_t wifiJoinUntil = 0;  // joining a network that is in range: the units wait with scans and connects
static bool wifiSetup = false;  // setup access point running (not saved)
// While a Tab5 holds the Bluetooth link the CoreS3 needs no Wi-Fi of its own: the
// Tab5 passes on its logs and sets its clock. The two share one radio, so with
// Wi-Fi resting all of it goes to the units. (user's idea, 2026-12-23)
static bool wifiVia = true;      // rest while linked (saved); false = Wi-Fi always on
static bool wifiResting = false;
static volatile bool viaTab5 = false;  // this Tab5 can do it (it said so over the link)
static uint32_t viaSince = 0;    // linked like that since
static uint32_t wifiAwakeUntil = 0;    // no rest until then (firmware update asked from the Tab5)
static volatile bool fwWant = false;
static uint32_t wfLostAt = 0, wfKickAt = 0, wfSeekAt = 0;  // joining: see wifiLoop
static bool wfSeeking = false;

static void loadWifi() {
  Preferences p;
  p.begin("wifi", true);
  wifiSsid = p.getString("ssid", "");
  wifiPass = p.getString("pass", "");
  wifiSsid2 = p.getString("ssid2", "");
  wifiPass2 = p.getString("pass2", "");
  wifiPref = constrain((int)p.getUChar("pref", 0), 0, 3);
  wifiOn = p.getBool("on", false);
  wifiVia = p.getBool("via", true);
  p.end();
}
static void saveWifi() {
  Preferences p;
  p.begin("wifi", false);
  p.putString("ssid", wifiSsid);
  p.putString("pass", wifiPass);
  p.putString("ssid2", wifiSsid2);
  p.putString("pass2", wifiPass2);
  p.putUChar("pref", (uint8_t)wifiPref);
  p.putBool("on", wifiOn);
  p.putBool("via", wifiVia);
  p.end();
  sdSettingsDirty = true;
}

// iCloud share links of iPhone shortcuts, offered on http://bluetti-cores3.local/shortcuts
static const int SC_MAX = 6;
// the standard "電源" voice shortcut (always offered on the shortcuts page)
static const char *SC_DEFAULT_NAME = "電源（音声操作）";
static const char *SC_DEFAULT_URL = "https://www.icloud.com/shortcuts/8c1cdf497e0949328f3370f88861e1ef";
static String scName[SC_MAX], scUrl[SC_MAX];
static void saveShortcuts() {
  Preferences p;
  p.begin("shortcut", false);
  for (int k = 0; k < SC_MAX; k++) {
    String n = String(k);
    p.putString(("n" + n).c_str(), scName[k]);
    p.putString(("u" + n).c_str(), scUrl[k]);
  }
  p.end();
  sdSettingsDirty = true;
}
static void loadShortcuts() {
  Preferences p;
  p.begin("shortcut", true);
  for (int k = 0; k < SC_MAX; k++) {
    String n = String(k);
    scName[k] = p.getString(("n" + n).c_str(), "");
    scUrl[k] = p.getString(("u" + n).c_str(), "");
  }
  p.end();
}
static bool wifiConnected() { return WiFi.status() == WL_CONNECTED; }
static const char *wifiStateText() {
  if (wifiSetup) return "SETUP MODE";
  if (!wifiAny()) return "NOT SET";
  if (!wifiOn) return "OFF";
  if (wifiResting) return "VIA TAB5";
  return wifiConnected() ? "CONNECTED" : "CONNECTING...";
}

static void saveSlots() {
  prefs.begin("bluetti", false);
  for (int i = 0; i < MAX_SLOTS; i++) {
    String k = String(i);
    prefs.putString(("a" + k).c_str(), slots[i].addr);
    prefs.putUChar(("t" + k).c_str(), slots[i].type);
    prefs.putString(("n" + k).c_str(), slots[i].name);
  }
  prefs.putUChar("act", (uint8_t)(activeSlot + 1));
  prefs.putUChar("lim", (uint8_t)slotLimit);
  prefs.putUChar("cg1t", (uint8_t)cg1Type);
  prefs.end();
  sdSettingsDirty = true;
}

static void loadSlots() {
  prefs.begin("bluetti", false);
  for (int i = 0; i < MAX_SLOTS; i++) {
    String k = String(i);
    slots[i].addr = prefs.getString(("a" + k).c_str(), "");
    slots[i].type = prefs.getUChar(("t" + k).c_str(), BLE_ADDR_PUBLIC);
    slots[i].name = prefs.getString(("n" + k).c_str(), "");
  }
  activeSlot = (int)prefs.getUChar("act", 0) - 1;
  slotLimit = constrain((int)prefs.getUChar("lim", MAX_SLOTS), 1, MAX_SLOTS);
  cg1Type = prefs.getUChar("cg1t", 0) & 7;
  prefs.end();
  if (activeSlot < 0 || activeSlot >= MAX_SLOTS || !slots[activeSlot].valid()) {
    activeSlot = -1;
    for (int i = 0; i < MAX_SLOTS && activeSlot < 0; i++)
      if (slots[i].valid()) activeSlot = i;
  }
}

static int slotOf(const String &addr) {
  for (int i = 0; i < MAX_SLOTS; i++)
    if (slots[i].valid() && slots[i].addr == addr) return i;
  return -1;
}

static int registeredCount() {
  int n = 0;
  for (int i = 0; i < MAX_SLOTS; i++) n += slots[i].valid();
  return n;
}

// Rows on the REGISTERED page: the limit, or more if a higher number is still in use.
static int regRows() {
  int n = slotLimit;
  for (int i = n; i < MAX_SLOTS; i++)
    if (slots[i].valid()) n = i + 1;
  return n;
}

// Next registered slot after `from`, in ascending order, wrapping to No.1.
static int nextSlot(int from) {
  for (int k = 1; k <= MAX_SLOTS; k++) {
    int i = (from + k + MAX_SLOTS) % MAX_SLOTS;
    if (slots[i].valid()) return i;
  }
  return -1;
}

// Register into the lowest free number. Returns the slot, -1 when the limit is reached.
static int registerDevice(const Device &d) {
  int existing = slotOf(d.addr);
  if (existing >= 0) return existing;
  if (registeredCount() >= slotLimit) return -1;
  for (int i = 0; i < MAX_SLOTS; i++)
    if (!slots[i].valid()) {
      slots[i] = d;
      slots[i].seen = 0;
      if (activeSlot < 0) activeSlot = i;
      saveSlots();
      resetStandby(i);  // a new station starts from the standard values
      return i;
    }
  return -1;
}

static void deleteSlot(int i) {
  slots[i] = Device();
  resetStandby(i);
  if (activeSlot == i) activeSlot = nextSlot(i);
  saveSlots();
}

static void forgetAllSlots() {
  Lock l;
  for (int i = 0; i < MAX_SLOTS; i++) slots[i] = Device();
  activeSlot = -1;
  saveSlots();
}

// "EL3001234567890123" -> "ELITE 300", "AORA300..." -> "AORA300".
static String modelOf(const String &name) {
  String m = name;
  if (m.length() > 13) {
    bool digits = true;
    for (size_t i = m.length() - 13; i < m.length(); i++) digits = digits && isdigit(m[i]);
    if (digits) m = m.substring(0, m.length() - 13);
  }
  m.trim();
  m.toUpperCase();
  if (m.startsWith("EL") && m.length() > 2 && isdigit(m[2])) m = "ELITE " + m.substring(2);
  return m;
}

static String deviceLabel(const Device &d) {
  if (d.name.length()) return modelOf(d.name);
  return "BLUETTI " + d.addr.substring(12);
}

static void showFlash(const char *msg) {
  Lock l;
  flash = msg;
  flashUntil = millis() + 4000;
  requestRender();
}

static bool due(uint32_t t) { return (int32_t)(millis() - t) >= 0; }

// ---- one BLE connection per registered station (all kept connected) ----
// Energy counted on the CoreS3 from the watts it reads (AC + DC together).
// Runs for every connected station, shown or not.
static const uint32_t ENERGY_MAX_GAP_MS = 30000;   // longer gaps (disconnected) are not counted
static const uint32_t ENERGY_SAVE_MS = 5 * 60000;  // write the totals to flash this often
struct Energy {
  float inWh = 0, outWh = 0;  // total since the station last reached 100 %
  int lastSoc = -1;           // to spot the step up to 100 %
  float hrIn[60], hrOut[60];  // last hour, one bucket per minute
  uint32_t hrMin[60];         // which minute each bucket holds
  uint32_t lastAt = 0;        // previous reading
  int lastIn = -1, lastOut = -1;
  bool dirty = false, saveNow = false;
  // remaining-energy meter: set to the rated capacity at 100 %, then follows
  // input - output. Before the first 100 % it starts from the station's %.
  float remWh = 0;
  bool remValid = false, remEst = false;  // remEst: started from the % (not from a full charge)
  bool remCheck = false;  // compare with the station's % (after a reboot or a long disconnect)
  Energy() {
    for (int i = 0; i < 60; i++) {
      hrIn[i] = hrOut[i] = 0;
      hrMin[i] = UINT32_MAX;
    }
  }
  void sample(int win, int wout, uint32_t now) {
    if (lastAt && now - lastAt > 300000) remCheck = true;  // missed more than 5 minutes
    if (lastAt && lastIn >= 0 && now - lastAt <= ENERGY_MAX_GAP_MS) {
      float h = (now - lastAt) / 3600000.0f;
      float ei = (lastIn + win) * 0.5f * h, eo = (lastOut + wout) * 0.5f * h;  // trapezoid
      inWh += ei;
      remWh += ei - eo;
      outWh += eo;
      dirty = true;
      uint32_t m = now / 60000;
      int k = m % 60;
      if (hrMin[k] != m) {
        hrMin[k] = m;
        hrIn[k] = hrOut[k] = 0;
      }
      hrIn[k] += ei;
      hrOut[k] += eo;
    }
    lastAt = now;
    lastIn = win;
    lastOut = wout;
  }
  float hour(const float *b, uint32_t now) const {
    uint32_t m = now / 60000;
    float sum = 0;
    for (int k = 0; k < 60; k++)
      if (hrMin[k] != UINT32_MAX && m - hrMin[k] < 60) sum += b[k];
    return sum;
  }
  float hourIn(uint32_t now) const { return hour(hrIn, now); }
  int hourMins(uint32_t now) const {  // minutes of the last hour that have data
    uint32_t m = now / 60000;
    int n = 0;
    for (int k = 0; k < 60; k++)
      if (hrMin[k] != UINT32_MAX && m - hrMin[k] < 60) n++;
    return n;
  }
  float hourOut(uint32_t now) const { return hour(hrOut, now); }
};

struct Link {
  enum St : uint8_t { Off, Handshake, Live };
  Device dev;  // the registered station this link serves (copy of its slot)
  volatile St st = Off;
  uint32_t stSince = 0;
  NimBLEClient *client = nullptr;
  NimBLERemoteCharacteristic *writeChr = nullptr;
  QueueHandle_t rx = nullptr;
  BluettiCrypto crypto;
  bool encrypted = false, challengeSeen = false, sessionHasData = false;
  Bytes plainBuf;
  uint32_t nextPoll = 0, fastUntil = 0, retryAt = 0;
  uint32_t packReadAt = 0;  // last read of the pack block (6000-)
  bool energyFromCell = false;  // energy meter fed by battery-side watts
  int failedPolls = 0;
  bool v1 = false;  // old register layout (isV1Layout)
  volatile int selPack = 0;  // expansion: pack to show (R3006), 0 = leave it
  int charger = 0;           // 1 / 2 = BLUETTI Charger 1 / 2 (by name, or by the model it reports)
  // why it is not connected, for the REGISTERED page: counts since boot
  uint16_t nConn = 0, nRead = 0, nHs = 0, nLost = 0, nFail = 0, nKey = 0;
  int failStreak = 0;  // failed connects in a row: 4+ shows "BUSY?" (another device such as Display1 holds it)
  int lastLost = 0, lastFail = 0;  // NimBLE codes (520 = link lost, 531 = the unit ended it)
  Status status;
  const char *conn = "SEARCHING";
  volatile bool busyAC = false, busyDC = false, busyLed = false;  // a switch write is in flight
  Energy energy;
  int8_t mergeA = 0;    // R100-147 in one read: 1 works, -1 this unit refuses it
  uint8_t mergeFail = 0;
  uint8_t badSessions = 0;  // sessions in a row that never answered: wait longer before the next try
  uint32_t triedAt = 0;     // last connect attempt (the longest waiting goes first)
  uint32_t missSince = 0, missLogAt = 0;  // not connected since / last said so in EVENTS
  bool wasLive = false;
};
static String deviceLabel(const Device &d);  // the model, without the serial number
static Link links[MAX_SLOTS];  // links[i] serves slots[i]
static volatile bool linkUp = false;  // a Tab5 is connected

// Totals survive a restart. Stored with the station's address so a new
// registration in the same number starts from zero.
static void saveEnergy(int i) {
  float in, out, rem;
  int soc, remFlags;
  String addr;
  {
    Lock l;
    Energy &E = links[i].energy;
    in = E.inWh;
    out = E.outWh;
    soc = E.lastSoc;
    rem = E.remWh;
    remFlags = (E.remValid ? 1 : 0) | (E.remEst ? 2 : 0);
    addr = links[i].dev.addr;
    E.dirty = E.saveNow = false;
  }
  Preferences p;
  p.begin("energy", false);
  String k = String(i);
  p.putString(("a" + k).c_str(), addr);
  p.putFloat(("i" + k).c_str(), in);
  p.putFloat(("o" + k).c_str(), out);
  p.putInt(("s" + k).c_str(), soc);
  p.putFloat(("r" + k).c_str(), rem);
  p.putInt(("f" + k).c_str(), remFlags);
  p.end();
  sdEnergyDirty = true;
}

static void loadEnergy(int i) {
  Preferences p;
  p.begin("energy", true);
  String k = String(i);
  bool same = links[i].dev.addr.length() && p.getString(("a" + k).c_str(), "") == links[i].dev.addr;
  float in = same ? p.getFloat(("i" + k).c_str(), 0) : 0;
  float out = same ? p.getFloat(("o" + k).c_str(), 0) : 0;
  int soc = same ? p.getInt(("s" + k).c_str(), -1) : -1;
  float rem = same ? p.getFloat(("r" + k).c_str(), 0) : 0;
  int remFlags = same ? p.getInt(("f" + k).c_str(), 0) : 0;
  p.end();
  Lock l;
  links[i].energy = Energy();
  links[i].energy.inWh = in;
  links[i].energy.outWh = out;
  links[i].energy.lastSoc = soc;
  links[i].energy.remWh = rem;
  links[i].energy.remValid = remFlags & 1;
  links[i].energy.remEst = remFlags & 2;
  links[i].energy.remCheck = true;
}

// The station shown on the main screen (UI side).
static Status noStatus;
static Link *A() { return activeSlot >= 0 ? &links[activeSlot] : nullptr; }
static Status &S() { return activeSlot >= 0 ? links[activeSlot].status : noStatus; }
static const char *connText() { return activeSlot >= 0 ? links[activeSlot].conn : "NO STATION"; }
static bool activeLive() { return activeSlot >= 0 && links[activeSlot].st == Link::Live; }

static void setConn(Link &L, const char *msg) {
  Lock l;
  L.conn = msg;
  requestRender();
}

static void setSt(Link &L, Link::St s) {
  L.st = s;
  L.stSince = millis();
  requestRender();
}

static uint32_t pollInterval(const Link &L) { return due(L.fastUntil) ? POLL_INTERVAL_MS : FAST_POLL_MS; }

static void bleWrite(Link &L, const Bytes &b) {
  bool withResponse = L.writeChr->canWrite();
  if (!L.writeChr->writeValue(b.data(), b.size(), withResponse))
    Serial.printf("[ble %s] write of %u bytes failed\n", L.dev.addr.c_str(), b.size());
}

// After sessions that never answered: 1, 4, 8, 16, 30 s, so that one difficult
// unit does not keep the others waiting.
static uint32_t retryWait(Link &L) {
  if (L.sessionHasData) L.badSessions = 0;
  else if (L.badSessions < 5) L.badSessions++;
  static const uint32_t W[6] = {1000, 1000, 4000, 8000, 16000, 30000};
  return W[L.badSessions];
}
static void dropLink(Link &L) {
  if (L.client && L.client->isConnected()) {
    L.client->disconnect();
    for (int i = 0; i < 100 && L.client->isConnected(); i++) delay(20);
  }
  Lock l;
  L.st = Link::Off;
  L.busyAC = L.busyDC = false;
  L.retryAt = millis() + retryWait(L);
  requestRender();
}

// ---- Modbus ----
static uint16_t crc16(const uint8_t *p, size_t n) {
  uint16_t crc = 0xFFFF;
  for (size_t i = 0; i < n; i++) {
    crc ^= p[i];
    for (int j = 0; j < 8; j++) crc = (crc & 1) ? (crc >> 1) ^ 0xA001 : crc >> 1;
  }
  return crc;
}

static Bytes withCrc(Bytes r) {
  uint16_t c = crc16(r.data(), r.size());
  r.push_back(c & 0xFF);
  r.push_back(c >> 8);
  return r;
}

// Collect one Modbus response, decrypting (and answering the handshake) as needed.
static bool pumpRx(Link &L, Bytes &frame) {
  Chunk c;
  while (xQueueReceive(L.rx, &c, 0) == pdTRUE) {
    if (!L.encrypted && !L.challengeSeen && c.len >= 2 && c.data[0] == '*' && c.data[1] == '*') {
      L.challengeSeen = true;
      L.encrypted = true;
    }
    if (L.encrypted) {
      Bytes out;
      switch (L.crypto.feed(c.data, c.len, out)) {
        case BluettiCrypto::Result::Reply:
          bleWrite(L, out);
          break;
        case BluettiCrypto::Result::Ready:
          Serial.printf("[ble %s] encrypted session ready\n", L.dev.addr.c_str());
          L.nextPoll = millis() + SESSION_SETTLE_MS;  // before Live: the poll loop may look right away
          setConn(L, "CONNECTED");
          setSt(L, Link::Live);
          break;
        case BluettiCrypto::Result::Data:
          frame = std::move(out);
          return true;
        case BluettiCrypto::Result::Error:
          Serial.printf("[ble %s] handshake/decrypt error, disconnecting\n", L.dev.addr.c_str());
          L.client->disconnect();
          break;
        default:
          break;
      }
    } else {
      L.plainBuf.insert(L.plainBuf.end(), c.data, c.data + c.len);
      if (L.plainBuf.size() >= 5) {
        size_t need = (L.plainBuf[1] & 0x80) ? 5 : L.plainBuf[1] == 0x06 ? 8 : 5 + L.plainBuf[2];
        if (L.plainBuf.size() >= need) {
          frame.assign(L.plainBuf.begin(), L.plainBuf.begin() + need);
          L.plainBuf.erase(L.plainBuf.begin(), L.plainBuf.begin() + need);
          return true;
        }
      }
    }
  }
  return false;
}

// Heartbeat of the BLE task. The UI loop restarts the board if it stops
// (a hang overnight must not leave a frozen screen).
static volatile uint32_t bleBeat = 0;
static const uint32_t BLE_HANG_MS = 120000;

static uint32_t respTimeoutMs = RESPONSE_TIMEOUT_MS;  // shorter while dumping
static bool quietModbus = false;  // no per-register error lines while dumping

static bool transact(Link &L, const Bytes &req, Bytes &frame) {
  uint16_t addr = (req[2] << 8) | req[3];
  if (!L.client || !L.client->isConnected()) return false;  // dead link: no write attempts
  Bytes stale;
  while (pumpRx(L, stale)) {}
  L.plainBuf.clear();
  if (L.encrypted) L.crypto.clearBuffer();
  uint16_t bbu = (uint16_t)((&L - links) + 1) * 10;
  bbMark(BB_BLE, bbu + 1, addr);
  bleWrite(L, L.encrypted ? L.crypto.encrypt(req) : req);
  bbMark(BB_BLE, bbu + 2, addr);
  uint32_t t0 = millis();
  while (millis() - t0 < respTimeoutMs) {
    if (!L.client->isConnected()) return false;
    if (pumpRx(L, frame)) {
      if (frame.size() < 5 || frame[0] != req[0] || (frame[1] & 0x7f) != req[1] ||
          crc16(frame.data(), frame.size() - 2) != (frame[frame.size() - 2] | (frame[frame.size() - 1] << 8))) {
        // not the answer to this request (e.g. a message the station sends on
        // its own right after pairing): skip it and keep waiting
        String h;
        for (size_t i = 0; i < frame.size() && i < 8; i++) {
          char b[4];
          snprintf(b, sizeof b, "%02x ", frame[i]);
          h += b;
        }
        Serial.printf("[modbus] skipped a frame while reading reg %u (%u bytes: %s)\n", addr, (unsigned)frame.size(),
                      h.c_str());
        frame.clear();
        if (L.encrypted) L.crypto.clearBuffer();
        if (L.encrypted && !L.sessionHasData) {
          // garbage straight after pairing = the two sides ended up with
          // different session keys (seen on the AORA10's first connection).
          // Waiting doesn't help; a fresh pairing does.
          Serial.printf("[ble %s] session key mismatch, pairing again\n", L.dev.addr.c_str());
          L.nKey++;
          L.client->disconnect();
          return false;
        }
        continue;
      }
      if (frame[1] & 0x80) {
        if (!quietModbus) Serial.printf("[modbus] exception 0x%02x (reg %u)\n", frame[2], addr);
        return false;
      }
      bbMark(BB_BLE, bbu + 3, addr);
      return true;
    }
    delay(5);
  }
  bbMark(BB_BLE, bbu + 4, addr);
  if (!quietModbus) Serial.printf("[modbus %s] timeout (reg %u)\n", L.dev.addr.c_str(), addr);
  return false;
}

static bool readRegisters(Link &L, uint16_t addr, uint16_t count, Bytes &payload) {
  Bytes frame;
  Bytes req = withCrc({0x01, 0x03, (uint8_t)(addr >> 8), (uint8_t)addr, (uint8_t)(count >> 8), (uint8_t)count});
  if (!transact(L, req, frame)) return false;
  payload.assign(frame.begin() + 3, frame.end() - 2);
  return payload.size() == count * 2u;
}

static bool writeRegister(Link &L, uint16_t addr, uint16_t value) {
  Bytes req = withCrc({0x01, 0x06, (uint8_t)(addr >> 8), (uint8_t)addr, (uint8_t)(value >> 8), (uint8_t)value});
  Bytes frame;
  if (!transact(L, req, frame)) return false;
  return frame.size() == 8 && frame[1] == 0x06 && ((frame[4] << 8) | frame[5]) == value;
}

static uint16_t u16(const Bytes &p, uint16_t base, uint16_t reg) {
  size_t i = (reg - base) * 2;
  return (p[i] << 8) | p[i + 1];
}

static String swapString(const Bytes &p, size_t off, size_t n) {
  String s;
  for (size_t i = off; i + 1 < off + n; i += 2) {
    if (p[i + 1]) s += (char)p[i + 1];
    if (p[i]) s += (char)p[i];
  }
  s.trim();
  return s;
}

// ---- "watch" diagnostic: find which register a setting lives in ----
// Serial 'L' starts it for the station on screen; it reads a few control
// ranges every poll and prints any register whose value changed, so toggling
// a feature (e.g. the built-in LED) on the unit reveals its register.
static const uint16_t WATCH_RANGES[][2] = {{140, 60}, {2000, 100}, {2200, 100}, {6120, 40}};
static const int WATCH_N = 140 + 100 + 100 + 40;  // total registers watched
static volatile int watchSlot = -1;
static volatile uint32_t watchUntil = 0;
static int watchPrev[MAX_SLOTS][300];
static bool watchHave[MAX_SLOTS];

static void watchTick(Link &L) {
  int li = (int)(&L - links);
  if (watchSlot != li) return;
  if ((int32_t)(watchUntil - millis()) <= 0) {
    if (watchSlot == li) {
      Serial.printf("[watch] done for No.%d\n", li + 1);
      watchSlot = -1;
    }
    return;
  }
  int cur[300], n = 0;
  for (auto &rg : WATCH_RANGES) {
    uint16_t base = rg[0], cnt = rg[1];
    for (uint16_t off = 0; off < cnt; off += 20) {
      uint16_t take = min<uint16_t>(20, cnt - off);
      Bytes buf;
      bool ok = readRegisters(L, base + off, take, buf);
      for (uint16_t k = 0; k < take; k++) cur[n++] = ok ? (int)u16(buf, base + off, base + off + k) : -1;
      if (uxQueueMessagesWaiting(cmdQueue) > 0) return;  // yield to a button press
    }
  }
  if (!watchHave[li]) {
    memcpy(watchPrev[li], cur, sizeof(int) * n);
    watchHave[li] = true;
    Serial.printf("[watch] baseline for No.%d captured (%d regs). Now toggle the feature on the unit.\n", li + 1, n);
    return;
  }
  int changes = 0, idx = 0;
  for (auto &rg : WATCH_RANGES) {
    for (uint16_t k = 0; k < rg[1]; k++, idx++) {
      if (cur[idx] != watchPrev[li][idx] && cur[idx] >= 0 && watchPrev[li][idx] >= 0) {
        Serial.printf("[watch] reg %d: %d -> %d\n", rg[0] + k, watchPrev[li][idx], cur[idx]);
        changes++;
      }
      watchPrev[li][idx] = cur[idx];
    }
  }
  if (!changes) Serial.printf("[watch] No.%d: no change\n", li + 1);
}

static void pollFailed(Link &L, bool any);

// Rated capacity is always automatic (no manual setting): from the model the
// station reports, else from its advertised name. Unknown model = 0 (no
// remaining-energy meter). Called with the lock held.
static void autoCap(int li, const String &reported) {
  uint32_t c = reported.length() ? capDefaultFor(reported) : 0;
  if (!c) c = capDefaultFor(slots[li].name);
  if (c == capWh[li]) return;
  Serial.printf("[cap No.%d] %lu Wh (%s)\n", li + 1, (unsigned long)c, reported.length() ? reported.c_str() : slots[li].name.c_str());
  capWh[li] = c;
  links[li].energy.remValid = false;  // the remaining meter starts again from the %
  links[li].energy.saveNow = true;
}

// ---- BLUETTI Charger 1 / 2, as on the Tab5 ----
// Charger 2 per bluetti-bt-lib charger2.py: 15531 + 4k = DC1 solar, DC2 station,
// DC3 car / alternator, DC4 battery port, DC5 / DC6 (DC HUB?) as volt, A, A, W
// (signs: multiplier -1 on station, car and battery port); 15584 station SOC,
// 15600 switches, 15603 charge voltage, 15620 charge power, 15626 reverse,
// 15631 top-up W. Charger 1 (D400S) per the BLUETTI firmware notes, with the
// three disputed items chosen by cg1Type (A/B, set on the /charger page).
int cg1Type = 0;  // bit0 15513 = power(A)/volt(B), bit1 32-bit order, bit2 port mapping
static bool cgWordState(uint16_t w, int &on, int &silent) {  // 15600: 2-bit switches, 1 on / 2 off
  int a = w & 3, b = (w >> 2) & 3;
  if ((a != 1 && a != 2) || (b != 1 && b != 2)) return false;  // unknown: never written over
  on = a == 1;
  silent = b == 1;
  return true;
}
static void pollCharger(Link &L) {
  Bytes a, s2, c, rv, mn;
  int t = 0;  // Charger 1 readings fixed to A, as on the Tab5 (masapp confirmed A)
  bool okA, okS = false, okC = false, okR = false, okM = false;
  Bytes p1, en;
  bool okP = false, okE = false;
  if (L.charger == 1) {
    okA = readRegisters(L, 15510, 21, a);
    okP = okA && readRegisters(L, 15531, 16, p1);
    okE = okA && readRegisters(L, 15553, 4, en);
  } else {
    okA = readRegisters(L, 15531, 24, a);
    okS = okA && readRegisters(L, 15584, 1, s2);
    okR = okA && readRegisters(L, 15620, 12, rv);
  }
  Bytes dps;
  bool okDp = L.charger == 2 && okA && readRegisters(L, 15514, 1, dps);
  okC = okA && readRegisters(L, 15600, 4, c);
  okM = okA && !L.status.model.length() && readRegisters(L, 15500, 6, mn);
  if (okA) {
    Lock l;
    Status &v = L.status;
    v.cgKind = L.charger;
    if (okM) {
      String m = swapString(mn, 0, 12);
      if (m.length()) v.model = m;
    }
    if (okC) {
      int on, silent;
      if (!L.busyAC && !L.busyDC) {
        if (cgWordState(u16(c, 15600, 15600), on, silent)) {
          v.acOn = on;   // AC button = POWER on a charger
          v.dcOn = silent;  // DC button = SILENT
        } else {
          v.acOn = v.dcOn = -1;
        }
      }
      v.cgSetDV = u16(c, 15600, 15603);
    }
    if (L.charger == 1) {
      auto u = [&](uint16_t reg) { return (int)u16(a, 15510, reg); };
      v.cgCarDV = u(15510);
      v.cgR511 = u(15511);
      v.cgR512 = u(15512);
      v.cgR513 = u(15513);
      v.cgBatType = u(15515);
      v.cgFault = u(15516);
      v.cgState = u(15526);
      if (okP)
        for (int k = 0; k < 4; k++) {
          v.cgPortDV[k] = (int16_t)u16(p1, 15531, 15531 + 4 * k);
          v.cgPortW[k] = (int16_t)u16(p1, 15531, 15534 + 4 * k);
        }
      if (okE) {
        uint32_t i0 = u16(en, 15553, 15553), i1 = u16(en, 15553, 15554), o0 = u16(en, 15553, 15555), o1 = u16(en, 15553, 15556);
        v.cgEnRaw[0] = i0, v.cgEnRaw[1] = i1, v.cgEnRaw[2] = o0, v.cgEnRaw[3] = o1;
        v.cgEnIn = (t & 2) ? (int)((i0 << 16) | i1) : (int)((i1 << 16) | i0);
        v.cgEnOut = (t & 2) ? (int)((o0 << 16) | o1) : (int)((o1 << 16) | o0);
      }
      int car = (t & 4) ? 2 : 0, st = (t & 4) ? 1 : 2;  // A: car DC1 / station DC3, B: car DC3 / station DC2
      v.cgAltDV = v.cgCarDV;
      v.cgAltW = abs(v.cgPortW[car]);
      v.cgOutDV = v.cgR511;
      v.cgOutW = (t & 1) ? abs(v.cgPortW[st]) : v.cgR513;
      v.soc = -1;  // Charger 1 does not report the station's %
    } else {
      auto sg = [&](uint16_t reg) { return -(int)(int16_t)u16(a, 15531, reg); };
      v.cgSolarDV = u16(a, 15531, 15531);
      v.cgSolarW = u16(a, 15531, 15534);
      v.cgOutDV = u16(a, 15531, 15535);
      v.cgOutW = sg(15538);
      v.cgAltDV = u16(a, 15531, 15539);
      v.cgAltW = sg(15542);
      v.cgBatDV = u16(a, 15531, 15543);
      v.cgBatW = sg(15546);
      for (int k = 0; k < 6; k++) {
        v.cgPortDV[k] = (int16_t)u16(a, 15531, 15531 + 4 * k);
        v.cgPortW[k] = (int16_t)u16(a, 15531, 15534 + 4 * k);
      }
      if (okS) {
        int soc = u16(s2, 15584, 15584);
        v.soc = (soc >= 0 && soc <= 100) ? soc : -1;  // 0xFFFF = no station
      }
      if (okR) {
        v.cgSetW = u16(rv, 15620, 15620);
        uint16_t w = u16(rv, 15620, 15626);
        int mode = w >> 8, sw = w & 3;
        v.cgRev = ((mode == 1 || mode == 2 || mode == 4) && (sw == 1 || sw == 2)) ? (sw == 1) : -1;
        v.cgRevMode = v.cgRev >= 0 ? mode : 0;
        v.cgTopUpW = u16(rv, 15620, 15631);
      }
      v.cgDplus = okDp ? ((u16(dps, 15514, 15514) & 0x20) ? 1 : 0) : -1;
    }
    // shared fields (Siri, the web page): what goes into the station counts as charging
    v.dcIn = v.cgSolarW + (v.cgAltW > 0 ? v.cgAltW : 0);
    v.dcOut = v.cgOutW > 0 ? v.cgOutW : 0;
    v.acIn = v.acOut = 0;
    v.hasLed = false;
    v.ledMode = -1;
    v.packCount = 0;
    v.valid = true;
    requestRender();
  }
  pollFailed(L, okA);
  if (L.st == Link::Live) setConn(L, okA ? "CONNECTED" : L.conn);
}

// Old register layout (AC200L, AC300, EB3A, AC240 ...), as on the Tab5:
// R10-21 model (plain ASCII), R36 DC in, R37 AC in, R38 AC out, R39 DC out,
// R43 SOC; R3007 AC on, R3008 DC on. No pack V/A here, so the energy meter
// counts port watts plus the standby setting.
static volatile uint32_t cellWantAt[MAX_SLOTS] = {};  // /api/cells asked lately: read the cells too
static bool cellsWanted(Link &L) {
  uint32_t w = cellWantAt[(int)(&L - links)];
  return w && millis() - w < 10000;
}
static void takeCells(Link &L, const int *mv, int n) {
  Lock l;
  Status &st = L.status;
  st.cellN = n;
  for (int i = 0; i < n; i++) st.cellMv[i] = mv[i];
  st.cellAt = millis() | 1;
}
static void pollV1(Link &L) {
  // expansion batteries: the chosen pack must be asserted every poll (R3006);
  // a one-shot write does not stay (as on the Tab5)
  int sel = L.selPack;
  if (sel > 0) {
    writeRegister(L, 3006, sel);
    delay(250);  // give the BMS a moment to switch before reading
  }
  Bytes a, e, b;
  bool okA = readRegisters(L, 10, 34, a);
  bool okE = okA && uxQueueMessagesWaiting(cmdQueue) == 0 && readRegisters(L, 3007, 2, e);
  bool okB = okA && uxQueueMessagesWaiting(cmdQueue) == 0 && readRegisters(L, 89, 11, b);  // R91 count, R95 temp, R96 cur, R99 %
  if (okA) {
    Lock l;
    Status &st = L.status;
    String m;
    for (int i = 0; i < 24 && i < (int)a.size(); i++) {
      char ch = (char)a[i];
      if (!ch) break;
      if (ch >= 0x20 && ch < 0x7f) m += ch;
    }
    m.trim();
    if (m.length()) st.model = m;
    int li = (int)(&L - links);
    autoCap(li, st.model);
    int soc = u16(a, 10, 43);
    if (soc >= 0 && soc <= 100) st.soc = soc;
    st.dcIn = u16(a, 10, 36);
    st.acIn = u16(a, 10, 37);
    st.acOut = u16(a, 10, 38);
    st.dcOut = u16(a, 10, 39);
    int in = st.acIn + st.dcIn, out = st.acOut + st.dcOut;
    st.chgState = in > out ? 1 : out > 0 ? 2 : 0;
    st.minFull = st.minEmpty = -1;
    if (!okB) {
      st.packTemp = -100;
      st.packV100 = st.packI = -1;
    }
    st.hasLed = false;
    st.ledMode = -1;
    if (okB) {
      int pc = u16(b, 89, 91), pn = u16(b, 89, 96), ps = u16(b, 89, 99);
      st.packCount = (pc >= 1 && pc <= 5) ? pc : 1;
      st.packCur = (pn >= 1 && pn <= 5) ? pn : 0;
      st.expSoc = (st.packCount > 1 && ps >= 0 && ps <= 100) ? ps : -1;
      int tc = u16(b, 89, 95);  // degrees C as is (AC200L dump: 21 = R121 - 41), as on the Tab5
      st.packTemp = (tc >= 1 && tc <= 80) ? tc : -100;
      int pv = u16(b, 89, 92);  // pack volts: AC200L 0.01 V (5122), AC240 0.1 V (519)
      if (pv >= 100 && pv <= 700) pv *= 10;
      st.packV100 = (pv >= 1000 && pv < 7000) ? pv : -1;
      st.packI = abs((int16_t)u16(b, 89, 93));  // 0.1 A; direction from in / out (sign not confirmed)
    }
    if (okE) {
      if (!L.busyAC) st.acOn = u16(e, 3007, 3007) ? 1 : 0;
      if (!L.busyDC) st.dcOn = u16(e, 3007, 3008) ? 1 : 0;
    }
    Energy &E = L.energy;
    if (st.soc >= 100 && E.lastSoc >= 0 && E.lastSoc < 100) {  // just reached full: start over
      E.inWh = E.outWh = 0;
      E.saveNow = true;
      if (capWh[li] > 0) {
        E.remWh = capWh[li];
        E.remValid = true;
        E.remEst = false;
      }
    }
    if (!E.remValid && capWh[li] > 0 && st.soc >= 0) {
      E.remWh = capWh[li] * constrain(st.soc, 0, 100) / 100.0f;
      E.remValid = true;
      E.remEst = st.soc < 100;
      E.saveNow = true;
    }
    if (E.remValid && E.remCheck) {
      E.remEst = true;
      E.saveNow = true;
      E.remCheck = false;
    }
    if (E.lastSoc != st.soc) {
      E.lastSoc = st.soc;
      E.dirty = true;
    }
    int sb = (st.acOn == 1 ? sbAC[li] : 0) + (st.dcOn == 1 ? sbDC[li] : 0);
    E.sample(st.acIn + st.dcIn, st.acOut + st.dcOut + sb, millis());
    if (E.remValid) E.remWh = constrain(E.remWh, 0.0f, (float)capWh[li]);
    st.valid = true;
    requestRender();
  }
  if (okA && cellsWanted(L) && uxQueueMessagesWaiting(cmdQueue) == 0) {  // R105-120: cell voltages, mV (AC200L / AC300)
    Bytes cv;
    if (readRegisters(L, 105, 16, cv)) {
      int mv[16], n = 0;
      for (int i = 0; i < 16; i++) {
        int v = u16(cv, 105, 105 + i);
        if (v < 2000 || v > 4500) break;
        mv[n++] = v;
      }
      takeCells(L, mv, n);
    }
  }
  pollFailed(L, okA);
  if (L.st == Link::Live) setConn(L, okA && okE ? "CONNECTED" : okA ? "READ ERROR" : L.conn);
}

static void poll(Link &L) {
  if (L.charger) {
    pollCharger(L);
    return;
  }
  if (L.v1) {
    pollV1(L);
    return;
  }
  // A button press must not wait for a whole poll (three encrypted reads):
  // stop between reads as soon as a command is queued.
  auto cmdWaiting = [] { return uxQueueMessagesWaiting(cmdQueue) > 0; };
  Bytes a, b, c;
  // R100-119 and R140-147 in one request, as on the Tab5 (R120-139 come along,
  // unused). A unit that answers only the short read keeps the separate ones.
  bool okA = false, merged = false;
  if (L.mergeA >= 0 && L.sessionHasData) {
    Bytes ab;
    if (readRegisters(L, 100, 48, ab)) {
      a.assign(ab.begin(), ab.begin() + 40);
      b.assign(ab.begin() + 80, ab.begin() + 96);
      okA = merged = true;
      L.mergeA = 1;
      L.mergeFail = 0;
    }
  }
  if (!okA && !(L.sessionHasData && cmdWaiting())) {
    okA = readRegisters(L, 100, 20, a);  // 102 SOC, 110.. model
    if (okA && L.mergeA >= 0 && L.sessionHasData && ++L.mergeFail >= 2) {
      L.mergeA = -1;
      evLog("No." + String((int)(&L - links) + 1) + " " + deviceLabel(L.dev) + ": R100-147 in one read refused, separate reads");
    }
  }
  bool skip = !okA && !L.sessionHasData;    // a fresh session that can't answer is dead
  bool aborted = cmdWaiting();
  bool okB = merged || (!skip && !aborted && readRegisters(L, 140, 8, b));  // DC out, AC out, DC in, AC in
  aborted = aborted || cmdWaiting();
  bool okC = !skip && !aborted && readRegisters(L, REG_LED, 6, c);  // 2007 LED .. 2011 AC, 2012 DC
  aborted = aborted || cmdWaiting();
  Bytes d;  // the battery pack's own %: once a minute is plenty
  bool okD = false;
  if (!skip && !aborted && okA && (!L.packReadAt || millis() - L.packReadAt > 60000)) {
    L.packReadAt = millis();
    okD = readRegisters(L, 6005, 5, d);  // 6005 pack %, 6007 temperature (raw - 41)
  }
  // Battery temperature, same search as the Tab5 (raw - 41 = C, 1..120 valid):
  // 6007; else 6305 (AORA30mini and others); else the probe right after the
  // cell voltages in the 6300 block (AC50B: cells 6302-6308, temp 6309);
  // else 6115 (AC60 / AC60P); else 6120 (AORA10, where 6115 is 0).
  int traw = -1;
  if (okD) {
    traw = u16(d, 6005, 6007);
    Bytes t;
    if ((traw < 1 || traw > 120) && !cmdWaiting() && readRegisters(L, 6300, 18, t)) {
      traw = u16(t, 6300, 6305);
      if (traw < 1 || traw > 120) {
        int k = 0;
        while (k < 15) {
          int mv = u16(t, 6300, 6302 + k);
          if (mv < 2000 || mv > 4500) break;
          k++;
        }
        if (k >= 3 && k < 15) traw = u16(t, 6300, 6302 + k);
      }
    }
    if ((traw < 1 || traw > 120) && !cmdWaiting() && readRegisters(L, 6115, 6, t)) {
      traw = u16(t, 6115, 6115);
      if (traw < 1 || traw > 120) traw = u16(t, 6115, 6120);
    }
  }
  watchTick(L);
  // Per-cell voltages (AORA family) from R6302 on, mV, as on the Tab5: the run of
  // plausible values, kept only when their sum matches the pack voltage R100.
  if (okA && cellsWanted(L) && !cmdWaiting()) {
    Bytes h;
    if (readRegisters(L, 6300, 18, h)) {
      int mv[16], n = 0;
      long sum = 0;
      for (int i = 0; i < 16; i++) {
        int v = u16(h, 6300, 6302 + i);
        if (v < 2000 || v > 4500) break;
        mv[n++] = v;
        sum += v;
      }
      long pv = u16(a, 100, 100);
      long lo = sum * 8 / 10, hi = sum * 12 / 10;
      bool ok = n >= 1 && (pv <= 0 || (pv * 10 >= lo && pv * 10 <= hi) || (pv >= lo && pv <= hi));
      takeCells(L, mv, ok ? n : 0);
    }
  }

  {
    Lock l;
    Status &st = L.status;
    if (okA) {
      String m = swapString(a, (110 - 100) * 2, 12);
      if (m.length()) st.model = m;
      autoCap((int)(&L - links), st.model);  // rated capacity from the model it reports
      st.soc = u16(a, 100, 102);
      st.packV100 = u16(a, 100, 100);
      st.packI = (int16_t)u16(a, 100, 101);
      st.chgState = u16(a, 100, 103);
      st.minFull = u16(a, 100, 104);
      st.minEmpty = u16(a, 100, 105);
      if (st.model.startsWith("AC2A")) {  // as on the Tab5 (masapp): R101 in 0.01 A, R104/R105 in 0.1 h
        int c = st.packI;
        st.packI = c >= 0 ? (c + 5) / 10 : -((-c + 5) / 10);
        if (st.minFull > 0 && st.minFull < 65535) st.minFull = min(st.minFull * 6, 65534);
        if (st.minEmpty > 0 && st.minEmpty < 65535) st.minEmpty = min(st.minEmpty * 6, 65534);
      }
      if (okD) {
        st.packSoc = u16(d, 6005, 6005);
        // 6007 = temperature raw; value - 41 = C (AORA300). Some models (AORA10)
        // return 0 here and have no battery temperature: treat that as unknown.
        st.packTemp = (traw >= 1 && traw <= 120) ? traw - 41 : -100;
        int li = (int)(&L - links);
        Serial.printf("[pack No.%d] 6005..6009 = %d %d %d %d %d | temp=%s\n", li + 1, u16(d, 6005, 6005),
                      u16(d, 6005, 6006), traw, u16(d, 6005, 6008), u16(d, 6005, 6009),
                      st.packTemp > -100 ? (String(st.packTemp) + "C").c_str() : "n/a");
      }
      Energy &E = L.energy;
      if (st.soc >= 100 && E.lastSoc >= 0 && E.lastSoc < 100) {  // just reached full: start over
        Serial.printf("[energy No.%d] 100%%: totals reset (in %.0f Wh, out %.0f Wh)\n",
                      (int)(&L - links) + 1, E.inWh, E.outWh);
        E.inWh = E.outWh = 0;
        E.saveNow = true;
        uint32_t cap = capWh[(int)(&L - links)];
        if (cap > 0) {  // full charge: the meter starts from the rated capacity
          E.remWh = cap;
          E.remValid = true;
          E.remEst = false;
        }
      }
      {
        uint32_t cap = capWh[(int)(&L - links)];
        if (!E.remValid && cap > 0 && st.soc >= 0) {  // no full charge seen yet: estimate from the %
          E.remWh = cap * constrain(st.soc, 0, 100) / 100.0f;
          E.remValid = true;
          E.remEst = st.soc < 100;
          E.saveNow = true;
          Serial.printf("[energy No.%d] remaining set from %d%%: %.0f Wh\n", (int)(&L - links) + 1, st.soc, E.remWh);
        }
        // After a reboot or a gap the meter may have missed some use. It is
        // NOT pulled back to the station's % (on some models that % is too
        // coarse to trust); it is only marked as an estimate ("REMAIN ~")
        // until the next 100 %.
        if (E.remValid && E.remCheck) {
          if (!E.remEst) {
            Serial.printf("[energy No.%d] gap in the data: remaining shown as an estimate until the next 100%%\n",
                          (int)(&L - links) + 1);
            E.remEst = true;
            E.saveNow = true;
          }
          E.remCheck = false;
        }
      }
      if (E.lastSoc != st.soc) {
        E.lastSoc = st.soc;
        E.dirty = true;
      }
    }
    if (okB) {
      st.dcOut = u16(b, 140, 140);
      st.acOut = u16(b, 140, 142);
      st.dcIn = u16(b, 140, 144);
      st.acIn = u16(b, 140, 146);
      {
        int li = (int)(&L - links);
        // Energy meter: count what actually goes into / out of the battery
        // (registers 100 x 101, the station's 103 says which way), so the
        // standby draw and the inverter's loss are included by themselves.
        // Stations that don't give these fall back to the port watts plus
        // the standby setting.
        bool cell = st.packV100 > 0 && st.packI >= 0 && st.chgState >= 0 && st.chgState <= 2;
        if (cell != L.energyFromCell) {
          L.energyFromCell = cell;
          Serial.printf("[energy No.%d] counting %s\n", li + 1,
                        cell ? "battery-side watts (V x A)" : "port watts + standby setting");
        }
        if (cell) {
          int bw = (int)(st.packV100 / 100.0f * st.packI / 10.0f + 0.5f);
          if (st.chgState == 1) L.energy.sample(bw, 0, millis());  // charging
          else L.energy.sample(0, bw, millis());                    // discharging or idle draw
        } else {
          int sb = (st.acOn == 1 ? sbAC[li] : 0) + (st.dcOn == 1 ? sbDC[li] : 0);  // standby power
          L.energy.sample(st.acIn + st.dcIn, st.acOut + st.dcOut + sb, millis());
        }
        Energy &E = L.energy;
        if (E.remValid) E.remWh = constrain(E.remWh, 0.0f, (float)capWh[li]);
      }
    }
    if (okC) {
      uint16_t ac = u16(c, REG_LED, REG_AC), dc = u16(c, REG_LED, REG_DC);
      int lm = (int)u16(c, REG_LED, REG_LED);
      st.hasLed = modelHasLight(st.model);  // by model, not by the register (0 = off = no light)
      st.ledMode = (st.hasLed && lm >= 0 && lm <= 3) ? lm : -1;
      if (!L.busyAC) st.acOn = ac <= 1 ? ac : -1;
      if (!L.busyDC) st.dcOn = dc <= 1 ? dc : -1;
    }
    st.valid = st.valid || okA;
    requestRender();
  }
  if (aborted) {  // handle the command now, finish reading shortly after
    L.nextPoll = millis() + 300;
    return;
  }
  bool any = okA || okB || okC;
  pollFailed(L, any);
  if (L.st == Link::Live) setConn(L, (okA && okB && okC) ? "CONNECTED" : "READ ERROR");
}

static void pollFailed(Link &L, bool any) {
  L.failedPolls = any ? 0 : L.failedPolls + 1;
  // a fresh session gets two polls before it is given up on
  bool deadSession = !any && !L.sessionHasData && L.failedPolls >= 2;
  L.sessionHasData = L.sessionHasData || any;
  if (!L.sessionHasData) L.nextPoll = millis() + 500;  // a new session that does not answer: find out soon
  if (deadSession || L.failedPolls >= MAX_FAILED_POLLS) {
    Serial.printf("[ble %s] reads keep failing, reconnecting\n", L.dev.addr.c_str());
    L.failedPolls = 0;
    L.nRead++;
    setConn(L, "RECONNECTING");
    dropLink(L);
  }
}

// ---- scanning ----
struct Advert {
  char addr[18];
  char name[40];
  uint8_t type;
  int8_t rssi;
};
static QueueHandle_t advQueue;
static const uint32_t SEEN_FRESH_MS = 15000;  // a station seen this recently is worth connecting to

static bool isBluettiName(const std::string &n) {  // same rules as the Tab5
  auto starts = [&](const char *p) { return strncasecmp(n.c_str(), p, strlen(p)) == 0; };
  if (n.find("AORA") != std::string::npos || n.find("BLUETTI") != std::string::npos) return true;
  if (starts("ELITE") || starts("APEX") || starts("HANDSFREE") || starts("CHARGER") || starts("PINA")) return true;
  static const char *prefixes[] = {"EL", "AC", "EB", "EP", "PR", "AP"};
  for (auto p : prefixes)
    if (starts(p) && n.size() > strlen(p) && isdigit((unsigned char)n[strlen(p)])) return true;
  return false;
}

class ScanCB : public NimBLEAdvertisedDeviceCallbacks {
  void onResult(NimBLEAdvertisedDevice *d) override {
    std::string name = d->getName();
    if (!isBluettiName(name) && !d->isAdvertisingService(SVC_UUID)) return;
    Advert a = {};
    strlcpy(a.addr, d->getAddress().toString().c_str(), sizeof(a.addr));
    strlcpy(a.name, name.c_str(), sizeof(a.name));
    a.type = d->getAddress().getType();
    a.rssi = d->getRSSI();
    xQueueSend(advQueue, &a, 0);
  }
};
static ScanCB scanCB;

// Scanning shares the one radio with the open connections. A near-100 % scan
// starves them (timeouts, bad frames, dropped links), so while any station is
// connected the scan only listens a small part of the time.
static String linksText() {  // "7 units + Tab5"
  int n = 0;
  for (int i = 0; i < MAX_SLOTS; i++) n += links[i].dev.valid() && links[i].st == Link::Live;
  return String(n) + (n == 1 ? " unit" : " units") + (linkUp ? " + Tab5" : ", no Tab5");
}
static String unitText(const Link &L) { return "No." + String((int)(&L - links) + 1) + " " + deviceLabel(L.dev); }
static int scanDuty = -1;  // 0 = light, 1 = full, -1 = not scanning
static void startScan(int want) {  // 0 light, 1 full, 2 half the time (short bursts, see bleStep)
  NimBLEScan *scan = NimBLEDevice::getScan();
  if (scan->isScanning() && scanDuty == want) return;
  if (scan->isScanning()) scan->stop();
  scan->clearResults();
  if (want == 1) {
    scan->setInterval(100);
    scan->setWindow(99);
  } else {
    scan->setInterval(320);  // listen 40 ms (half: 160 ms) of every 320 ms
    scan->setWindow(want == 2 ? 160 : 40);
  }
  scanDuty = want;
  static uint32_t saidAt = 0;
  if (!scan->start(0, nullptr, false) && (!saidAt || millis() - saidAt > 600000)) {
    saidAt = millis();
    evLog("scan did not start (" + linksText() + ")");
  }
}

static void stopScan() {
  NimBLEScan *scan = NimBLEDevice::getScan();
  if (scan->isScanning()) scan->stop();
  scan->clearResults();
  scanDuty = -1;
}

static int findDevice(const String &addr) {
  for (size_t i = 0; i < found.size(); i++)
    if (found[i].addr == addr) return i;
  return -1;
}

static void drainAdverts() {
  Lock l;
  Advert a;
  while (xQueueReceive(advQueue, &a, 0) == pdTRUE) {
    int i = findDevice(a.addr);
    if (i < 0) {
      Device d;
      d.addr = a.addr;
      d.type = a.type;
      int s = slotOf(d.addr);
      d.name = a.name[0] ? String(a.name) : s >= 0 ? slots[s].name : String();
      found.push_back(d);
      i = found.size() - 1;
      Serial.printf("  found %s '%s' rssi=%d\n", a.addr, a.name, a.rssi);
    } else if (a.name[0] && found[i].name != a.name) {
      found[i].name = a.name;
    }
    found[i].rssi = a.rssi;
    found[i].seen = millis();
    if (listOpen) requestRender();
  }
}

// Connect link L to its station (scan must be stopped).
static bool doConnect(Link &L) {
  Serial.printf("[ble] connecting to No.%d %s (%s)\n", (int)(&L - links) + 1, L.dev.name.c_str(), L.dev.addr.c_str());
  setConn(L, L.failStreak >= 4 ? "BUSY?" : "CONNECTING");
  if (!L.client) {
    L.client = NimBLEDevice::createClient();
    L.client->setConnectTimeout(5);
    // 50-80 ms between contacts (the default 30-50 ms fills the radio with 8
    // units, the Tab5 and Wi-Fi on it), and 5 s without contact before a link ends
    L.client->setConnectionParams(40, 64, 0, 500);
  }
  if (!L.client->connect(NimBLEAddress(L.dev.addr.c_str(), L.dev.type))) {
    L.nFail++;
    L.failStreak++;
    L.lastFail = L.client->getLastError();
    Serial.printf("[ble] connect failed (%d)\n", L.lastFail);
    if (L.failStreak <= 2 || L.failStreak % 20 == 0)
      evLog(unitText(L) + ": connect failed, code " + String(L.lastFail) + ", " + String(L.failStreak) + " in a row (" + linksText() + ")");
    return false;
  }
  L.nConn++;
  L.failStreak = 0;
  L.v1 = isV1Layout(L.dev.name);
  L.charger = chargerKind(L.dev.name);
  NimBLERemoteService *svc = L.client->getService(SVC_UUID);
  if (!svc) {
    Serial.println("[ble] service FF00 not found");
    L.client->disconnect();
    return false;
  }
  NimBLERemoteCharacteristic *notifyChr = svc->getCharacteristic(NOTIFY_UUID);
  L.writeChr = svc->getCharacteristic(WRITE_UUID);
  if (!notifyChr || !L.writeChr) {
    L.client->disconnect();
    return false;
  }
  xQueueReset(L.rx);
  L.crypto.reset();
  L.sessionHasData = false;
  L.failedPolls = 0;
  L.encrypted = false;
  L.challengeSeen = false;
  L.plainBuf.clear();
  QueueHandle_t q = L.rx;
  auto cb = [q](NimBLERemoteCharacteristic *, uint8_t *data, size_t len, bool) {
    Chunk c;
    c.len = min(len, sizeof(c.data));
    memcpy(c.data, data, c.len);
    xQueueSend(q, &c, 0);
  };
  // Acknowledged CCCD write (some models ignore an unacknowledged one).
  if (!notifyChr->subscribe(true, cb, true)) {
    L.client->disconnect();
    return false;
  }
  return true;
}

// ---- commands from the UI to the Bluetooth task ----
struct Cmd {
  // OpenList / CloseList: the station list screen opened / closed.
  // Toggle: write an output on one station.
  // CgSet: a Charger 2 setting (reg = which, target = value), see doCgSet.
  enum Kind : uint8_t { OpenList, CloseList, Toggle, Dump, CgSet } kind;
  int16_t slot, reg, target, was;
};

static void send(Cmd::Kind k, int slot = 0, int reg = 0, int target = 0, int was = 0) {
  Cmd cmd{k, (int16_t)slot, (int16_t)reg, (int16_t)target, (int16_t)was};
  xQueueSend(cmdQueue, &cmd, 0);
}

static bool waitForCmd(uint32_t ms) {
  Cmd c;
  return xQueuePeek(cmdQueue, &c, pdMS_TO_TICKS(ms)) == pdTRUE;
}

static void doToggle(Link &L, uint16_t reg, int target, int was) {
  if (reg == REG_LED) {  // built-in light: write the mode (0-3), no on/off semantics
    Serial.printf("[ctrl No.%d] LED -> %d\n", (int)(&L - links) + 1, target);
    bool ok = L.st == Link::Live && writeRegister(L, reg, target);
    {
      Lock l;
      if (!ok) {
        L.status.ledMode = was;
        errorSoundPending = true;
        flash = "LED FAILED";
        flashUntil = millis() + 4000;
      }
      L.busyLed = false;
    }
    requestRender();
    L.fastUntil = millis() + FAST_POLL_WINDOW_MS;
    L.nextPoll = millis() + FIRST_REREAD_MS;
    return;
  }
  bool isAC = reg == REG_AC;
  Serial.printf("[ctrl No.%d] %s -> %s\n", (int)(&L - links) + 1, isAC ? "AC" : "DC", target ? "ON" : "OFF");
  if (L.v1) reg = isAC ? 3007 : 3008;  // old layout
  bool ok;
  if (L.charger) {  // 15600: change only our two bits, and only over a word we understand
    Bytes w;
    int on, silent;
    ok = L.st == Link::Live && readRegisters(L, 15600, 1, w) && cgWordState(u16(w, 15600, 15600), on, silent);
    if (ok) {
      if (isAC) on = target;
      else silent = target;
      uint16_t nw = (uint16_t)((u16(w, 15600, 15600) & ~0x000F) | (on ? 1 : 2) | ((silent ? 1 : 2) << 2));
      ok = writeRegister(L, 15600, nw);
    }
  } else {
    ok = L.st == Link::Live && writeRegister(L, reg, target);
  }
  {
    Lock l;
    if (!ok) {
      (isAC ? L.status.acOn : L.status.dcOn) = was;  // put it back
      errorSoundPending = true;
      flash = isAC ? "AC FAILED" : "DC FAILED";
      flashUntil = millis() + 4000;
    }
    (isAC ? L.busyAC : L.busyDC) = false;
  }
  requestRender();
  // read back quickly, then keep reading every second for a while so the
  // switch state and the watts settle on screen without waiting 5 s
  L.fastUntil = millis() + FAST_POLL_WINDOW_MS;
  L.nextPoll = millis() + FIRST_REREAD_MS;
}


// ---- Charger 2 settings, as on the Tab5 ----
// which: 0 charging voltage (0.1 V, R15603), 1 charging power (W, R15620),
// 2 reverse charging on/off, 3 reverse mode (1 trickle, 2 pulse, 4 top-up)
// (both R15626), 4 top-up power (W, R15631). The same ranges as the BLUETTI
// app; the current word is read first and never written over when it is not
// understood; 10 s between changes, as the app asks; read back afterwards.
static const int CG2_V_MIN = 120, CG2_V_MAX = 560, CG2_W_MIN = 1, CG2_W_MAX = 1200, CG2_TOP_MIN = 100, CG2_TOP_MAX = 800;
static uint32_t cgSetAt[MAX_SLOTS];
static String cgSetMsg;  // the last result, shown on /charger
static bool cgSetValid(int which, int val) {
  switch (which) {
    case 0: return val >= CG2_V_MIN && val <= CG2_V_MAX;
    case 1: return val >= CG2_W_MIN && val <= CG2_W_MAX;
    case 2: return val == 0 || val == 1;
    case 3: return val == 1 || val == 2 || val == 4;
    case 4: return val >= CG2_TOP_MIN && val <= CG2_TOP_MAX;
  }
  return false;
}
static void doCgSet(Link &L, int which, int val) {
  int i = &L - links;
  auto done = [&](const String &m) {
    Serial.printf("[charger2 No.%d] %s\n", i + 1, m.c_str());
    Lock l;
    cgSetMsg = m;
  };
  if (L.st != Link::Live || L.charger != 2) return done("not connected");
  if (!cgSetValid(which, val)) return done("out of range - not sent");
  if (cgSetAt[i] && millis() - cgSetAt[i] < 10000) return done("less than 10 s after the last change - not sent");
  Bytes w;
  if (which == 2 || which == 3) {
    if (!readRegisters(L, 15626, 1, w)) return done("R15626 unreadable - not sent");
    uint16_t old = u16(w, 15626, 15626);
    int mode = old >> 8, sw = old & 3;
    if (!((mode == 1 || mode == 2 || mode == 4) && (sw == 1 || sw == 2)))
      return done("R15626 reads " + String(old, HEX) + " (unknown) - not sent");
    if (which == 2) sw = val ? 1 : 2;
    else mode = val;
    uint16_t nw = (uint16_t)((mode << 8) | (old & 0x00FC) | sw);
    writeRegister(L, 15626, nw);
    cgSetAt[i] = millis();
    Bytes b;
    String back = readRegisters(L, 15626, 1, b) ? String(u16(b, 15626, 15626), HEX) : String("?");
    done("R15626 " + String(old, HEX) + " -> " + String(nw, HEX) + ", reads back " + back);
  } else {
    uint16_t r = which == 0 ? 15603 : which == 1 ? 15620 : 15631;
    if (!readRegisters(L, r, 1, w)) return done("R" + String(r) + " unreadable - not sent");
    uint16_t old = u16(w, r, r);
    bool sane = r == 15603 ? (old >= 100 && old <= 700) : old <= 3000;
    if (!sane) return done("R" + String(r) + " reads " + String(old) + " (unexpected) - not sent");
    writeRegister(L, r, val);
    cgSetAt[i] = millis();
    Bytes b;
    String back = readRegisters(L, r, 1, b) ? String(u16(b, r, r)) : String("?");
    done("R" + String(r) + " " + String(old) + " -> " + String(val) + ", reads back " + back);
  }
  L.fastUntil = millis() + FAST_POLL_WINDOW_MS;
  L.nextPoll = millis() + FIRST_REREAD_MS;
}

// ---- register survey (serial command 'D') ----
// Reads every holding register 0-7999 of one station (read-only, function
// 0x03) and prints the ones that answer, so unknown values such as the
// battery capacity can be found. Values that look like ~3014 Wh are listed
// at the end. Any button press stops it.
static const uint16_t DUMP_END = 8000, DUMP_BLOCK = 20, DUMP_SUB = 5;

static std::vector<uint16_t> candVal;
static void dumpLine(uint16_t addr, const Bytes &p, std::vector<uint16_t> &cand) {
  String line = String("R") + addr + ":";
  for (size_t i = 0; i + 1 < p.size(); i += 2) {
    uint16_t v = (p[i] << 8) | p[i + 1];
    line += ' ';
    line += v;
    if ((v >= 2900 && v <= 3200) || (v >= 29000 && v <= 32000) || v == 128 || v == 1280 || v == 12800) {
      cand.push_back(addr + i / 2);
      candVal.push_back(v);
    }
  }
  Serial.println(line.c_str());
  Serial.flush();
  delay(30);  // let the USB serial catch up: lines were getting cut
}

static void doDump(Link &L, int slotNo) {
  if (L.st != Link::Live) {
    Serial.printf("[dump] No.%d is not connected\n", slotNo);
    return;
  }
  Serial.printf("==== DUMP No.%d %s (%s) ====\n", slotNo, L.status.model.c_str(), L.dev.addr.c_str());
  Serial.println("format: R<first register>: values (decimal) ...");
  respTimeoutMs = 800;
  quietModbus = true;
  std::vector<uint16_t> cand;
  candVal.clear();
  uint32_t t0 = millis();
  int okBlocks = 0;
  bool aborted = false;
  for (uint16_t a = 0; a < DUMP_END; a += DUMP_BLOCK) {
    bleBeat = millis();
    if (uxQueueMessagesWaiting(cmdQueue) > 0) { aborted = true; break; }
    if (!L.client->isConnected()) { Serial.println("[dump] disconnected"); break; }
    if (a % 1000 == 0) Serial.printf("[dump] %u...\n", a);
    Bytes p;
    uint32_t t = millis();
    if (readRegisters(L, a, DUMP_BLOCK, p)) {
      dumpLine(a, p, cand);
      okBlocks++;
      continue;
    }
    // a quick refusal (exception) may mean only part of the block is valid
    if (millis() - t > 500) continue;  // no answer at all: skip the block
    for (uint16_t b = a; b < a + DUMP_BLOCK; b += DUMP_SUB) {
      Bytes q;
      if (readRegisters(L, b, DUMP_SUB, q)) dumpLine(b, q, cand);
    }
  }
  respTimeoutMs = RESPONSE_TIMEOUT_MS;
  quietModbus = false;
  Serial.printf("==== DUMP END No.%d: %d blocks, %lu s%s ====\n", slotNo, okBlocks,
                (unsigned long)((millis() - t0) / 1000), aborted ? " (stopped by a button)" : "");
  String c = "candidates reg=value (2900-3200, 29000-32000, 128, 1280, 12800):";
  for (size_t k = 0; k < cand.size(); k++) {
    c += ' ';
    c += cand[k];
    c += '=';
    c += candVal[k];
  }
  Serial.println(c.c_str());
  L.failedPolls = 0;
  L.nextPoll = millis();
}

static void handleCmd(const Cmd &c) {
  switch (c.kind) {
    case Cmd::OpenList:
      Serial.println("[ble] station list open: scanning");
      break;  // scanning starts in bleStep while listOpen
    case Cmd::CloseList:
      break;
    case Cmd::Toggle:
      if (c.slot >= 0 && c.slot < MAX_SLOTS) doToggle(links[c.slot], c.reg, c.target, c.was);
      break;
    case Cmd::Dump:
      if (c.slot >= 0 && c.slot < MAX_SLOTS) doDump(links[c.slot], c.slot + 1);
      break;
    case Cmd::CgSet:
      if (c.slot >= 0 && c.slot < MAX_SLOTS) doCgSet(links[c.slot], c.reg, c.target);
      break;
  }
}

// Keep links[i] in step with slots[i] (registrations change from the UI).
static void reconcileLinks() {
  for (int i = 0; i < MAX_SLOTS; i++) {
    bool changed;
    {
      Lock l;
      changed = links[i].dev.addr != slots[i].addr;
    }
    if (!changed) continue;
    dropLink(links[i]);
    {
      Lock l;
      links[i].dev = slots[i];
      links[i].status = Status();
      links[i].conn = "SEARCHING";
      links[i].retryAt = 0;
      links[i].mergeA = 0;
      links[i].badSessions = 0;
      links[i].mergeFail = 0;
      links[i].wasLive = false;
      links[i].missSince = 0;
    }
    loadEnergy(i);  // stored totals for the station now in this number (or zero)
  }
}

static bool seenLately(const Link &L) {
  Lock l;
  int f = findDevice(L.dev.addr);
  return f >= 0 && found[f].seen && millis() - found[f].seen < SEEN_FRESH_MS;
}

// EVENTS: units and the Tab5 coming and going, and why a unit stays away, each
// with what else was connected at that moment (is there a limit at 8 links?).
static void linkHistory() {
  static bool tab5Was = false;
  bool up = linkUp;
  if (up != tab5Was) {
    tab5Was = up;
    evLog(String("Tab5 link ") + (up ? "up" : "down") + " (" + linksText() + ")");
  }
  for (int i = 0; i < MAX_SLOTS; i++) {
    Link &L = links[i];
    if (!L.dev.valid()) {
      L.wasLive = false;
      L.missSince = 0;
      continue;
    }
    bool live = L.st == Link::Live;
    if (live && !L.wasLive) evLog(unitText(L) + ": connected (" + linksText() + ")");
    if (!live && L.wasLive) evLog(unitText(L) + ": lost, code " + String(L.lastLost) + " r" + L.nRead + " (" + linksText() + ")");
    L.wasLive = live;
    if (live) {
      L.missSince = 0;
      continue;
    }
    if (!L.missSince) {
      L.missSince = L.missLogAt = max<uint32_t>(1, millis());
      continue;
    }
    // after 1 min, then every 10 min
    bool first = L.missLogAt == L.missSince;
    if (millis() - L.missLogAt < (first ? 60000 : 600000)) continue;
    L.missLogAt = millis();
    evLog(unitText(L) + ": away " + String((millis() - L.missSince) / 60000) + " min, " +
          (seenLately(L) ? "heard but not connected" : "not heard") + " c" + L.nConn + " k" + L.nKey + " h" + L.nHs + " l" +
          L.nLost + ":" + L.lastLost + " f" + L.nFail + ":" + L.lastFail + " (" + linksText() + ")");
  }
}

// One pass over everything: commands, scanning, and each registered station.
static void bleStep() {
  // Firmware download: the radio is for the Wi-Fi alone. With 8 units connected
  // it used to break off half way. The units come back after the restart, or
  // here when the download failed. The link to the Tab5 stays.
  if (bluetti_ota_state() == OTA_UPDATING || bluetti_ota_state() == OTA_DONE) {
    stopScan();
    for (int i = 0; i < MAX_SLOTS; i++)
      if (links[i].client && links[i].client->isConnected()) links[i].client->disconnect();
    for (int i = 0; i < MAX_SLOTS; i++) {
      if (links[i].st == Link::Off) continue;
      dropLink(links[i]);
      setConn(links[i], "SEARCHING");
    }
    delay(200);
    return;
  }
  Cmd cmd;
  if (xQueueReceive(cmdQueue, &cmd, 0) == pdTRUE) {
    handleCmd(cmd);
    return;
  }
  reconcileLinks();
  drainAdverts();
  if (registeredCount() == 0 && !listOpen) {  // nothing registered: show the list
    listPage = PAGE_NEAR;
    listOpen = true;
    requestRender();
  }

  // scan while the list is open or any registered station is not connected;
  // no scan during a key exchange, and only a light scan while others are connected
  bool remoteNear = nearWantAt && millis() - nearWantAt < 15000;  // the Tab5 shows this CoreS3's NEARBY list
  bool needScan = listOpen || remoteNear, anyConnected = false, anyHandshake = false, anyFresh = false;
  for (int i = 0; i < MAX_SLOTS; i++) {
    if (!links[i].dev.valid()) continue;
    if (links[i].st == Link::Off) needScan = true;
    if (links[i].st == Link::Live) anyConnected = true;
    if (links[i].st == Link::Handshake) anyHandshake = true;
  }
  linkHistory();
  uint32_t missing = 0;  // the most recently lost unit that is not heard: how long, ms
  for (int i = 0; i < MAX_SLOTS; i++) {
    Link &L = links[i];
    if (!L.dev.valid() || L.st != Link::Off || !L.missSince || seenLately(L)) continue;
    uint32_t t = max<uint32_t>(1, millis() - L.missSince);
    if (!missing || t < missing) missing = t;
  }
  // Wi-Fi is joining: it gets the radio for a moment (it failed with many units around)
  bool wifiTurn = wifiJoinUntil && !due(wifiJoinUntil) && !listOpen && !remoteNear;
  if (anyHandshake || wifiTurn) stopScan();
  else if (needScan) {
    bool full = !anyConnected || (listOpen && listPage == PAGE_NEAR) || remoteNear;
    // With many units connected the light scan can miss a unit for a long time:
    // listen half the time for 3 s, every 30 s (every 2 min after 10 min).
    static uint32_t burstAt = 0;
    uint32_t every = missing && missing < 600000 ? 30000 : 120000;
    if (missing && millis() - burstAt >= every) burstAt = millis();
    bool burst = missing && burstAt && millis() - burstAt < 3000;
    startScan(full ? 1 : burst ? 2 : 0);
  }
  else stopScan();

  // write energy totals now and then (and right away after a 100 % reset)
  static uint32_t lastEnergySave = 0;
  bool periodic = millis() - lastEnergySave >= ENERGY_SAVE_MS;
  if (periodic) lastEnergySave = millis();
  for (int i = 0; i < MAX_SLOTS; i++) {
    Energy &E = links[i].energy;
    if (links[i].dev.valid() && (E.saveNow || (periodic && E.dirty))) {
      if (uxQueueMessagesWaiting(cmdQueue) > 0) return;  // a button press goes first
      saveEnergy(i);
    }
  }

  // Units that are connected are read first. Then at most one connect attempt
  // (it can take 5 s) before they get their turn again: a unit that hears
  // nothing for 11 s ends the link. No attempt while a new session has not
  // answered its first read yet.
  int cand = -1;
  for (int i = 0; i < MAX_SLOTS; i++) {
    Link &L = links[i];
    if (!L.dev.valid()) continue;
    if (L.st == Link::Live && !L.sessionHasData && L.client && L.client->isConnected()) anyFresh = true;
    if (L.st == Link::Off && due(L.retryAt) && seenLately(L) && (cand < 0 || (int32_t)(L.triedAt - links[cand].triedAt) < 0)) cand = i;
  }
  for (int k = 0; k <= MAX_SLOTS; k++) {
    int i = k < MAX_SLOTS ? k : cand;  // the last round is the connect attempt
    if (i < 0 || (k == MAX_SLOTS && wifiTurn)) break;
    Link &L = links[i];
    if (!L.dev.valid()) continue;
    if (k == MAX_SLOTS && L.st != Link::Off) break;
    switch (L.st) {
      case Link::Off: {
        // connect once it has been seen advertising (connecting blind would
        // block the other stations for the whole connect timeout)
        bool fresh;
        {
          Lock l;
          int f = findDevice(L.dev.addr);
          fresh = f >= 0 && found[f].seen && millis() - found[f].seen < SEEN_FRESH_MS;
          if (f >= 0) L.dev.type = found[f].type;
        }
        if (!fresh) {
          if (strcmp(L.conn, "SEARCHING") != 0 && !(L.lastFail == 519 && linkUp && !due(L.retryAt))) setConn(L, "SEARCHING");
          break;
        }
        if (!due(L.retryAt)) break;
        if (k < MAX_SLOTS || anyHandshake || anyFresh) break;  // one key exchange at a time
        stopScan();
        L.triedAt = millis();
        if (doConnect(L)) {
          anyHandshake = true;
          setConn(L, "PAIRING");
          setSt(L, Link::Handshake);
        } else {
          // 519 = the chip has no link left: 9 with the units alone, but 8 once it has
          // advertised for a Tab5 (measured by masapp: 7 units + the Tab5, the 8th
          // unit refused 187 times). Say so, and look again once a minute.
          bool noRoom = L.lastFail == 519 && linkUp;
          setConn(L, noRoom ? "NO LINK LEFT" : "SEARCHING");
          // held by another device: each try costs the others 5 s
          L.retryAt = millis() + (noRoom ? 60000 : L.failStreak >= 4 ? 20000 : 3000);
        }
        break;
      }
      case Link::Handshake:  // keyTask has it until it is Live or Off
        break;
      case Link::Live:
        if (!L.client->isConnected()) {
          L.nLost++;
          L.lastLost = L.client->getLastError();
          Serial.printf("[ble %s] disconnected (%d)\n", L.dev.addr.c_str(), L.lastLost);
          {
            Lock l;
            L.busyAC = L.busyDC = false;
          }
          setSt(L, Link::Off);
          setConn(L, "RECONNECTING");
          L.retryAt = millis() + retryWait(L);
          break;
        }
        if (due(L.nextPoll)) {
          L.nextPoll = millis() + pollInterval(L);
          poll(L);
        }
        break;
    }
    // a button press anywhere jumps the queue
    if (uxQueueMessagesWaiting(cmdQueue) > 0) return;
  }
  waitForCmd(10);
}

static void bleTask(void *) {
  for (;;) {
    bleBeat = millis();
    bleStep();
  }
}

// Key exchanges, as on the Tab5: answered the moment the unit's message
// arrives, whatever the poll loop is doing (a read can wait up to 3 s, and a
// unit kept waiting in the middle of its key exchange ends the link - code
// 531 - or ends up with a different key). Only this task touches a link while
// it is in Handshake; it hands the link over as Live (or drops it).
static void keyTask(void *) {
  for (;;) {
    for (int i = 0; i < MAX_SLOTS; i++) {
      Link &L = links[i];
      if (L.st != Link::Handshake || !L.client) continue;
      Bytes ignored;
      pumpRx(L, ignored);  // answers the key exchange; sets Live when it is done
      if (L.st != Link::Handshake) continue;
      if (!L.client->isConnected()) {
        L.nLost++;
        L.lastLost = L.client->getLastError();
        setSt(L, Link::Off);
        setConn(L, "SEARCHING");
        L.retryAt = millis() + retryWait(L);
      } else if (!L.challengeSeen && millis() - L.stSince > CHALLENGE_WAIT_MS) {
        Serial.println("[ble] no challenge, assuming unencrypted device");
        L.nextPoll = millis();
        setConn(L, "CONNECTED");
        setSt(L, Link::Live);
      } else if (millis() - L.stSince > HANDSHAKE_TIMEOUT_MS) {
        Serial.println("[ble] handshake timeout");
        L.nHs++;
        dropLink(L);
      }
    }
    vTaskDelay(pdMS_TO_TICKS(5));
  }
}

// ================= UI (loop, core 1) =================
static M5Canvas canvas(&M5.Display);
// ---- Japanese screen (default) with an English choice, as on the Tab5 ----
// Every screen text goes through drawT(): the English word is looked up and,
// when it has Japanese, drawn in a Japanese font of about the same height.
static int uiLang = 0;  // 0 Japanese, 1 English (saved, /settings)
// Touch sensitivity, as on the Tab5: a touch counts once held this long (0 / 60 / 120 ms)
static int touchHold = 0;
static const int TOUCH_HOLD_MS[3] = {0, 60, 120};
// Touch position adjustment (Wi-Fi page > TOUCH): added to every touch point.
// Measured by tapping three crosses; a panel that reads a little low or a
// habit of pressing below the target is taken out this way. Saved ("ui" tdx/tdy).
static int touchDx = 0, touchDy = 0;
static const char *const JA[][2] = {
    {"CONNECTED", "接続中"}, {"CONNECTING", "つないでいます"}, {"CONNECTING...", "つないでいます"}, {"NO LINK LEFT", "枠なし（Tab5 と7台まで）"}, {"VIA TAB5", "Tab5 経由"}, {"ALWAYS ON", "常にオン"}, {"UPDATING OVER WI-FI", "Wi-Fi で更新します"}, {"NO WI-FI: NOT UPDATED", "Wi-Fi がなく更新できません"}, {"SEARCHING", "検索中"},
    {"RECONNECTING", "再接続中"}, {"READ ERROR", "読み取りエラー"}, {"NOT CONNECTED", "未接続"}, {"BUSY?", "使用中?"},
    {"PAIRING", "ペアリング中"}, {"OFF", "オフ"}, {"ON", "オン"}, {"BACK", "戻る"}, {"DONE", "完了"},
    {"REGISTERED", "登録"}, {"EMPTY  (tap to add)", "空き（タップで追加）"}, {"+ ADD", "+ 追加"}, {"DEL", "削除"}, {"REGISTERED TO TAB5", "Tab5 に登録しました"}, {"TOUCH", "タッチ"}, {"RESET", "リセット"}, {"NEARBY", "近くの号機"}, {"WIFI ON", "オン"}, {"WIFI OFF", "オフ"},
    {"SETUP", "設定"}, {"STOP SETUP", "設定終了"}, {"SETUP MODE", "設定モード"}, {"STATUS", "状態"},
    {"NETWORK", "Wi-Fi名"}, {"ADDRESS", "IP"}, {"NAME", "URL"}, {"JOIN", "接続先"},
    {"PASSWORD", "パスワード"}, {"OPEN", "開く"}, {"NOT SET", "未設定"}, {"SD CARD", "SDカード"},
    {"NO SD CARD", "SDカードなし"}, {"BACKUP", "保存"}, {"RESTORE", "復元"}, {"FORMAT", "初期化"},
    {"BACKED UP", "保存しました"}, {"SD CLEARED", "SDを消去しました"}, {"SD WRITE FAILED", "SD書き込み失敗"},
    {"NO BACKUP ON SD", "SDに保存なし"}, {"TAP OK? TO RESTORE", "OK?で復元"}, {"TAP OK? TO ERASE SD", "OK?でSD消去"},
    {"TAP OK? TO DELETE", "OK?で削除"}, {"DELETED", "削除しました"}, {"DELETE ONE FIRST", "先に1台削除して"},
    {"ADD A STATION FIRST", "先に号機を登録して"}, {"SET A NETWORK WITH SETUP", "設定でWi-Fiを登録して"},
    {"RESTORED: RESTARTING", "復元・再起動します"}, {"SETTINGS RESTORED FROM SD", "SDから設定を復元"},
    {"AC FAILED", "AC失敗"}, {"DC FAILED", "DC失敗"}, {"LED FAILED", "ライト失敗"}, {"LIGHT", "ライト"},
    {"LIGHT OFF", "ライト オフ"}, {"LIGHT COOL", "ライト 白"}, {"LIGHT WARM", "ライト 暖色"}, {"LIGHT SOS", "ライト SOS"},
    {"COOL", "白"}, {"WARM", "暖色"}, {"HOLD 5S: DC OFF", "5秒長押しでDCオフ"},
    {"KEEP HOLDING / LIFT TO CANCEL", "そのまま押す／離すと中止"}, {"REMAIN", "残り"}, {"TIME LEFT", "残り時間"},
    {"TO FULL", "満充電まで"}, {"IN NOW", "入力"}, {"OUT NOW", "出力"}, {"AVG IN", "平均入力"}, {"AVG OUT", "平均出力"},
    {"STANDBY POWER", "待機電力"}, {"STANDBY", "待機中"}, {"WORKING", "動作中"}, {"FAULT", "故障"},
    {"SOLAR", "ソーラー"}, {"CAR", "車"}, {"CAR BATT", "車のバッテリー"}, {"BATT PORT", "バッテリー端子"},
    {"SYSTEM", "システム"}, {"SILENT", "静音"}, {"OUTPUT", "出力"}, {"TYPE", "種類"}, {"OUT V", "出力電圧"},
    {"OUT A", "出力電流"}, {"NO BATTERY", "電池なし"}, {"NO STATION", "号機なし"}, {"CLOCK", "時計"},
    {"SPACE", "空き"}, {"LOG", "ログ"}, {"AUTO", "自動"}, {"READY", "準備OK"}, {"SENDING...", "送信中…"},
    {"READING...", "読み取り中…"}, {"MAIN", "本体"}, {"CHARGER", "充電器"}, {"NONE", "なし"},
    // prefixes (end in a space): the rest of the text is kept
    {"TO STATION ", "号機へ "}, {"BATT ", "電池 "}, {"PACK ", "パック "}, {"MAX ", "最大 "},
    // suffixes (start with a space): the number in front is kept
    {" FOUND", " 台"},
};
static String tr(const String &s) {
  if (uiLang != 0 || !s.length()) return s;
  for (auto &e : JA)
    if (s == e[0]) return e[1];
  for (auto &e : JA) {
    size_t n = strlen(e[0]);
    if (n && e[0][n - 1] == ' ' && s.startsWith(e[0])) return String(e[1]) + s.substring(n);
  }
  for (auto &e : JA) {
    size_t n = strlen(e[0]);
    if (n > 1 && e[0][0] == ' ' && s.endsWith(e[0])) return s.substring(0, s.length() - n) + e[1];
  }
  // "D+ON  BATT 30%" style: translate a known prefix after the first word gap
  int g = s.indexOf("  ");
  if (g > 0) return s.substring(0, g + 2) + tr(s.substring(g + 2));
  return s;
}
static void drawT(const String &s0, int x, int y) {
  String s = tr(s0);
  bool ascii = true;
  for (size_t i = 0; i < s.length() && ascii; i++) ascii = (unsigned char)s[i] < 0x80;
  if (ascii) {
    canvas.drawString(s, x, y);
    return;
  }
  const lgfx::IFont *was = canvas.getFont();
  int h = canvas.fontHeight();
  canvas.setFont(h <= 18 ? &fonts::lgfxJapanGothicP_16 : h <= 23 ? &fonts::lgfxJapanGothicP_20 : &fonts::lgfxJapanGothicP_24);
  canvas.drawString(s, x, y);
  canvas.setFont(was);
}
static void drawT(const char *s, int x, int y) { drawT(String(s), x, y); }
static int textWidthT(const String &s0) {  // width as drawT will draw it
  String s = tr(s0);
  bool ascii = true;
  for (size_t i = 0; i < s.length() && ascii; i++) ascii = (unsigned char)s[i] < 0x80;
  if (ascii) return canvas.textWidth(s);
  const lgfx::IFont *was = canvas.getFont();
  int h = canvas.fontHeight();
  canvas.setFont(h <= 18 ? &fonts::lgfxJapanGothicP_16 : h <= 23 ? &fonts::lgfxJapanGothicP_20 : &fonts::lgfxJapanGothicP_24);
  int w = canvas.textWidth(s);
  canvas.setFont(was);
  return w;
}

static bool screenOn = true;

// A VLW font kept in flash; M5GFX reads it through the wrapper.
struct SmoothFont {
  lgfx::PointerWrapper data;
  lgfx::VLWfont font;
  void load(const uint8_t *vlw) {
    data.set(vlw);
    font.loadFont(&data);
  }
};
static SmoothFont fSoc, fPct, fVal, fBtn, fHdr, fLbl, fClk, fName;

static uint16_t C_BG, C_CARD, C_LINE, C_TEXT, C_SUB, C_GREEN, C_AMBER, C_RED, C_BLUE, C_OFF, C_SKY, C_VIOLET;
// Screen colours, as on the Tab5: 0 standard, 1 bright text (daylight), 2 light (white background)
static int uiLook = 0;
static volatile int wxTemp10 = -9999;  // outside temperature, 0.1 C; -9999 = none yet (weather, below)
static volatile uint32_t wxAt = 0;     // millis of the last weather reading
static void applyLook() {
  auto c = [](int r, int g, int b) { return M5.Display.color565(r, g, b); };
  C_BG = c(16, 20, 24);
  C_CARD = c(30, 36, 44);
  C_LINE = c(48, 56, 66);
  C_TEXT = c(232, 237, 242);
  C_SUB = c(138, 150, 163);
  C_GREEN = c(60, 207, 122);
  C_SKY = c(90, 180, 255);
  C_VIOLET = c(185, 145, 255);
  C_AMBER = c(242, 179, 61);
  C_RED = c(239, 91, 91);
  C_BLUE = c(40, 100, 170);
  C_OFF = c(58, 66, 78);
  if (uiLook == 1) {  // brighter greys and borders
    C_TEXT = c(250, 252, 255);
    C_SUB = c(190, 200, 210);
    C_LINE = c(78, 88, 100);
    C_OFF = c(70, 80, 94);
  } else if (uiLook == 2) {  // white background, dark text
    C_BG = c(240, 243, 246);
    C_CARD = c(255, 255, 255);
    C_LINE = c(200, 206, 214);
    C_TEXT = c(22, 26, 30);
    C_SUB = c(88, 98, 110);
    C_OFF = c(206, 212, 220);
    C_GREEN = c(22, 150, 82);
    C_AMBER = c(205, 125, 0);
    C_RED = c(205, 45, 45);
    C_SKY = c(25, 110, 200);
    C_VIOLET = c(120, 80, 200);
  }
}

struct Rect {
  int x, y, w, h;
  bool hit(int px, int py) const { return px >= x && px < x + w && py >= y && py < y + h; }
};

// ---- layout: 320x240 landscape. AC column on the left, DC on the right ----
static const int SCR_W = 320, SCR_H = 240;
static const int COL_W = 151, COL_L = 6, COL_R = 163;
static const int SOC_BASE = 94;
static const int CARD_Y = 106, CARD_H = 60;
static const Rect R_AC = {COL_L, 172, COL_W, 64};  // about 19 x 8 mm on the glass
static const Rect R_DC = {COL_R, 172, COL_W, 64};
// Touch zones are larger than the drawn buttons: fingers often land on the
// very bottom edge (y 236-239) or in the gaps, and those presses must count.
static const Rect T_AC = {0, 166, 160, 90};
static const Rect T_DC = {160, 166, 160, 90};
// bottom row is AC + DC, or AC + DC + LIGHT when the station has a built-in light.
// renderStatus fills these each frame; the touch handler reads them.
static Rect curRAC = {COL_L, 172, COL_W, 64}, curRDC = {COL_R, 172, COL_W, 64}, curRLED = {0, 0, 0, 0};
static Rect curTAC = {0, 166, 160, 90}, curTDC = {160, 166, 160, 90}, curTLED = {0, 0, 0, 0};
static bool curHasLed = false, curHasPack = false;  // third button: LIGHT, or PACK (expansion batteries)
static const Rect R_HEAD = {0, 0, 200, 40};  // tap: next station, hold 2 s: station list
static const uint32_t HEAD_HOLD_MS = 2000;

// Station list: registered No.1-4 on the left, nearby (scrolls) on the right
static const Rect R_DONE = {246, 4, 68, 28};
static const Rect R_ADD = {164, 4, 76, 28};  // registered page: go to nearby
static const Rect R_WIFI = {98, 4, 60, 28};  // registered page: Wi-Fi page
static const Rect R_WIFI_SETUP = {6, 190, 98, 44}, R_WIFI_TAB5 = {111, 190, 98, 44}, R_WIFI_ONOFF = {216, 190, 98, 44};
// registered page: 4 full-width rows
static const int REG_X = 6, REG_W = 308, REG_TOP = 40, REG_ROW = 50;
static const int CAP_X = 164, CAP_W = 44, SET_X = 212, SET_W = 44, DEL_X = 260, DEL_W = 50;  // buttons in a row
// nearby page: full-width scrolling list
static const int LIST_X = 6, LIST_W = 300, LIST_TOP = 40, LIST_BOT = 240, LIST_ROW = 50;

// ---- touch (M5Unified) with the same tap / drag / release model as before ----
class TouchInput {
  bool down_ = false;
  int16_t x_ = 0, y_ = 0, startX_ = 0, startY_ = 0, maxMove_ = 0;
  bool tap_ = false, rel_ = false, relMoved_ = false;
  int16_t tapX_ = 0, tapY_ = 0, relX_ = 0, relY_ = 0;
  uint32_t downSince_ = 0;

 public:
  uint32_t rawSince_ = 0;  // raw contact start (touch sensitivity)
  void update() {  // call after M5.update()
    const auto &d = M5.Touch.getDetail();
    bool raw = d.isPressed();
    // touch sensitivity: a contact only counts once it has lasted TOUCH_HOLD_MS,
    // so a brushing finger or a cable lying on the glass for a moment is ignored
    int hold = TOUCH_HOLD_MS[touchHold];
    if (raw && !rawSince_) rawSince_ = millis() | 1;
    if (!raw) rawSince_ = 0;
    bool pressed = raw && (hold == 0 || down_ || millis() - rawSince_ >= (uint32_t)hold);
    if (pressed || (hold == 0 && d.wasClicked())) {
      x_ = constrain(d.x + touchDx, 0, 319);
      y_ = constrain(d.y + touchDy, 0, 239);
    }
    // A very short tap can start and end between two updates (e.g. while the
    // screen is being drawn): we only see it as "clicked". Count it as a tap
    // (not with a lower sensitivity: that is just what it is there to ignore).
    if (hold == 0 && !pressed && !down_ && d.wasClicked()) {
      tap_ = true;
      tapX_ = startX_ = x_;
      tapY_ = startY_ = y_;
      maxMove_ = 0;
      downSince_ = millis();
      rel_ = true;
      relMoved_ = false;
      relX_ = x_;
      relY_ = y_;
      return;
    }
    if (pressed && !down_) {
      tap_ = true;
      tapX_ = startX_ = x_;
      tapY_ = startY_ = y_;
      maxMove_ = 0;
      downSince_ = millis();
    }
    if (pressed) {
      int m = abs(x_ - startX_);
      if (abs(y_ - startY_) > m) m = abs(y_ - startY_);
      if (m > maxMove_) maxMove_ = m;
    }
    if (!pressed && down_) {
      rel_ = true;
      relMoved_ = maxMove_ > 10;
      relX_ = x_;
      relY_ = y_;
    }
    down_ = pressed;
  }
  void reset() {  // forget any half-seen touch
    down_ = tap_ = rel_ = relMoved_ = false;
    maxMove_ = 0;
  }
  bool isDown() const { return down_; }
  bool dragging() const { return down_ && maxMove_ > 10; }
  uint32_t heldMs() const { return down_ ? millis() - downSince_ : 0; }
  int16_t x() const { return x_; }
  int16_t y() const { return y_; }
  int16_t startX() const { return startX_; }
  int16_t startY() const { return startY_; }
  bool takeTap(int16_t &x, int16_t &y) {  // finger landed
    if (!tap_) return false;
    tap_ = false;
    x = tapX_;
    y = tapY_;
    return true;
  }
  bool takeRelease(int16_t &x, int16_t &y, bool &moved) {  // finger lifted
    if (!rel_) return false;
    rel_ = false;
    x = relX_;
    y = relY_;
    moved = relMoved_;
    return true;
  }
};
static TouchInput touch;

static void loadFonts() {
  fSoc.load(PF_SOC);
  fPct.load(PF_PCT);
  fVal.load(PF_VAL);
  fBtn.load(PF_BTN);
  fHdr.load(PF_HDR);
  fLbl.load(PF_LBL);
  fClk.load(PF_CLK);
  fName.load(PF_NAME);
}

// ---- CoreS3's own battery (AXP2101 via M5Unified) ----
static int boardBat = -1;
static bool boardCharging = false;
static uint32_t lastBatRead = 0;

static bool readBoardBattery() {
  if (lastBatRead && millis() - lastBatRead < 10000) return false;
  lastBatRead = millis();
  int b = M5.Power.getBatteryLevel();
  bool c = M5.Power.isCharging();
  bool changed = b != boardBat || c != boardCharging;
  boardBat = b;
  boardCharging = c;
  return changed;
}

// Small rounded badge with the registration number.
static void drawBadge(int x, int cy, int number, uint16_t bg, uint16_t fg) {
  canvas.fillRoundRect(x, cy - 11, 22, 22, 6, bg);
  canvas.setFont(&fHdr.font);
  canvas.setTextColor(fg);
  canvas.setTextDatum(textdatum_t::middle_center);
  drawT(String(number), x + 11, cy + 1);
}

// Main screen top row: "[n] MODEL >" on the left; status and the CoreS3 battery on the right.
static void drawMainHeader() {
  String title = S().model.length() ? S().model : activeSlot >= 0 ? deviceLabel(slots[activeSlot]) : String("BLUETTI");
  int tx = 10;
  if (activeSlot >= 0) {
    drawBadge(8, 16, activeSlot + 1, C_BLUE, C_TEXT);
    tx = 36;
  }
  canvas.setFont(&fHdr.font);
  canvas.setTextColor(C_TEXT);
  canvas.setTextDatum(textdatum_t::middle_left);
  drawT(title, tx, 16);
  if (registeredCount() >= 2) {
    canvas.setTextColor(C_SUB);
    drawT(">", tx + textWidthT(title) + 6, 16);
  }

  // CoreS3 battery: outline + fill + percent (green while charging)
  int bx = 262;
  if (boardBat >= 0) {
    uint16_t bc = boardCharging ? C_GREEN : boardBat <= 15 ? C_RED : C_SUB;
    canvas.drawRoundRect(bx, 10, 20, 13, 2, bc);
    canvas.fillRect(bx + 20, 13, 2, 6, bc);
    canvas.fillRect(bx + 2, 12, max(1, 16 * boardBat / 100), 9, bc);
    canvas.setFont(&fLbl.font);
    canvas.setTextColor(bc);
    canvas.setTextDatum(textdatum_t::middle_left);
    drawT(String(boardBat) + "%", bx + 26, 16);
  }

  bool live = strcmp(connText(), "CONNECTED") == 0;
  String msg = connText();
  uint16_t col = live ? C_GREEN : C_AMBER;
  if (flash && millis() < flashUntil) {
    msg = flash;
    col = C_RED;
  } else if (live) {  // connected: the green dot says it; only the battery temperature (saves room)
    msg = S().packTemp > -100 ? String(S().packTemp) + "C" : String("");
  }
  canvas.setFont(&fLbl.font);
  canvas.setTextColor(col);
  canvas.setTextDatum(textdatum_t::middle_right);
  drawT(msg, 250, 16);
  int dotX = 250 - textWidthT(msg) - 8;
  if (wxTemp10 > -9999 && millis() - wxAt < 60 * 60000UL) {  // outside temperature (weather), left of the dots
    canvas.setTextColor(C_SUB);
    String ot = (uiLang == 0 ? "外" : "OUT ") + String(wxTemp10 / 10.0f, 0) + "C";
    int wxX = dotX - ((wifiOn || wifiSetup) ? 30 : 10);
    drawT(ot, wxX, 16);
  }
  canvas.fillCircle(dotX, 16, 3, col);  // Bluetooth link

  // Wi-Fi fan to the left of the Bluetooth dot: green = connected,
  // amber = connecting, blue = setup access point. Hidden when Wi-Fi is off.
  if (wifiOn || wifiSetup) {
    uint16_t wc = wifiConnected() ? C_GREEN : (wifiSetup || wifiResting) ? C_BLUE : C_AMBER;
    int wx = dotX - 16, wy = 21;  // the fan's point
    canvas.fillCircle(wx, wy - 1, 1, wc);
    canvas.fillArc(wx, wy, 5, 4, 225, 315, wc);
    canvas.fillArc(wx, wy, 9, 8, 225, 315, wc);
  }
}

// One column card: input watts on top, output watts below.
static void drawPowerCard(int x, int inW, int outW) {
  canvas.fillRoundRect(x, CARD_Y, COL_W, CARD_H, 10, C_CARD);
  canvas.drawFastHLine(x + 10, CARD_Y + CARD_H / 2, COL_W - 20, C_LINE);
  const char *labels[2] = {"IN", "OUT"};
  int vals[2] = {inW, outW};
  for (int i = 0; i < 2; i++) {
    int cy = CARD_Y + 15 + i * 30;
    canvas.setFont(&fLbl.font);
    canvas.setTextColor(C_SUB);
    canvas.setTextDatum(textdatum_t::middle_left);
    drawT(labels[i], x + 10, cy);
    canvas.setFont(&fVal.font);
    canvas.setTextColor(vals[i] > 0 ? C_TEXT : C_SUB);
    canvas.setTextDatum(textdatum_t::middle_right);
    String v = vals[i] < 0 ? String("-") : String(vals[i]) + "W";
    drawT(v, x + COL_W - 10, cy + 1);
  }
}

static void drawSwitch(const Rect &r, const char *name, int on, bool busy) {
  uint16_t bg = on == 1 ? C_GREEN : C_OFF;
  canvas.fillRoundRect(r.x, r.y, r.w, r.h, 14, bg);
  if (busy) canvas.drawRoundRect(r.x, r.y, r.w, r.h, 14, C_TEXT);
  uint16_t fg = on == 1 ? C_BG : C_TEXT;
  canvas.setTextColor(fg);
  // two lines, like the light button: the Japanese "オン" / "オフ" is too wide beside the name
  canvas.setTextDatum(textdatum_t::middle_center);
  canvas.setFont(&fBtn.font);
  drawT(name, r.x + r.w / 2, r.y + 22);
  const char *st = busy ? "..." : on == 1 ? "ON" : on == 0 ? "OFF" : "-";
  canvas.setFont(&fLbl.font);
  drawT(st, r.x + r.w / 2, r.y + r.h - 16);
}

// built-in light button (shown only for stations that have one)
static void drawLight(const Rect &r, int mode, bool busy) {
  uint16_t bg = mode == 1 ? C_SKY : mode == 2 ? C_AMBER : mode == 3 ? C_RED : C_OFF;
  canvas.fillRoundRect(r.x, r.y, r.w, r.h, 14, bg);
  if (busy) canvas.drawRoundRect(r.x, r.y, r.w, r.h, 14, C_TEXT);
  uint16_t fg = mode >= 1 ? C_BG : C_TEXT;
  canvas.setTextColor(fg);
  canvas.setTextDatum(textdatum_t::middle_center);
  canvas.setFont(&fBtn.font);
  drawT("LIGHT", r.x + r.w / 2, r.y + 22);
  canvas.setFont(&fLbl.font);
  const char *nm = mode == 1 ? "COOL" : mode == 2 ? "WARM" : mode == 3 ? "SOS" : "OFF";
  drawT(nm, r.x + r.w / 2, r.y + r.h - 16);
}

// ---- DC off needs a 5 s hold on the DC button ----
static const uint32_t DC_OFF_HOLD_MS = 5000;
static volatile bool dcHolding = false;
static volatile uint32_t dcHoldStart = 0;

static uint32_t dcHoldLeft() {
  if (!dcHolding) return 0;
  uint32_t el = millis() - dcHoldStart;
  return el >= DC_OFF_HOLD_MS ? 1 : DC_OFF_HOLD_MS - el;
}

// Energy panel right of the charge. A tap cycles 1H -> TOTAL -> REMAIN (remembered).
enum EnergyMode : uint8_t { EM_HOUR, EM_TOTAL, EM_REMAIN, EM_TIME, EM_CLOCK, EM_BATT, EM_COUNT };
static uint8_t energyMode = EM_HOUR;

static void saveEnergyMode() {
  Preferences p;
  p.begin("ui", false);
  p.putUChar("emode", energyMode);
  p.end();
  sdSettingsDirty = true;
}
static void loadEnergyMode() {
  Preferences p;
  p.begin("ui", true);
  energyMode = p.getUChar("emode", EM_HOUR);
  p.end();
  if (energyMode >= EM_COUNT) energyMode = EM_HOUR;
}
static const Rect T_ENERGY = {0, 42, 320, 62};  // the whole charge row

static void fmtWh(float wh, String &num, const char *&unit) {
  char b[12];
  if (wh < 9999.5f) {
    snprintf(b, sizeof b, "%d", (int)(wh + 0.5f));
    unit = "Wh";
  } else {
    snprintf(b, sizeof b, wh < 99950.0f ? "%.1f" : "%.0f", wh / 1000.0f);
    unit = "kWh";
  }
  num = b;
}

static bool clockValid();
static String clockText(const char *fmt = "%Y-%m-%d %H:%M");

// How long the station lasts at the pace of the last hour (or, while it is
// charging faster than it is used, how long until full).
// Returns false while there is not enough to go on.
struct TimeLeft {
  bool ok = false, charging = false, idle = false;
  bool station = false;  // taken from the station's own estimate (registers 103-105)
  float hours = 0;   // to empty, or to full while charging
  float netW = 0;    // average out - in over the last hour (W)
};
static TimeLeft timeLeft(int i) {
  TimeLeft t;
  if (i < 0 || i >= MAX_SLOTS) return t;
  Link &L = links[i];
  if (!L.status.valid) return t;
  // First choice: the station's own estimate. Register 103 says whether it is
  // charging (1), discharging (2) or idle (0); 104 is minutes to full and
  // 105 minutes to empty. They follow the load within a minute and need no
  // rated capacity. (Checked on AORA300 / AORA10: 800 W charge -> 84 min,
  // 316 W load -> 342 min, 63 W -> ~1750 min, idle -> ~25000 min.)
  const Status &st = L.status;
  int stMin = st.chgState == 1 ? st.minFull : st.minEmpty;
  if (st.chgState >= 0 && st.chgState <= 2 && stMin > 0 && stMin < 65535) {
    t.ok = t.station = true;
    t.charging = st.chgState == 1;
    t.idle = st.chgState == 0;
    t.hours = stMin / 60.0f;
    t.netW = (float)(max(0, st.acOut) + max(0, st.dcOut) - max(0, st.acIn) - max(0, st.dcIn));
    return t;
  }
  // Otherwise our own figure from the last hour's average.
  uint32_t now = millis();
  int mins = L.energy.hourMins(now);
  if (mins < 5) return t;  // just connected: wait for 5 minutes of data
  uint32_t cap = capWh[i];
  float rem = -1;
  if (cap > 0 && L.energy.remValid) rem = L.energy.remWh;
  else if (cap > 0 && L.status.soc >= 0) rem = L.status.soc * cap / 100.0f;
  if (rem < 0) return t;
  rem = constrain(rem, 0.0f, (float)cap);
  t.netW = (L.energy.hourOut(now) - L.energy.hourIn(now)) * 60.0f / mins;
  t.ok = true;
  if (t.netW > 1.0f) {
    t.hours = rem / t.netW;
  } else if (t.netW < -1.0f) {
    t.charging = true;
    t.hours = (cap - rem) / -t.netW;
  } else {
    t.idle = true;
  }
  return t;
}
static String hmText(float h) {  // 6.33 -> "6:20", 41.5 -> "1d 17" (days and hours, unit h)
  if (h >= 24) {
    int hh = (int)(h + 0.5f);
    if (hh >= 100 * 24) return ">99d";
    return String(hh / 24) + "d " + String(hh % 24);
  }
  int m = (int)(h * 60 + 0.5f);
  char b[12];
  snprintf(b, sizeof b, "%d:%02d", m / 60, m % 60);
  return b;
}
static String hmSpeech(float h) {  // 6.33 -> "6 時間 20 分", 41.5 -> "1 日 18 時間"
  if (h >= 24) {
    int hh = (int)(h + 0.5f);
    if (hh >= 100 * 24) return "100 日以上";
    return String(hh / 24) + " 日" + (hh % 24 ? " " + String(hh % 24) + " 時間" : String(""));
  }
  int m = (int)(h * 60 + 0.5f);
  if (m < 60) return String(m) + " 分";
  return String(m / 60) + " 時間" + (m % 60 ? " " + String(m % 60) + " 分" : String(""));
}

// Test: every minute, print the station's own time estimates (registers
// 104 / 105) next to ours, to see how they behave under different loads.
static void timeDiagLoop() {
  static uint32_t last = 0;
  if (millis() - last < 300000) return;  // every 5 minutes
  last = millis();
  for (int i = 0; i < MAX_SLOTS; i++) {
    Lock l;
    Link &L = links[i];
    if (!L.status.valid) continue;
    const Status &st = L.status;
    TimeLeft t = timeLeft(i);
    int w = max(0, st.acOut) + max(0, st.dcOut) - max(0, st.acIn) - max(0, st.dcIn);
    Serial.printf("[time No.%d] station: state %d, full %d min, empty %d min | %.2f V, %.1f A, %d%%, net %d W | ours: %s %s\n",
                  i + 1, st.chgState, st.minFull, st.minEmpty, st.packV100 / 100.0f, st.packI / 10.0f, st.soc, w,
                  !t.ok ? "--" : t.idle ? "idle" : t.charging ? "to full" : "left",
                  t.ok && !t.idle ? (hmText(t.hours) + " (" + String((int)(t.hours * 60 + 0.5f)) + " min)").c_str() : "");
  }
}

static void drawEnergy(int x) {
  const int Y = 38, H = 62, R = 314;
  Link *L = A();
  uint32_t now = millis();
  uint16_t frame = energyMode == EM_TOTAL ? C_AMBER : energyMode == EM_REMAIN ? C_GREEN : energyMode == EM_TIME ? C_SKY : energyMode == EM_BATT ? C_VIOLET : 0;
  uint16_t lblCol = frame ? frame : C_SUB;
  canvas.fillRoundRect(x, Y, R - x, H, 10, C_CARD);
  if (energyMode == EM_CLOCK) {  // just the time, as large as fits
    String t = clockValid() ? clockText("%H:%M") : String("--:--");
    canvas.setTextColor(clockValid() ? C_TEXT : C_SUB);
    canvas.setTextDatum(textdatum_t::baseline_center);
    canvas.setFont(&fClk.font);  // 52 px: digits are 46 px tall, centred in the 62 px panel
    if (textWidthT(t) > R - x - 12) canvas.setFont(&fBtn.font);
    drawT(t, (x + R) / 2, Y + (H + 46) / 2);
    return;
  }
  if (frame) {
    canvas.drawRoundRect(x, Y, R - x, H, 10, frame);
    canvas.drawRoundRect(x + 1, Y + 1, R - x - 2, H - 2, 9, frame);
  }
  canvas.drawFastHLine(x + 8, Y + H / 2, R - x - 16, C_LINE);

  const char *label[2];
  String num[2] = {"--", "--"};
  const char *unit[2] = {"Wh", "Wh"};
  bool bright[2] = {false, false};
  if (energyMode == EM_BATT) {
    // the battery itself (registers 100 / 101): voltage, and V x A = watts
    // going into or out of the cells (the difference to IN / OUT is the
    // inverter's loss)
    label[0] = "BATT";
    unit[0] = "V";
    unit[1] = "W";
    const Status *st = L ? &L->status : nullptr;
    bool chg = st && st->chgState == 1;
    label[1] = chg ? "CELL IN" : "CELL OUT";
    if (st && st->valid && st->packV100 >= 0 && st->packI >= 0) {
      float v = st->packV100 / 100.0f, a = st->packI / 10.0f;
      char b[16];
      snprintf(b, sizeof b, "%.2f", v);
      num[0] = b;
      num[1] = String((int)(v * a + 0.5f));
      bright[0] = true;
      bright[1] = st->chgState != 0;
    }
  } else if (energyMode == EM_TIME) {
    // time left at the pace of the last hour; average net W below
    TimeLeft t = timeLeft(activeSlot);
    uint32_t cap = activeSlot >= 0 ? capWh[activeSlot] : 0;
    label[0] = !t.ok && cap == 0 ? "SET CAP" : t.charging ? "TO FULL" : "TIME LEFT";
    label[1] = t.station ? (t.charging ? "IN NOW" : "OUT NOW") : t.charging ? "AVG IN" : "AVG OUT";
    unit[0] = "h";
    unit[1] = "W";
    if (t.ok) {
      num[0] = t.idle && !t.station ? String("--") : hmText(t.hours);
      if (num[0].endsWith("d")) unit[0] = "";  // ">99d" needs no unit
      num[1] = String((int)(fabsf(t.netW) + 0.5f));
      bright[0] = !t.idle;
      bright[1] = true;
    }
  } else if (energyMode == EM_REMAIN) {
    // remaining energy and the % worked out from it (finer than the station's %)
    uint32_t cap = activeSlot >= 0 ? capWh[activeSlot] : 0;
    bool est = L && L->energy.remEst;
    label[0] = cap == 0 ? "SET CAP" : est ? "REMAIN ~" : "REMAIN";
    label[1] = "CALC";
    unit[1] = "%";
    if (L && cap > 0 && L->energy.remValid) {
      float r = L->energy.remWh;
      fmtWh(r, num[0], unit[0]);
      char b[12];
      snprintf(b, sizeof b, "%.1f", r * 100.0f / cap);
      num[1] = b;
      bright[0] = bright[1] = true;
    }
  } else {
    bool total = energyMode == EM_TOTAL;
    label[0] = total ? "TOTAL IN" : "1H IN";
    label[1] = total ? "TOTAL OUT" : "1H OUT";
    bool have = L && S().valid && (total || L->energy.lastAt);
    for (int i = 0; i < 2; i++) {
      if (!have) continue;
      const Energy &E = L->energy;
      float v = total ? (i == 0 ? E.inWh : E.outWh) : (i == 0 ? E.hourIn(now) : E.hourOut(now));
      fmtWh(v, num[i], unit[i]);
      bright[i] = v >= 0.5f;
    }
  }
  for (int i = 0; i < 2; i++) {
    int cy = Y + 16 + i * 30;
    canvas.setFont(&fLbl.font);
    canvas.setTextDatum(textdatum_t::middle_left);
    canvas.setTextColor(lblCol);
    drawT(label[i], x + 9, cy);
    canvas.setTextDatum(textdatum_t::middle_right);
    canvas.setTextColor(C_SUB);
    drawT(unit[i], R - 9, cy + 3);
    int uw = textWidthT(unit[i]);
    canvas.setFont(&fBtn.font);
    canvas.setTextColor(bright[i] ? C_TEXT : C_SUB);
    drawT(num[i], R - 9 - uw - 4, cy + 1);
  }
}

// two label / value lines in one card (charger screens)
static void drawInfoCard(int x, const char *l1, const String &v1, const char *l2, const String &v2) {
  canvas.fillRoundRect(x, CARD_Y, COL_W, CARD_H, 10, C_CARD);
  canvas.drawFastHLine(x + 10, CARD_Y + CARD_H / 2, COL_W - 20, C_LINE);
  const char *ls[2] = {l1, l2};
  const String *vs[2] = {&v1, &v2};
  for (int i = 0; i < 2; i++) {
    int cy = CARD_Y + 15 + i * 30;
    canvas.setFont(&fLbl.font);
    canvas.setTextColor(C_SUB);
    canvas.setTextDatum(textdatum_t::middle_left);
    drawT(ls[i], x + 10, cy);
    canvas.setFont(&fVal.font);
    canvas.setTextColor(C_TEXT);
    canvas.setTextDatum(textdatum_t::middle_right);
    drawT(*vs[i], x + COL_W - 10, cy + 1);
  }
}
static String dv(int v) { return String(v / 10) + "." + String(abs(v) % 10) + "V"; }   // 0.1 V units
static String sw(int w) { return (w > 0 ? "+" : "") + String(w) + "W"; }

// BLUETTI Charger 1 / 2: the power to the station large, the sources in two
// cards, POWER / SILENT where AC / DC are on a power station.
static void renderCharger() {
  const Status &v = S();
  canvas.setFont(&fSoc.font);
  String big = String(v.cgOutW > 0 ? v.cgOutW : 0);
  int bw = textWidthT(big);
  canvas.setTextColor(v.cgOutW > 5 ? C_TEXT : C_SUB);
  canvas.setTextDatum(textdatum_t::baseline_left);
  drawT(big, 10, SOC_BASE);
  canvas.setFont(&fPct.font);
  drawT("W", 10 + bw + 4, SOC_BASE);
  canvas.setFont(&fLbl.font);
  canvas.setTextColor(C_SUB);
  canvas.setTextDatum(textdatum_t::top_right);
  drawT(String(v.cgKind == 2 ? "PPS " : "TO STATION ") + dv(v.cgOutDV), 312, 46);
  canvas.setFont(&fHdr.font);
  canvas.setTextColor(C_TEXT);
  if (v.cgKind == 2) {
    // as on the Tab5: the % is the BLUETTI battery's, the output is the PPS (CHG port);
    // the car side as volts (the D+ / alternator level) with D+ ON / OFF
    String top = v.soc >= 0 ? "BATT " + String(v.soc) + "%" : String("NO BATTERY");
    if (v.cgDplus >= 0) top = String(v.cgDplus ? "D+ON  " : "D+OFF  ") + top;
    canvas.setTextColor(v.cgDplus == 1 ? C_GREEN : C_TEXT);
    drawT(top, 312, 66);
    drawInfoCard(COL_L, "SOLAR", String(v.cgSolarW) + "W", "CAR", dv(v.cgAltDV));
    drawInfoCard(COL_R, "CAR", String(abs(v.cgAltW)) + "W", "BATT PORT", sw(v.cgBatW));
  } else {
    bool fault = v.cgFault != 0, work = v.cgState & 1;
    canvas.setTextColor(fault ? C_RED : (work || v.cgOutW > 5) ? C_GREEN : C_SUB);
    drawT(fault ? "FAULT" : (work || v.cgOutW > 5) ? "WORKING" : "STANDBY", 312, 66);
    // as on the Tab5: car battery volts, output volts and amps (no totals)
    String bt = v.cgBatType == 1 ? " 12V" : v.cgBatType == 2 ? " 24V" : "";
    drawInfoCard(COL_L, "CAR BATT", dv(v.cgCarDV), "TYPE", bt.length() ? bt.substring(1) : String("-"));
    drawInfoCard(COL_R, "OUT V", dv(v.cgOutDV), "OUT A", String(v.cgR512 / 10) + "." + String(abs(v.cgR512) % 10) + "A");
  }
  curHasLed = curHasPack = false;
  curRAC = R_AC;
  curRDC = R_DC;
  curTAC = T_AC;
  curTDC = T_DC;
  curRLED = curTLED = {0, 0, 0, 0};
  drawSwitch(curRAC, v.cgKind == 1 ? "OUTPUT" : "SYSTEM", v.acOn, A() && A()->busyAC);
  drawSwitch(curRDC, "SILENT", v.dcOn, A() && A()->busyDC);
}

static void renderStatus() {
  drawMainHeader();
  if (S().cgKind) {
    renderCharger();
    return;
  }

  // charge: big number on the left, bar to its right
  bool have = S().soc >= 0;
  int soc = constrain(S().soc, 0, 100);
  String s = have ? String(soc) : String("--");
  canvas.setFont(&fSoc.font);
  int sw = textWidthT(s);
  canvas.setTextColor(have ? C_TEXT : C_SUB);
  canvas.setTextDatum(textdatum_t::baseline_left);
  drawT(s, 10, SOC_BASE);
  canvas.setFont(&fPct.font);
  drawT("%", 10 + sw + 4, SOC_BASE);
  drawEnergy(10 + sw + 4 + textWidthT("%") + 10);

  // While DC is being held off, the finger covers the DC button: show the
  // countdown large across the top instead, over the charge display.
  uint32_t left = dcHoldLeft();
  if (left > 0) {
    const int PX = 6, PY = 32, PW = 308, PH = 70;
    canvas.fillRoundRect(PX, PY, PW, PH, 12, C_CARD);
    canvas.drawRoundRect(PX, PY, PW, PH, 12, C_RED);
    canvas.drawRoundRect(PX + 1, PY + 1, PW - 2, PH - 2, 11, C_RED);
    canvas.setFont(&fSoc.font);
    canvas.setTextColor(C_RED);
    canvas.setTextDatum(textdatum_t::baseline_center);
    drawT(String((left + 999) / 1000), PX + 44, PY + 62);
    canvas.setTextDatum(textdatum_t::middle_left);
    canvas.setFont(&fBtn.font);
    canvas.setTextColor(C_TEXT);
    drawT("DC OFF", PX + 92, PY + 22);
    canvas.setFont(&fLbl.font);
    canvas.setTextColor(C_SUB);
    drawT("KEEP HOLDING / LIFT TO CANCEL", PX + 92, PY + 44);
    int full = PW - 92 - 14;
    int done = full - (int)((uint64_t)full * left / DC_OFF_HOLD_MS);
    canvas.fillRoundRect(PX + 92, PY + 56, full, 7, 3, C_LINE);
    if (done > 0) canvas.fillRoundRect(PX + 92, PY + 56, done, 7, 3, C_RED);
  }

  drawPowerCard(COL_L, S().acIn, S().acOut);
  drawPowerCard(COL_R, S().dcIn, S().dcOut);
  curHasLed = S().hasLed;
  curHasPack = !curHasLed && S().packCount > 1;
  if (curHasLed || curHasPack) {  // make room for a third button
    curRAC = {COL_L, 172, 100, 64};
    curRDC = {110, 172, 100, 64};
    curRLED = {214, 172, 100, 64};
    curTAC = {0, 166, 106, 90};
    curTDC = {106, 166, 106, 90};
    curTLED = {212, 166, 108, 90};
  } else {
    curRAC = R_AC;
    curRDC = R_DC;
    curRLED = {0, 0, 0, 0};
    curTAC = T_AC;
    curTDC = T_DC;
    curTLED = {0, 0, 0, 0};
  }
  drawSwitch(curRAC, "AC", S().acOn, A() && A()->busyAC);
  drawSwitch(curRDC, "DC", S().dcOn, A() && A()->busyDC);
  if (curHasLed) drawLight(curRLED, S().ledMode, A() && A()->busyLed);
  if (curHasPack) {  // expansion batteries: which pack the % below belongs to; tap = next pack
    const Rect &r = curRLED;
    canvas.fillRoundRect(r.x, r.y, r.w, r.h, 14, C_OFF);
    canvas.setTextColor(C_TEXT);
    canvas.setTextDatum(textdatum_t::middle_center);
    canvas.setFont(&fBtn.font);
    drawT("PACK " + String(S().packCur > 0 ? S().packCur : 1) + "/" + String(S().packCount), r.x + r.w / 2,
                      r.y + 22);
    canvas.setFont(&fLbl.font);
    drawT(S().expSoc >= 0 ? String(S().expSoc) + "%" : String(S().packCur == 1 ? "MAIN" : "--"),
                      r.x + r.w / 2, r.y + r.h - 16);
  }
}

// ---- station list ----
static int listScroll = 0;   // pixels scrolled in the nearby list
static int delConfirm = -1;  // slot waiting for a second tap on its delete button
static uint32_t delConfirmUntil = 0;

static int listMaxScroll() {
  int h = (int)found.size() * LIST_ROW - (LIST_BOT - LIST_TOP);
  return h > 0 ? h : 0;
}

static void drawListHeader(const char *title, const char *sub) {
  canvas.setFont(&fHdr.font);
  canvas.setTextColor(C_TEXT);
  canvas.setTextDatum(textdatum_t::middle_left);
  drawT(title, 10, 18);
  if (sub) {
    int w = textWidthT(title);
    canvas.setFont(&fLbl.font);
    canvas.setTextColor(C_SUB);
    drawT(sub, 10 + w + 8, 19);
  }
}

static void drawHeaderButton(const Rect &r, const char *t, uint16_t bg, uint16_t fg) {
  canvas.setFont(&fHdr.font);
  canvas.fillRoundRect(r.x, r.y, r.w, r.h, 8, bg);
  canvas.setTextColor(fg);
  canvas.setTextDatum(textdatum_t::middle_center);
  drawT(t, r.x + r.w / 2, r.y + r.h / 2 + 1);
}

static void drawListFlash() {  // feedback ("ADDED AS No.2" etc.) over the title
  if (!(flash && millis() < flashUntil)) return;
  canvas.setFont(&fLbl.font);
  int w = textWidthT(flash) + 16;
  canvas.fillRoundRect(6, 4, w, 28, 8, C_CARD);
  canvas.setTextColor(C_AMBER);
  canvas.setTextDatum(textdatum_t::middle_left);
  drawT(flash, 14, 19);
}

static int regMaxScroll() {
  int h = (regRows() + 1) * REG_ROW - (LIST_BOT - REG_TOP);  // +1: the MAX row
  return h > 0 ? h : 0;
}
static const int MAXROW_MINUS_X = 188, MAXROW_PLUS_X = 252, MAXROW_BTN_W = 56;
static bool regDiag = false;  // tap "MAX n" to swap the rows' buttons for connection counts

// Registered stations (drag to scroll): tap = show on the main screen,
// CAP = rated capacity, W = standby watts, DEL = delete. Last row: MAX (- / +).
static void renderRegistered() {
  // how many are connected, and the free memory (a full house needs some)
  int live = 0;
  for (int i = 0; i < MAX_SLOTS; i++) live += slots[i].valid() && links[i].st == Link::Live;
  drawListHeader("REGISTERED", nullptr);
  drawHeaderButton(R_WIFI, "WIFI", wifiOn && wifiConnected() ? C_GREEN : C_OFF, wifiOn && wifiConnected() ? C_BG : C_TEXT);
  drawHeaderButton(R_ADD, "+ ADD", registeredCount() < slotLimit ? C_BLUE : C_OFF, C_TEXT);
  drawHeaderButton(R_DONE, "DONE", registeredCount() ? C_GREEN : C_OFF, registeredCount() ? C_BG : C_SUB);
  drawListFlash();
  listScroll = constrain(listScroll, 0, regMaxScroll());
  canvas.setClipRect(0, REG_TOP, 320, LIST_BOT - REG_TOP);
  int rows = regRows();
  {  // MAX row: how many may be registered (and connected) at once
    int y = REG_TOP + rows * REG_ROW - listScroll, h = REG_ROW - 5, cy = y + h / 2;
    canvas.fillRoundRect(REG_X, y, REG_W, h, 8, C_CARD);
    canvas.setFont(&fHdr.font);
    canvas.setTextColor(C_TEXT);
    canvas.setTextDatum(textdatum_t::middle_left);
    drawT("MAX " + String(slotLimit), REG_X + 10, y + 14);
    char inf[48];  // connected now, and the free memory (a full house needs some)
    static int mostLive = 0;
    if (live > mostLive) mostLive = live;
    snprintf(inf, sizeof(inf), "%d ON (most %d)  %uk/%uk", live, mostLive, (unsigned)(ESP.getFreeHeap() / 1024),
             (unsigned)(ESP.getMinFreeHeap() / 1024));
    canvas.setFont(&fLbl.font);
    canvas.setTextColor(C_SUB);
    drawT(inf, REG_X + 10, y + 33);
    canvas.setTextColor(C_TEXT);
    canvas.fillRoundRect(MAXROW_MINUS_X, y + 6, MAXROW_BTN_W, h - 12, 6, slotLimit > max(1, registeredCount()) ? C_OFF : C_LINE);
    canvas.fillRoundRect(MAXROW_PLUS_X, y + 6, MAXROW_BTN_W, h - 12, 6, slotLimit < MAX_SLOTS ? C_OFF : C_LINE);
    canvas.setTextDatum(textdatum_t::middle_center);
    drawT("-", MAXROW_MINUS_X + MAXROW_BTN_W / 2, cy + 1);
    drawT("+", MAXROW_PLUS_X + MAXROW_BTN_W / 2, cy + 1);
  }
  for (int i = 0; i < rows; i++) {
    int y = REG_TOP + i * REG_ROW - listScroll, h = REG_ROW - 5, cy = y + h / 2;
    if (y + REG_ROW < REG_TOP || y > LIST_BOT) continue;
    bool used = slots[i].valid(), act = i == activeSlot;
    canvas.fillRoundRect(REG_X, y, REG_W, h, 8, act ? C_BLUE : C_CARD);
    drawBadge(REG_X + 8, cy, i + 1, used ? (act ? C_TEXT : C_BLUE) : C_LINE, used ? (act ? C_BLUE : C_TEXT) : C_SUB);
    canvas.setTextDatum(textdatum_t::middle_left);
    if (!used) {
      canvas.setFont(&fLbl.font);
      canvas.setTextColor(C_SUB);
      drawT("EMPTY  (tap to add)", REG_X + 40, cy + 1);
      continue;
    }
    canvas.setFont(&fHdr.font);
    canvas.setTextColor(C_TEXT);
    String name = deviceLabel(slots[i]);
    drawT(name, REG_X + 40, y + 14);
    int nameEnd = REG_X + 40 + textWidthT(name);
    canvas.setFont(&fLbl.font);
    canvas.setTextColor(act ? C_TEXT : C_SUB);
    if (nameEnd + 8 + textWidthT("00:00") < CAP_X - 4)
      drawT(slots[i].addr.substring(12), nameEnd + 8, y + 15);  // end of the address
    // connection dot, rated capacity and standby watts underneath
    uint16_t dot = links[i].st == Link::Live ? C_GREEN : links[i].st == Link::Handshake ? C_AMBER : C_LINE;
    canvas.fillCircle(REG_X + 44, y + 33, 4, dot);
    String sub = (capWh[i] ? String(capWh[i]) + "Wh" : String("CAP --")) + "  " + String((int)sbAC[i]) + "/" +
                 String((int)sbDC[i]) + "W";
    {  // why it keeps dropping: c connects, r reads failed, h key timeouts, l lost (code), f connect fails (code)
      const Link &K = links[i];
      char dg[64];
      snprintf(dg, sizeof(dg), "c%u r%u k%u h%u l%u:%d f%u:%d", K.nConn, K.nRead, K.nKey, K.nHs, K.nLost, K.lastLost,
               K.nFail, K.lastFail);
      if (regDiag) sub = dg;
      else if (K.st != Link::Live || strcmp(K.conn, "CONNECTED") != 0) sub = String(K.conn);
    }
    drawT(sub, REG_X + 52, y + 33);
    if (regDiag) {  // state where the buttons were
      canvas.setTextDatum(textdatum_t::middle_right);
      drawT(links[i].st == Link::Live ? "ON" : links[i].conn, REG_X + REG_W - 8, y + 14);
      continue;
    }
    // buttons
    bool armed = delConfirm == i && millis() < delConfirmUntil;
    canvas.fillRoundRect(SET_X, y + 6, SET_W, h - 12, 6, C_OFF);
    canvas.fillRoundRect(DEL_X, y + 6, DEL_W, h - 12, 6, armed ? C_RED : C_OFF);
    canvas.setTextColor(C_TEXT);
    canvas.setTextDatum(textdatum_t::middle_center);
    drawT("W", SET_X + SET_W / 2, cy + 1);
    drawT(armed ? "OK?" : "DEL", DEL_X + DEL_W / 2, cy + 1);
  }
  canvas.clearClipRect();
  int maxS = regMaxScroll();
  if (maxS > 0) {  // scroll indicator
    int track = LIST_BOT - REG_TOP - 4;
    int thumb = max(16, track * (LIST_BOT - REG_TOP) / ((rows + 1) * REG_ROW));
    int ty = REG_TOP + 2 + (track - thumb) * listScroll / maxS;
    canvas.fillRoundRect(REG_X + REG_W + 2, ty, 4, thumb, 2, C_SUB);
  }
}

// Nearby stations: no limit, drag to scroll, tap = register
static void renderNearby() {
  String sub = String((int)found.size()) + " FOUND";
  drawListHeader("NEARBY", sub.c_str());
  drawHeaderButton(R_DONE, "BACK", C_OFF, C_TEXT);
  drawListFlash();
  listScroll = constrain(listScroll, 0, listMaxScroll());
  canvas.setClipRect(0, LIST_TOP, 320, LIST_BOT - LIST_TOP);
  if (found.empty()) {
    canvas.setFont(&fHdr.font);
    canvas.setTextColor(C_SUB);
    canvas.setTextDatum(textdatum_t::middle_center);
    drawT("Searching...", 160, (LIST_TOP + LIST_BOT) / 2);
  }
  for (int i = 0; i < (int)found.size(); i++) {
    int y = LIST_TOP + i * LIST_ROW - listScroll, h = LIST_ROW - 5;
    if (y + LIST_ROW < LIST_TOP || y > LIST_BOT) continue;
    int reg = slotOf(found[i].addr);
    canvas.fillRoundRect(LIST_X, y, LIST_W, h, 8, C_CARD);
    canvas.setFont(&fHdr.font);
    canvas.setTextColor(C_TEXT);
    canvas.setTextDatum(textdatum_t::middle_left);
    drawT(deviceLabel(found[i]), LIST_X + 10, y + 14);
    canvas.setFont(&fLbl.font);
    canvas.setTextColor(C_SUB);
    String info = found[i].addr + "   " + String((int)found[i].rssi) + " dBm";
    drawT(info, LIST_X + 10, y + 33);
    if (reg >= 0) {
      canvas.setTextColor(C_SUB);
      canvas.setTextDatum(textdatum_t::middle_right);
      drawT("REGISTERED", LIST_X + LIST_W - 40, y + h / 2);
      drawBadge(LIST_X + LIST_W - 32, y + h / 2, reg + 1, C_BLUE, C_TEXT);
    } else {
      canvas.setFont(&fHdr.font);
      canvas.setTextColor(C_GREEN);
      canvas.setTextDatum(textdatum_t::middle_right);
      drawT("+ ADD", LIST_X + LIST_W - 10, y + h / 2);
    }
  }
  canvas.clearClipRect();
  int maxS = listMaxScroll();
  if (maxS > 0) {  // scroll indicator
    int track = LIST_BOT - LIST_TOP - 4;
    int thumb = max(16, track * (LIST_BOT - LIST_TOP) / ((int)found.size() * LIST_ROW));
    int ty = LIST_TOP + 2 + (track - thumb) * listScroll / maxS;
    canvas.fillRoundRect(LIST_X + LIST_W + 4, ty, 4, thumb, 2, C_SUB);
  }
}

// Wi-Fi page: state, address, setup access point, on/off
static const Rect R_SD_BTN = {164, 4, 76, 28};  // Wi-Fi page: SD card page
static const Rect R_TOUCH_BTN = {84, 4, 76, 28};  // Wi-Fi page: touch position adjustment

static uint32_t wifiApplyAt = 0;  // apply new settings a moment after answering the form
// ---- the Tab5 link: pairing and requests over Bluetooth ----
// Wi-Fi page > TAB5: this CoreS3 advertises "DPCoreS3-<id>" for 2 minutes. A
// Tab5 that taps it writes "DP2\n<tab5 name>\n<child number>\n<key>\n"; it is only
// taken after OK here. The CoreS3 keeps its own Wi-Fi: only the child number
// (its name becomes bluetti<N>.local) and a shared key are saved.
// Once paired it advertises whenever no Tab5 is connected. The Tab5 connects,
// writes "HELLO", gets "N <nonce>", then sends "Q <seq> <mac> <path?query>"
// (mac = first 16 hex of HMAC-SHA256(key, nonce + " " + seq + " " + path)).
// The answer comes as notifications: "R <seq> <length>\n" and then the body.
// Requests use the same paths as the web API, so the Tab5 can do what the web can.
static const char *PAIR_SVC = "8c3e0001-5d2a-4b1e-9f6a-0d1f2e3c4b5a";
static const char *PAIR_DATA = "8c3e0002-5d2a-4b1e-9f6a-0d1f2e3c4b5a";
static const char *PAIR_STATE = "8c3e0003-5d2a-4b1e-9f6a-0d1f2e3c4b5a";
static const char *LINK_REQ = "8c3e0004-5d2a-4b1e-9f6a-0d1f2e3c4b5a";
static const char *LINK_RSP = "8c3e0005-5d2a-4b1e-9f6a-0d1f2e3c4b5a";
static NimBLEServer *pairSrv = nullptr;
static NimBLECharacteristic *pairState = nullptr, *linkRsp = nullptr;
static volatile int pairPhase = 0;  // 0 off, 1 waiting for a Tab5, 2 asking OK?
static String pairPending, pairFrom;
static uint32_t pairUntil = 0;
static String pairTab5;   // the Tab5 this CoreS3 belongs to (saved; empty = on its own)
static int pairNum = 0;   // child number from that Tab5 (bluetti<N>.local), 0 = none
static String pairKey;    // 32 hex, shared with that Tab5
static uint16_t linkConn = 0xFFFF;
static String linkNonce;
static uint32_t linkSeq = 0;
static String linkQ;       // request waiting for the loop
static uint32_t linkQSeq = 0;
static volatile bool linkQWant = false, linkHello = false;
static uint32_t linkReqs = 0;  // requests answered (shown on the Wi-Fi page)
static bool mdnsRestart = false;
static String mdnsName() { return pairNum > 0 ? "bluetti" + String(pairNum) : String(MDNS_NAME); }
static String mdnsUsed;  // the name it really answers to (another device may hold mdnsName())
static String tab5Url = "http://bluetti.local/";  // the Tab5's page, as the Tab5 tells it over the link
static String deviceId() {  // 6 hex digits, the same in the advert and in /api/units
  uint64_t m = ESP.getEfuseMac();
  char b[8];
  snprintf(b, sizeof b, "%02X%02X%02X", (uint8_t)(m >> 24), (uint8_t)(m >> 32), (uint8_t)(m >> 40));
  return b;
}
static bool paired() { return pairKey.length() == 32; }
static void advStart() {
  NimBLEAdvertising *adv = NimBLEDevice::getAdvertising();
  adv->reset();
  adv->addServiceUUID(PAIR_SVC);
  adv->setName(("DPCoreS3-" + deviceId()).c_str());
  adv->setScanResponse(true);
  adv->start();
}
class PairCb : public NimBLECharacteristicCallbacks {
  void onWrite(NimBLECharacteristic *c) override {
    std::string v = c->getValue();
    if (pairPhase != 1 || v.compare(0, 4, "DP2\n") != 0) return;
    Lock l;
    pairPending = String(v.c_str());
    int a = pairPending.indexOf('\n') + 1, b = pairPending.indexOf('\n', a);
    pairFrom = b > a ? pairPending.substring(a, b) : String("Tab5");
    pairPhase = 2;
    pairUntil = millis() + 60000;  // a minute to answer
    requestRender();
  }
};
class LinkCb : public NimBLECharacteristicCallbacks {
  void onWrite(NimBLECharacteristic *c) override {
    std::string v = c->getValue();
    if (!paired()) return;
    if (v == "HELLO") {
      linkHello = true;  // the loop answers (random nonce, notify)
      return;
    }
    if (v.size() < 4 || v[0] != 'Q' || v[1] != ' ' || linkQWant) return;
    Lock l;
    linkQ = String(v.c_str());
    linkQWant = true;
  }
};
class SrvCb : public NimBLEServerCallbacks {
  void onConnect(NimBLEServer *s, ble_gap_conn_desc *d) override {
    linkConn = d->conn_handle;
    linkUp = true;
    linkNonce = "";
    requestRender();
  }
  void onDisconnect(NimBLEServer *s) override {
    linkUp = false;
    linkConn = 0xFFFF;
    linkNonce = "";
    viaTab5 = false;
    if (paired() || pairPhase) advStart();  // be findable again
    requestRender();
  }
};
static void pairStop() {
  pairPhase = 0;
  if (!paired() && !linkUp) NimBLEDevice::getAdvertising()->stop();
  requestRender();
}
// The GATT service must exist before any link is up: NimBLE rebuilds its GATT
// table when a server starts, and aborts (restart) if that happens while
// stations are connected. So it is made once at boot, right after init.
static void pairSetup() {
  pairSrv = NimBLEDevice::createServer();
  pairSrv->advertiseOnDisconnect(false);  // advStart() decides
  pairSrv->setCallbacks(new SrvCb());
  NimBLEService *svc = pairSrv->createService(PAIR_SVC);
  NimBLECharacteristic *d = svc->createCharacteristic(PAIR_DATA, NIMBLE_PROPERTY::WRITE);
  d->setCallbacks(new PairCb());
  pairState = svc->createCharacteristic(PAIR_STATE, NIMBLE_PROPERTY::READ);
  pairState->setValue("0");
  NimBLECharacteristic *q = svc->createCharacteristic(LINK_REQ, NIMBLE_PROPERTY::WRITE);
  q->setCallbacks(new LinkCb());
  linkRsp = svc->createCharacteristic(LINK_RSP, NIMBLE_PROPERTY::NOTIFY);
  svc->start();
  pairSrv->start();
}
static void pairStart() {
  if (!pairSrv) return;
  pairState->setValue("0");
  if (!linkUp) advStart();
  pairPhase = 1;
  pairUntil = millis() + 120000;
  evLog("pair: waiting for a Tab5 (2 min)");
  requestRender();
}
static void pairApplyLog(const String &nick, bool autoSend);
static void pairAnswer(bool ok) {
  if (pairPhase != 2) return;
  String p;
  {
    Lock l;
    p = pairPending;
  }
  // DP2\n<tab5>\n<num>\n<key>\n then (from 2026-12-22j) the Tab5's Wi-Fi: ssid1, pass1, ssid2, pass2, pref
  // ... then (from 2026-12-22m) the log sender's nickname and auto-send (/logs page)
  String f[11];
  int pos = 0;
  for (int k = 0; k < 11; k++) {
    int n = p.indexOf('\n', pos);
    if (n < 0) break;
    f[k] = p.substring(pos, n);
    pos = n + 1;
  }
  int num = f[2].toInt();
  if (ok && num >= 1 && num <= 9 && f[3].length() == 32) {
    pairTab5 = f[1];
    pairNum = num;
    pairKey = f[3];
    Preferences pr;
    pr.begin("pair", false);
    pr.putString("tab5", pairTab5);
    pr.putUChar("num", (uint8_t)pairNum);
    pr.putString("key", pairKey);
    pr.end();
    pairState->setValue("1");
    evLog("pair: registered to " + pairTab5 + " as child " + String(pairNum) + " (" + mdnsName() + ".local)");
    flash = "REGISTERED TO TAB5";
    flashUntil = millis() + 4000;
    mdnsRestart = true;  // new name
    // Once, at pairing: the Tab5's Wi-Fi, so the two share a network (the PC app
    // collects from both). After this the CoreS3's Wi-Fi is its own again.
    if (f[4].length() || f[6].length()) {
      wifiSsid = f[4];
      wifiPass = f[5];
      wifiSsid2 = f[6];
      wifiPass2 = f[7];
      wifiPref = constrain((int)f[8].toInt(), 0, 3);
      wifiOn = true;
      saveWifi();
      wifiApplyAt = millis() + 4000;  // let the Tab5 read the answer first
      evLog("pair: Wi-Fi settings copied from the Tab5");
    }
    if (f[9].length()) pairApplyLog(f[9], f[10] == "1");
  } else {
    pairState->setValue("2");
    evLog("pair: refused");
  }
  pairPhase = 0;
  requestRender();
}
static void pairForget() {  // back on its own
  pairTab5 = "";
  pairNum = 0;
  pairKey = "";
  Preferences pr;
  pr.begin("pair", false);
  pr.clear();
  pr.end();
  evLog("pair: released from the Tab5");
  mdnsRestart = true;
  if (linkUp && pairSrv) pairSrv->disconnect(linkConn);
  NimBLEDevice::getAdvertising()->stop();
}

static String unitsJson();
static String cellsJson(int i);
static String unitJson(int i);
static String bucketsJson(int slot, int p, int y, int m, int d);
static String setLed(int i, int mode);
static String setOutput(int i, bool ac, int target, bool confirmed);
static String statusJson(int i);
static String hmac16(const String &key, const String &msg) {
  uint8_t k[16], out[32];
  for (int i = 0; i < 16; i++) k[i] = (uint8_t)strtol(key.substring(i * 2, i * 2 + 2).c_str(), nullptr, 16);
  const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  mbedtls_md_hmac(md, k, 16, (const uint8_t *)msg.c_str(), msg.length(), out);
  char h[17];
  for (int i = 0; i < 8; i++) snprintf(h + i * 2, 3, "%02x", out[i]);
  return h;
}
static String qArg(const String &q, const char *name) {  // ?a=1&b=2
  String key = String(name) + "=";
  int p = 0;
  while (p < (int)q.length()) {
    int e = q.indexOf('&', p);
    if (e < 0) e = q.length();
    if (q.substring(p, p + key.length()) == key) return q.substring(p + key.length(), e);
    p = e + 1;
  }
  return "";
}
static String urlDec(const String &s) {  // %XX and + from the Tab5's requests
  String o;
  for (size_t i = 0; i < s.length(); i++) {
    char c = s[i];
    if (c == '+') o += ' ';
    else if (c == '%' && i + 2 < s.length()) {
      o += (char)strtol(s.substring(i + 1, i + 3).c_str(), nullptr, 16);
      i += 2;
    } else o += c;
  }
  return o;
}
static String settingsCall(const String &route, const String &q, int slot);
static String statusText();
static void clockSet(time_t e, const char *from);
static bool clockValid();
// The log for the Tab5, a piece per request: "T <total>\n" and the text from o on.
// o = 0 takes a new copy (status and the events since the start).
static String logPart(int o) {
  static char *buf = nullptr;
  static int len = 0;
  const int PART = 1800;
  if (o <= 0) {
    o = 0;
    String st = statusText() + "\n==== events ====\n";
    if (!buf) buf = (char *)ps_malloc(EVRAM_CAP + 4096);
    if (!buf) return "T 0\n";
    Lock l;
    len = min((int)st.length(), 4000);
    memcpy(buf, st.c_str(), len);
    if (evRamLen) memcpy(buf + len, evRam, evRamLen);
    len += evRamLen;
  }
  String out = "T " + String(len) + "\n";
  if (buf && o < len) out.concat(buf + o, (unsigned)min(PART, len - o));
  return out;
}
// The same answers as the web API, for requests over the Tab5 link
static String apiCall(const String &path) {
  int qm = path.indexOf('?');
  String route = qm < 0 ? path : path.substring(0, qm);
  String q = qm < 0 ? String("") : path.substring(qm + 1);
  int st = qArg(q, "st").toInt();
  int slot = -1;
  if (st >= 1 && st <= MAX_SLOTS) {
    Lock l;
    if (slots[st - 1].valid()) slot = st - 1;
  }
  if (route == "/api/units") return unitsJson();
  if (route == "/api/status") return statusJson(slot);
  if (route == "/api/cells") return cellsJson(slot);
  if (route == "/api/unit") return unitJson(slot);
  if (route == "/api/buckets")
    return bucketsJson(slot, qArg(q, "p").toInt(), qArg(q, "y").toInt(), qArg(q, "m").toInt(), qArg(q, "d").toInt());
  // ---- settings from the Tab5's screen (signed requests: the Bluetooth link) ----
  if (route == "/api/cfg" || route.startsWith("/api/set") || route == "/api/near" || route == "/api/reg" ||
      route == "/api/del")
    return settingsCall(route, q, slot);
  if (route == "/api/via") {  // a Tab5 that passes on logs and time; e = its clock
    viaTab5 = qArg(q, "on") == "1";
    time_t e = (time_t)qArg(q, "e").toInt();
    if (e > 1700000000 && (!clockValid() || labs((long)(e - time(nullptr))) > 5)) clockSet(e, "Tab5");
    return "ok";
  }
  if (route == "/api/log") return logPart(qArg(q, "o").toInt());
  if (route == "/api/fw") {  // update over Wi-Fi: it is switched on for this
    if (!wifiAny()) return "no network set on the CoreS3";
    fwWant = true;
    wifiAwakeUntil = millis() + 180000;
    if (!wifiOn) {
      wifiOn = true;
      saveWifi();
      wifiApplyAt = millis() + 500;
    }
    evLog("update: asked from the Tab5");
    flash = "UPDATING OVER WI-FI";
    flashUntil = millis() + 8000;
    requestRender();
    return "ok";
  }
  if (route == "/api/tab5") {  // the Tab5 says where its page is (its name may not be bluetti.local)
    String u = qArg(q, "url");
    if (u.startsWith("http://") && u.length() < 64) tab5Url = u;
    return "ok";
  }
  if (route == "/api/led") {
    if (slot < 0) return "unknown unit";
    return setLed(slot, constrain((int)qArg(q, "m").toInt(), 0, 3));
  }
  if (route == "/api/ac" || route == "/api/dc") {
    if (slot < 0) return "unknown unit";
    return setOutput(slot, route == "/api/ac", qArg(q, "on").toInt() ? 1 : 0, qArg(q, "confirm") == "1");
  }
  return "unknown request";
}
static void linkNotify(const String &s) {
  if (!linkUp || !linkRsp) return;
  int mtu = pairSrv ? pairSrv->getPeerMTU(linkConn) : 23;
  int chunk = constrain(mtu - 3, 20, 240);
  for (int o = 0; o < (int)s.length(); o += chunk) {
    linkRsp->setValue((const uint8_t *)s.c_str() + o, min(chunk, (int)s.length() - o));
    linkRsp->notify();
    delay(4);  // let the controller keep up
  }
}
static void linkLoop() {
  if (linkHello) {
    linkHello = false;
    char n[17];
    snprintf(n, sizeof n, "%08lx%08lx", (unsigned long)esp_random(), (unsigned long)esp_random());
    linkNonce = n;
    linkSeq = 0;
    linkNotify("N " + linkNonce + "\n");
  }
  if (!linkQWant) return;
  String q;
  {
    Lock l;
    q = linkQ;
  }
  linkQWant = false;
  // "Q <seq> <mac> <path>"
  int a = q.indexOf(' ', 2), b = q.indexOf(' ', a + 1);
  if (a < 0 || b < 0 || !linkNonce.length()) return;
  String seqS = q.substring(2, a), mac = q.substring(a + 1, b), path = q.substring(b + 1);
  uint32_t seq = strtoul(seqS.c_str(), nullptr, 10);
  if (seq <= linkSeq || mac != hmac16(pairKey, linkNonce + " " + seqS + " " + path)) {
    linkNotify("R " + seqS + " 0\n");  // refused: an empty answer
    return;
  }
  linkSeq = seq;
  String body = apiCall(path);
  linkReqs++;
  linkNotify("R " + seqS + " " + String(body.length()) + "\n" + body);
}
static void pairLoop() {
  if (pairPhase == 2 && millis() > pairUntil) pairAnswer(false);
  if (pairPhase == 1 && millis() > pairUntil) {
    evLog("pair: no Tab5 within 2 min");
    pairStop();
  }
  linkLoop();
}

static void renderWifi() {
  drawListHeader("WI-FI", nullptr);
  drawHeaderButton(R_SD_BTN, "SD", C_OFF, C_TEXT);
  drawHeaderButton(R_DONE, "BACK", C_OFF, C_TEXT);
  drawHeaderButton(R_TOUCH_BTN, "TOUCH", C_OFF, C_TEXT);
  drawListFlash();
  canvas.fillRoundRect(6, 40, 308, 142, 8, C_CARD);
  struct Row { const char *k; String v; };
  String ip = wifiConnected() ? WiFi.localIP().toString() : String("-");
  Row rows[4] = {{"STATUS", wifiStateText()},
                 {"NETWORK", netSsid(wifiCur).length() ? netSsid(wifiCur) : String("-")},
                 {"ADDRESS", ip},
                 {"NAME", wifiConnected() && mdnsUsed.length() ? mdnsUsed + ".local" : String("-")}};
  int n = 4;
  if (wifiSetup) {  // show how to join the setup access point instead
    rows[1] = {"JOIN", SETUP_SSID};
    rows[2] = {"PASSWORD", SETUP_PASS};
    rows[3] = {"OPEN", "http://" + WiFi.softAPIP().toString()};
  }
  for (int i = 0; i < n; i++) {
    int y = 58 + i * 32;
    canvas.setFont(&fLbl.font);
    canvas.setTextColor(C_SUB);
    canvas.setTextDatum(textdatum_t::middle_left);
    drawT(rows[i].k, 16, y);
    canvas.setFont(&fHdr.font);
    canvas.setTextColor(i == 0 && wifiConnected() && !wifiSetup ? C_GREEN : C_TEXT);
    drawT(rows[i].v, 110, y);
  }
  canvas.setFont(&fHdr.font);
  drawHeaderButton(R_WIFI_SETUP, wifiSetup ? "STOP SETUP" : "SETUP", wifiSetup ? C_AMBER : C_OFF,
                   wifiSetup ? C_BG : C_TEXT);
  bool canOn = wifiAny();
  drawHeaderButton(R_WIFI_ONOFF, wifiOn ? (paired() && !wifiVia ? "ALWAYS ON" : "WIFI ON") : "WIFI OFF", wifiOn ? C_GREEN : C_OFF,
                   wifiOn ? C_BG : (canOn ? C_TEXT : C_SUB));
  drawHeaderButton(R_WIFI_TAB5, pairPhase == 2 ? "OK?" : pairPhase == 1 ? "WAITING" : "TAB5",
                   pairPhase == 2 ? C_AMBER : pairPhase == 1 ? C_BLUE : linkUp ? C_GREEN : C_OFF,
                   pairPhase || linkUp ? C_BG : C_TEXT);
  if (pairPhase) {  // what is going on, over the rows
    canvas.fillRoundRect(6, 40, 308, 142, 8, C_CARD);
    canvas.setFont(&fHdr.font);
    canvas.setTextColor(C_TEXT);
    canvas.setTextDatum(textdatum_t::middle_center);
    if (pairPhase == 1) {
      drawT(uiLang == 0 ? "Tab5 の「機器」で" : "On the Tab5's device screen", 160, 76);
      drawT("DPCoreS3-" + deviceId(), 160, 108);
      drawT(uiLang == 0 ? "をタップしてください" : "tap this CoreS3", 160, 140);
    } else {
      drawT(pairFrom, 160, 76);
      drawT(uiLang == 0 ? "に登録しますか？" : "wants to add this CoreS3", 160, 108);
      drawT(uiLang == 0 ? "OK? で登録（Wi-Fi 設定も受け取る）" : "OK? adds it (and takes its Wi-Fi)", 160, 140);
    }
  }
}

// ---- touch position adjustment (Wi-Fi page > TOUCH) ----
static void sndTap();
static int calStep = 0;  // 0 off, 1..3 cross being shown, 4 done
static int calSumX = 0, calSumY = 0;
static const int CAL_PTS[3][2] = {{60, 90}, {260, 90}, {160, 190}};
static void saveTouchAdj() {
  Preferences p;
  p.begin("ui", false);
  p.putShort("tdx", (int16_t)touchDx);
  p.putShort("tdy", (int16_t)touchDy);
  p.end();
}
static void renderCal() {
  drawListHeader("TOUCH", nullptr);
  drawHeaderButton(R_SD_BTN, "RESET", C_OFF, C_TEXT);
  drawHeaderButton(R_DONE, "BACK", C_OFF, C_TEXT);
  canvas.setFont(&fHdr.font);
  canvas.setTextDatum(textdatum_t::middle_center);
  char b[40];
  snprintf(b, sizeof b, "X %+d  Y %+d", touchDx, touchDy);
  if (calStep >= 1 && calStep <= 3) {
    canvas.setTextColor(C_SUB);
    drawT(uiLang == 0 ? "十字の真ん中をタップ" : "Tap the centre of the cross", 160, 52);
    int cx = CAL_PTS[calStep - 1][0], cy = CAL_PTS[calStep - 1][1];
    canvas.drawFastHLine(cx - 18, cy, 37, C_AMBER);
    canvas.drawFastVLine(cx, cy - 18, 37, C_AMBER);
    canvas.drawCircle(cx, cy, 6, C_AMBER);
    canvas.setTextColor(C_SUB);
    snprintf(b, sizeof b, "%d / 3", calStep);
    drawT(b, 160, 228);
  } else {
    canvas.setTextColor(C_GREEN);
    drawT(uiLang == 0 ? "位置を合わせました" : "Touch adjusted", 160, 100);
    canvas.setTextColor(C_TEXT);
    drawT(b, 160, 136);
    canvas.setTextColor(C_SUB);
    drawT(uiLang == 0 ? "画面をタップでもう一度" : "Tap the screen to measure again", 160, 180);
  }
}
// x, y: the adjusted point; the raw one is found by taking the current adjustment off
static void calTap(int x, int y) {
  if (R_DONE.hit(x, y)) {
    sndTap();
    calStep = 0;
    requestRender();
    return;
  }
  if (R_SD_BTN.hit(x, y)) {
    sndTap();
    touchDx = touchDy = 0;
    saveTouchAdj();
    evLog("touch adjustment reset");
    calStep = 1;
    calSumX = calSumY = 0;
    requestRender();
    return;
  }
  if (y < 36) return;
  sndTap();
  if (calStep >= 4) {
    calStep = 1;
    calSumX = calSumY = 0;
    requestRender();
    return;
  }
  int rx = x - touchDx, ry = y - touchDy;
  calSumX += CAL_PTS[calStep - 1][0] - rx;
  calSumY += CAL_PTS[calStep - 1][1] - ry;
  if (++calStep == 4) {
    touchDx = constrain(calSumX / 3, -40, 40);
    touchDy = constrain(calSumY / 3, -40, 40);
    saveTouchAdj();
    evLog("touch adjusted: x " + String(touchDx) + " y " + String(touchDy));
  }
  requestRender();
}

static void renderSd();
static void sdPageTap(int x, int y);
static void sdUpdateSpace();
static bool sdMount(bool formatIfUnreadable);
static bool sdOk = false;  // microSD card mounted

static void renderList() {
  Lock l;
  if (listPage == PAGE_SD) renderSd();
  else if (listPage == PAGE_WIFI && calStep) renderCal();
  else if (listPage == PAGE_WIFI) renderWifi();
  else if (listPage == PAGE_NEAR) renderNearby();
  else renderRegistered();
}

static void sndTap();

// ---- standby power editor (SET W on a registered row) ----
static int sbEdit = -1;  // slot being edited, -1 = closed
static const Rect SB_AC_MINUS = {150, 62, 52, 48}, SB_AC_PLUS = {262, 62, 52, 48};
static const Rect SB_DC_MINUS = {150, 120, 52, 48}, SB_DC_PLUS = {262, 120, 52, 48};
static const Rect SB_DEFAULT = {6, 186, 150, 48}, SB_DONE = {164, 186, 150, 48};

static void drawSbButton(const Rect &r, const char *t, uint16_t bg, uint16_t fg) {
  canvas.fillRoundRect(r.x, r.y, r.w, r.h, 8, bg);
  canvas.setTextColor(fg);
  canvas.setTextDatum(textdatum_t::middle_center);
  drawT(t, r.x + r.w / 2, r.y + r.h / 2 + 1);
}

static void renderStandby() {
  int i = sbEdit;
  drawBadge(8, 20, i + 1, C_BLUE, C_TEXT);
  canvas.setFont(&fHdr.font);
  canvas.setTextColor(C_TEXT);
  canvas.setTextDatum(textdatum_t::middle_left);
  drawT(deviceLabel(slots[i]), 38, 20);
  canvas.setFont(&fLbl.font);
  canvas.setTextColor(C_SUB);
  canvas.setTextDatum(textdatum_t::middle_right);
  drawT("STANDBY POWER", 312, 20);
  canvas.setTextDatum(textdatum_t::middle_left);
  drawT("added to the energy totals while the output is on", 8, 46);

  const char *names[2] = {"AC ON", "DC ON"};
  const Rect *mi[2] = {&SB_AC_MINUS, &SB_DC_MINUS}, *pl[2] = {&SB_AC_PLUS, &SB_DC_PLUS};
  for (int k = 0; k < 2; k++) {
    const Rect &m = *mi[k], &p = *pl[k];
    canvas.fillRoundRect(6, m.y, 308, m.h, 8, C_CARD);
    canvas.setFont(&fHdr.font);
    canvas.setTextColor(C_TEXT);
    canvas.setTextDatum(textdatum_t::middle_left);
    drawT(names[k], 16, m.y + m.h / 2 + 1);
    canvas.setFont(&fBtn.font);
    drawSbButton(m, "-", C_OFF, C_TEXT);
    drawSbButton(p, "+", C_OFF, C_TEXT);
    canvas.setFont(&fVal.font);
    canvas.setTextColor(C_TEXT);
    canvas.setTextDatum(textdatum_t::middle_center);
    String v = String(k == 0 ? sbAC[i] : sbDC[i]) + "W";
    drawT(v, (m.x + m.w + p.x) / 2, m.y + m.h / 2 + 1);
  }
  canvas.setFont(&fHdr.font);
  drawSbButton(SB_DEFAULT, "DEFAULT 10/5", C_OFF, C_TEXT);
  drawSbButton(SB_DONE, "DONE", C_GREEN, C_BG);
}

// a press on the editor; repeat = called again while held
static void standbyPress(int x, int y, bool repeat) {
  Lock l;
  int i = sbEdit;
  if (i < 0) return;
  uint8_t *v = nullptr;
  int d = 0;
  if (SB_AC_MINUS.hit(x, y)) v = &sbAC[i], d = -1;
  else if (SB_AC_PLUS.hit(x, y)) v = &sbAC[i], d = 1;
  else if (SB_DC_MINUS.hit(x, y)) v = &sbDC[i], d = -1;
  else if (SB_DC_PLUS.hit(x, y)) v = &sbDC[i], d = 1;
  if (v) {
    int n = constrain((int)*v + d, 0, (int)SB_MAX);
    if (n != *v) {
      *v = n;
      if (!repeat) sndTap();
      requestRender();
    }
    return;
  }
  if (repeat) return;
  if (SB_DEFAULT.hit(x, y)) {
    sndTap();
    sbAC[i] = SB_AC_DEFAULT;
    sbDC[i] = SB_DC_DEFAULT;
    requestRender();
  } else if (SB_DONE.hit(x, y)) {
    sndTap();
    saveStandby(i);
    Serial.printf("[ui] No.%d standby AC %d W, DC %d W\n", i + 1, sbAC[i], sbDC[i]);
    sbEdit = -1;
    requestRender();
  }
}

// Firmware version: shown on the splash and in the serial log
#define FW_VER "2026-12-23k"

// ---- splash: shown for a moment at power-on and whenever the screen wakes ----
static const uint32_t SPLASH_MS = 1800;
static uint32_t splashUntil = 0;

static void renderSplash() {
  canvas.setTextDatum(textdatum_t::middle_center);
  canvas.setFont(&fBtn.font);
  canvas.setTextColor(C_SUB);
  drawT("Produced", SCR_W / 2, 62);
  canvas.setFont(&fHdr.font);
  drawT("By", SCR_W / 2, 104);
  canvas.setFont(&fName.font);
  canvas.setTextColor(C_TEXT);
  drawT("のんちゃん", SCR_W / 2, 156);
  canvas.setFont(&fLbl.font);
  canvas.setTextColor(C_SUB);
  drawT("fw " FW_VER, SCR_W / 2, 214);
}

static void render() {
  Lock l;
  canvas.fillScreen(C_BG);
  if (splashUntil && (int32_t)(splashUntil - millis()) > 0) renderSplash();
  else if (listOpen && sbEdit >= 0) renderStandby();
  else if (listOpen) renderList();
  else renderStatus();
  canvas.pushSprite(0, 0);
}

// ---- sounds (CoreS3 speaker). SOUND_VOLUME 0 = silent ----
// Sound volume 0 (off) - 10, saved in "ui"/"vol". Level 5 = 120 of 255 (the old fixed volume).
static uint8_t sndVol = 5;
static void applyVol() { M5.Speaker.setVolume(sndVol * 24); }
static void loadVol() {
  Preferences p;
  p.begin("ui", true);
  sndVol = p.getUChar("vol", 5);
  p.end();
  if (sndVol > 10) sndVol = 5;
  applyVol();
}
static void saveVol() {
  Preferences p;
  p.begin("ui", false);
  p.putUChar("vol", sndVol);
  p.end();
  sdSettingsDirty = true;
}

static void sndTap() {  // every tap: short high "pi"
  M5.Speaker.tone(2093, 25, 0, true);
}
static void sndAC() {  // AC: rising "pi-po"
  M5.Speaker.tone(1319, 60, 0, true);
  M5.Speaker.tone(1760, 90, 0, false);
}
static void sndDC() {  // DC: lower, falling "po-pa"
  M5.Speaker.tone(784, 70, 0, true);
  M5.Speaker.tone(523, 120, 0, false);
}
static void sndError() {  // something didn't work: low "boo"
  M5.Speaker.tone(330, 250, 0, true);
}

// ---- screen brightness: built-in light sensor (LTR-553ALS, I2C 0x23) ----
// AUTO follows the room: dim in a dark car at night, bright in daylight.
// The level moves a little at a time so it never jumps or flickers.
enum BrightMode : uint8_t { BR_AUTO, BR_HIGH, BR_LOW, BR_COUNT };
static uint8_t brightMode = BR_AUTO;
static const uint8_t BR_FIXED_HIGH = 160, BR_FIXED_LOW = 40;
static const uint8_t BR_AUTO_MIN = 35, BR_AUTO_MAX = 220;
static const uint8_t LTR_ADDR = 0x23;
static bool lightOk = false;
static int lightRaw = -1;          // last sensor reading (visible + IR channel)
static float lightLog = -1;        // smoothed log10 of the reading
static uint8_t brightNow = 160;    // what the panel is set to

static void saveBrightMode() {
  Preferences p;
  p.begin("ui", false);
  p.putUChar("bright", brightMode);
  p.end();
  sdSettingsDirty = true;
}
static void loadBrightMode() {
  Preferences p;
  p.begin("ui", true);
  brightMode = p.getUChar("bright", BR_AUTO);
  p.end();
  if (brightMode >= BR_COUNT) brightMode = BR_AUTO;
}
static const char *brightModeText() {
  return brightMode == BR_HIGH ? "HIGH" : brightMode == BR_LOW ? "LOW" : "AUTO";
}

static void lightBegin() {
  uint8_t id = 0;
  if (!M5.In_I2C.readRegister(LTR_ADDR, 0x86, &id, 1, 400000)) {  // PART_ID
    Serial.println("[light] sensor not found, brightness fixed");
    return;
  }
  M5.In_I2C.writeRegister8(LTR_ADDR, 0x85, 0x03, 400000);  // 100 ms integration, every 500 ms
  M5.In_I2C.writeRegister8(LTR_ADDR, 0x80, 0x0D, 400000);  // active, gain 8x (dark-car resolution)
  lightOk = true;
  Serial.printf("[light] sensor found (id 0x%02X)\n", id);
}

// target panel level for the current room light
static uint8_t brightTarget() {
  if (brightMode == BR_HIGH) return BR_FIXED_HIGH;
  if (brightMode == BR_LOW) return BR_FIXED_LOW;
  if (!lightOk || lightLog < 0) return BR_FIXED_HIGH;
  // reading ~10 (night, interior off) -> min, ~5000 (daylight) -> max, log scale between
  float k = (lightLog - 1.0f) / (3.7f - 1.0f);
  k = constrain(k, 0.0f, 1.0f);
  return (uint8_t)(BR_AUTO_MIN + k * (BR_AUTO_MAX - BR_AUTO_MIN));
}

static void applyBrightness() { M5.Display.setBrightness(screenOn ? brightNow : 0); }

// called from the UI loop
static void lightLoop() {
  static uint32_t lastRead = 0, lastStep = 0, lastLog = 0;
  if (lightOk && millis() - lastRead >= 500) {
    lastRead = millis();
    uint8_t b[4];
    if (M5.In_I2C.readRegister(LTR_ADDR, 0x88, b, 4, 400000)) {  // CH1 low/high, CH0 low/high
      int ch0 = b[2] | (b[3] << 8);
      lightRaw = ch0;
      float lg = log10f((float)ch0 + 1.0f);
      lightLog = lightLog < 0 ? lg : lightLog + (lg - lightLog) * 0.25f;  // smooth a few seconds
    }
  }
  if (millis() - lastStep < 60) return;
  lastStep = millis();
  uint8_t t = brightTarget();
  if (t == brightNow) return;
  int d = (int)t - brightNow;
  brightNow += constrain(d, -3, 3);  // glide
  if (screenOn) applyBrightness();
  if (millis() - lastLog > 5000 && abs(d) <= 3) {  // log where it settled
    lastLog = millis();
    Serial.printf("[light] raw %d -> brightness %d (%s)\n", lightRaw, brightNow, brightModeText());
  }
}

// ---- external light (Grove - MOSFET on Port.A, SIG = G2) ----
// PWM dimming of a 12V LED load switched by a Grove MOSFET (CJQ4435, P-ch).
// Level 0 = off, 1..10 = brightness. Siri is reserved for this light.
// Port.A 5V (for the MOSFET's own logic) is enabled in extLightBegin().
static const int EXT_LIGHT_PIN = 1;       // Port.A yellow = SIG (G1, verified by measuring the cable)
static const int EXT_LIGHT_CH = 7;        // LEDC channel (speaker is I2S, LCD uses AXP: free)
static const int EXT_LIGHT_FREQ = 1000;   // Hz, flicker-free for LED
static const int EXT_LIGHT_BITS = 8;      // duty 0..255
static uint8_t extLight = 0;              // current level 0..10
static uint8_t extLightLast = 10;         // level restored by "on" / 点灯

static uint8_t extDuty(uint8_t level) {
  if (level == 0) return 0;
  if (level >= 10) return 255;
  float f = level / 10.0f;               // mild gamma so low steps look even
  int d = (int)(255.0f * f * f + 0.5f);
  return (uint8_t)(d < 6 ? 6 : d);       // keep level 1 visibly on
}

static void extLightApply() { ledcWrite(EXT_LIGHT_CH, extDuty(extLight)); }

static void saveExtLight() {
  Preferences p;
  p.begin("light", false);
  p.putUChar("lvl", extLight);
  p.putUChar("last", extLightLast);
  p.end();
  sdSettingsDirty = true;
}

static void setExtLight(int level) {
  if (level < 0) level = 0;
  if (level > 10) level = 10;
  extLight = (uint8_t)level;
  if (extLight > 0) extLightLast = extLight;
  extLightApply();
  saveExtLight();
  requestRender();
}

static void extLightBegin() {
  M5.Power.setExtOutput(true);            // Grove Port.A 5V for the MOSFET logic
  ledcSetup(EXT_LIGHT_CH, EXT_LIGHT_FREQ, EXT_LIGHT_BITS);
  ledcAttachPin(EXT_LIGHT_PIN, EXT_LIGHT_CH);
  Preferences p;
  p.begin("light", true);
  extLight = p.getUChar("lvl", 0);
  extLightLast = p.getUChar("last", 10);
  p.end();
  if (extLight > 10) extLight = 10;
  if (extLightLast < 1 || extLightLast > 10) extLightLast = 10;
  extLightApply();
}

// Returns a Japanese sentence (for Siri / web) after applying the level.
static String extLightMsg(int level) {
  setExtLight(level);
  if (extLight == 0) return "照明を消しました";
  return "照明を明るさ" + String(extLight) + "にしました";
}

// ---- actions ----
static void setScreen(bool on) {
  screenOn = on;
  if (on) splashUntil = millis() + SPLASH_MS;  // "Produced By のんちゃん" first
  if (on) brightNow = brightTarget();  // wake straight to the right level
  applyBrightness();
  if (on) requestRender();
}

static void toggle(bool ac) {
  Lock l;
  if (!activeLive()) {
    flash = "NOT CONNECTED";
    flashUntil = millis() + 3000;
    sndError();
    requestRender();
    return;
  }
  Link &L = *A();
  int &on = ac ? L.status.acOn : L.status.dcOn;
  volatile bool &busy = ac ? L.busyAC : L.busyDC;
  if (busy || on < 0) {  // previous switch still being sent, or state unknown yet
    Serial.printf("[touch] %s ignored (%s)\n", ac ? "AC" : "DC", busy ? "busy" : "state unknown");
    sndTap();
    showFlash(busy ? "SENDING..." : "READING...");
    return;
  }
  if (ac) sndAC();
  else sndDC();
  int was = on, target = was ? 0 : 1;
  on = target;  // flip now; the Bluetooth task sends it and reverts on failure
  busy = true;
  send(Cmd::Toggle, activeSlot, ac ? REG_AC : REG_DC, target, was);
  requestRender();
}

// ---- remote control over Wi-Fi ----
// For iPhone Shortcuts ("Hey Siri, AC on" -> Get contents of URL -> Speak text)
// and a small page for a phone browser. Answers are plain Japanese sentences
// so a shortcut can speak them as they are.
//   /api/ac?on=1|0            AC on / off
//   /api/dc?on=1              DC on
//   /api/dc?on=0&confirm=1    DC off (refused without confirm=1)
//   /api/say                  one sentence about the station (for Siri)
//   /api/status               JSON
//   any of them: &st=1..9 = registration number (default: the one on screen)
static WebServer web(80);
static bool webStarted = false, mdnsStarted = false;

static wl_status_t lastWifiStatus = WL_IDLE_STATUS;

static int webSlot() {  // ?st=N, else the station on screen
  if (web.hasArg("st")) {
    int n = web.arg("st").toInt();
    if (n >= 1 && n <= MAX_SLOTS && slots[n - 1].valid()) return n - 1;
    return -2;  // asked for one that isn't registered
  }
  return activeSlot;
}

static String stationName(int i) { return String(i + 1) + "号機 " + deviceLabel(slots[i]); }

static void webText(int code, const String &t) { web.send(code, "text/plain; charset=utf-8", t); }

// switch AC or DC of slot i to target; returns the sentence to speak
static String setOutput(int i, bool ac, int target, bool confirmed) {
  Lock l;
  if (i == -2) return "その号機は登録されていません";
  if (i < 0) return "機器が登録されていません";
  Link &L = links[i];
  const char *what = ac ? "AC" : "DC";
  if (L.st != Link::Live) return stationName(i) + " に接続していません";
  int &on = ac ? L.status.acOn : L.status.dcOn;
  volatile bool &busy = ac ? L.busyAC : L.busyDC;
  if (busy) return String("前の") + what + " の操作を送信中です";
  if (on < 0) return String(what) + " の状態を読み取り中です。少し待ってからもう一度どうぞ";
  if (on == target) return String(what) + " はすでに" + (target ? "オン" : "オフ") + "です";
  if (!ac && !target && !confirmed) return "DC をオフにするには確認が必要です";
  if (ac) sndAC();
  else sndDC();
  int was = on;
  on = target;
  busy = true;
  send(Cmd::Toggle, i, ac ? REG_AC : REG_DC, target, was);
  static char f[24];
  snprintf(f, sizeof f, "REMOTE: %s %s", what, target ? "ON" : "OFF");
  showFlash(f);
  Serial.printf("[wifi] No.%d %s -> %s\n", i + 1, what, target ? "ON" : "OFF");
  requestRender();
  return stationName(i) + " の " + what + " を" + (target ? "オン" : "オフ") + "にしました";
}

static String sayStatus(int i) {
  Lock l;
  if (i == -2) return "その号機は登録されていません";
  if (i < 0) return "機器が登録されていません";
  Link &L = links[i];
  if (L.st != Link::Live || !L.status.valid) return stationName(i) + " に接続していません";
  const Status &st = L.status;
  String t = stationName(i) + "、残量 " + String(st.soc) + " パーセント。";
  if (capWh[i] > 0 && L.energy.remValid) t += "残り約 " + String((int)(L.energy.remWh + 0.5f)) + " ワットアワー。";
  t += "AC は" + String(st.acOn == 1 ? "オン" : "オフ");
  if (st.acOn == 1) t += "、出力 " + String(st.acOut) + " ワット";
  t += "。DC は" + String(st.dcOn == 1 ? "オン" : "オフ");
  if (st.dcOn == 1) t += "、出力 " + String(st.dcOut) + " ワット";
  t += "。";
  int in = max(0, st.acIn) + max(0, st.dcIn);
  if (in > 0) t += "入力 " + String(in) + " ワットで充電中です。";
  TimeLeft tl = timeLeft(i);
  if (tl.ok && !tl.idle)
    t += tl.charging ? "このペースで満充電まで約 " + hmSpeech(tl.hours) + "です。"
                     : "このペースであと約 " + hmSpeech(tl.hours) + "使えます。";
  return t;
}

static String statusJson(int i) {
  Lock l;
  if (i < 0) return "{\"ok\":false}";
  Link &L = links[i];
  const Status &st = L.status;
  char b[400];
  snprintf(b, sizeof b,
           "{\"ok\":true,\"st\":%d,\"model\":\"%s\",\"connected\":%s,\"soc\":%d,\"ac\":%d,\"dc\":%d,"
           "\"acIn\":%d,\"acOut\":%d,\"dcIn\":%d,\"dcOut\":%d,\"capWh\":%lu,\"remainWh\":%.0f,\"calcPct\":%.1f}",
           i + 1, deviceLabel(slots[i]).c_str(), L.st == Link::Live ? "true" : "false", st.soc, st.acOn, st.dcOn,
           st.acIn, st.acOut, st.dcIn, st.dcOut, (unsigned long)capWh[i],
           L.energy.remValid ? L.energy.remWh : -1.0f,
           (L.energy.remValid && capWh[i]) ? L.energy.remWh * 100.0f / capWh[i] : -1.0f);
  return b;
}

static void handleSwitch(bool ac) {
  if (!web.hasArg("on")) {
    webText(400, "on=1 か on=0 を付けてください");
    return;
  }
  int target = web.arg("on").toInt() ? 1 : 0;
  String r = setOutput(webSlot(), ac, target, web.arg("confirm") == "1");
  webText(200, r);
}

static const char *PAGE_HEAD =
    "<!DOCTYPE html><html lang=ja><head><meta charset=utf-8>"
    "<meta name=viewport content='width=device-width,initial-scale=1'><title>BLUETTI</title>"
    "<style>body{font-family:sans-serif;background:#11161d;color:#e8edf3;margin:16px}"
    "a.b,button{display:block;width:100%;padding:16px;margin:8px 0;border:0;border-radius:10px;"
    "background:#2f6fd6;color:#fff;font-size:18px;text-align:center;text-decoration:none}"
    "a.off{background:#5d6b7c}input{width:100%;padding:12px;font-size:16px;margin:4px 0 12px;box-sizing:border-box}"
    "button.off{background:#5d6b7c}select{width:100%;padding:12px;font-size:16px;margin:4px 0 12px}"
    "label{display:block;margin:4px 0 12px}label input{width:auto}a{color:#8fb8ff}.s{color:#9aa7b6;font-size:14px}"
    "code{background:#263241;padding:1px 4px;border-radius:4px}h3{margin-top:24px}"
    "p{line-height:1.6}</style></head><body>";

static String setLed(int i, int mode);

static void handleRoot() {
  if (wifiSetup) {  // setup access point: go straight to the form
    web.sendHeader("Location", "/wifi", true);
    web.send(302, "text/plain", "");
    return;
  }
  if (linkUp) {  // a Tab5 looks after this CoreS3 now: its page is the one to use
    web.send(200, "text/html",
             String(PAGE_HEAD) +
                 "<h2>Tab5 で操作します</h2><p>この CoreS3 は Tab5 とつながっています。号機の操作は Tab5 のページで行います。</p>"
                 "<a class=b href='" + tab5Url + "'>Tab5 のページへ（" + tab5Url + "）</a>"
                 "<p class=s>この CoreS3 の設定・Charger・ログ・SD のページは、Tab5 のページから開けます。</p>"
                 "<script>setTimeout(function(){location.href='" + tab5Url + "'},1500)</script></body></html>");
    return;
  }
  int i = activeSlot;
  String h = PAGE_HEAD;
  h += "<h2>BLUETTI</h2><p>" + sayStatus(i) + "</p>";
  if (i >= 0) {
    String q = "&st=" + String(i + 1);
    h += "<a class=b href='/api/ac?on=1" + q + "'>AC オン</a>";
    h += "<a class='b off' href='/api/ac?on=0" + q + "'>AC オフ</a>";
    h += "<a class=b href='/api/dc?on=1" + q + "'>DC オン</a>";
    h += "<a class='b off' href='/api/dc?on=0&confirm=1" + q +
         "' onclick=\"return confirm('DC をオフにしますか？')\">DC オフ</a>";
    {
      Lock l;
      if (links[i].status.hasLed) {
        h += "<p>照明</p>";
        const char *nm[4] = {"消灯", "クール", "暖色", "SOS"};
        for (int m = 0; m < 4; m++)
          h += "<a class='b" + String(m == 0 ? " off" : "") + "' href='/api/led?m=" + String(m) + q + "'>" + nm[m] +
               "</a>";
      }
    }
  }
  h += "<p>外部照明（現在: " + (extLight ? "明るさ" + String(extLight) : String("消灯")) + "）</p>";
  h += "<a class='b off' href='/api/extlight?level=0'>消灯</a>";
  const int lv[] = {2, 5, 8, 10};
  const char *ln[] = {"明るさ2", "明るさ5", "明るさ8", "全灯(10)"};
  for (int k = 0; k < 4; k++)
    h += "<a class=b href='/api/extlight?level=" + String(lv[k]) + "'>" + ln[k] + "</a>";
  h += "<p><a href='/'>更新</a> ・ <a href='/settings'>設定</a> ・ <a href='/charger'>Charger</a> ・ <a href='/update'>更新</a> ・ <a href='/stats'>統計</a> ・ <a href='/sd'>SD</a> ・ <a href='/logs'>ログ</a> ・ "
       "<a href='/shortcuts'>ショートカット</a> ・ <a href='/wifi'>Wi-Fi 設定</a></p>"
       "<script>fetch('/api/time?epoch='+Math.floor(Date.now()/1000))</script></body></html>";
  web.send(200, "text/html; charset=utf-8", h);
}

static void handleWifiForm() {
  String h = PAGE_HEAD;
  h += "<h2>Wi-Fi 設定</h2><p>CoreS3 をつなぐネットワーク（iPhone のテザリングなど）を入力してください。</p>"
       "<form method=post action=/wifi>ネットワーク名（SSID）<input name=ssid value='" +
       wifiSsid + "'>パスワード<input name=pass type=password placeholder='変えない場合は空欄'>"
       "<button type=submit>保存して接続</button></form></body></html>";
  web.send(200, "text/html; charset=utf-8", h);
}

static void handleWifiSave() {
  String ss = web.arg("ssid");
  ss.trim();
  if (!ss.length()) {
    webText(400, "ネットワーク名が空です");
    return;
  }
  if (ss != wifiSsid || web.arg("pass").length()) wifiPass = web.arg("pass");
  wifiSsid = ss;
  wifiOn = true;
  saveWifi();
  String h = PAGE_HEAD;
  h += "<h2>保存しました</h2><p>" + wifiSsid +
       " に接続します。CoreS3 の WI-FI 画面で CONNECTED と表示されたら、スマホを元のネットワークに戻して "
       "http://bluetti-cores3.local を開いてください。</p></body></html>";
  web.send(200, "text/html; charset=utf-8", h);
  Serial.printf("[wifi] network set: %s\n", wifiSsid.c_str());
  wifiApplyAt = millis() + 1500;  // leave setup mode after the page has been sent
}


// ---- logs as one ZIP (/logs.zip) and to Discord, as on the Tab5 ----
// Never the settings file (it holds the Wi-Fi passwords).
static String htmlEsc(const String &s);
static void sendPage(const String &body);
static String logNick;          // the name the logs are sent under (/logs page)
static bool logAuto = false;    // send after an abnormal restart
static volatile int logSendReq = 0;  // 1 = send once Wi-Fi is up
static String logSendMsg, logSendWhy;
static void loadLogPrefs() {
  Preferences p;
  p.begin("logs", true);
  logNick = p.getString("nick", "");
  logAuto = p.getBool("auto", false);
  p.end();
}
static void saveLogPrefs();
static void pairApplyLog(const String &nick, bool autoSend) {  // pairing: the Tab5's log sender settings
  logNick = nick.substring(0, 20);
  logAuto = autoSend;
  saveLogPrefs();
  evLog("pair: log nickname and auto-send copied from the Tab5");
}
static void saveLogPrefs() {
  Preferences p;
  p.begin("logs", false);
  p.putString("nick", logNick);
  p.putBool("auto", logAuto);
  p.end();
  sdSettingsDirty = true;
}
static String statusText() {
  String t = "Display Plus CoreS3 fw " FW_VER " (" + String(bluetti_ota_channel()) + ")\n";
  t += "up " + String(millis() / 60000) + " min, heap " + String(ESP.getFreeHeap()) + " (min " + String(ESP.getMinFreeHeap()) +
       "), psram " + String(ESP.getFreePsram()) + "\n";
  t += "reset reason " + String((int)esp_reset_reason()) + ", wifi " + wifiStateText() + " " + wname(wifiCur) + "\n";
  t += String("SD card: ") + (sdOk ? "ready" : "NOT READY (no card, or it cannot be read)") + ", " + linksText() + ", max " +
       String(slotLimit) + "\n";
  Lock l;
  for (int i = 0; i < MAX_SLOTS; i++) {
    if (!slots[i].valid()) continue;
    const Link &L = links[i];
    t += String(i + 1) + ": " + deviceLabel(slots[i]) + " " + L.status.model + " " + L.conn + " conn " + String(L.nConn) +
         " fail " + String(L.nFail) + ":" + String(L.lastFail) + " lost " + String(L.nLost) + ":" + String(L.lastLost) + " key " +
         String(L.nKey) + " handshake " + String(L.nHs) + " read " + String(L.nRead) + " merged " + String((int)L.mergeA) +
         " soc " + String(L.status.soc) + "\n";
  }
  return t;
}
static void buildLogZip(ZipW &z) {
  String st = statusText();
  z.addMem("status.txt", (const uint8_t *)st.c_str(), st.length(), time(nullptr));
  auto addPath = [&](const String &path, const String &name) {
    if (!sdOk) return;
    File f = SD.open(path.c_str(), FILE_READ);
    if (f && !f.isDirectory()) z.addFile(name, f);
    if (f) f.close();
  };
  {
    char *c = nullptr;
    size_t n = 0;
    {
      Lock l;
      if (evRamLen && (c = (char *)ps_malloc(evRamLen))) memcpy(c, evRam, n = evRamLen);
    }
    if (c) {
      z.addMem("logs/events-now.txt", (const uint8_t *)c, n, time(nullptr));
      free(c);
    }
  }
  addPath(SD_EVENTS, "logs/events.txt");
  addPath(SD_EVENTS_OLD, "logs/events.old");
  addPath(SD_ENERGY, "energy.txt");
  if (clockValid()) {  // today and yesterday
    time_t now = time(nullptr);
    for (int back = 1; back >= 0; back--) {
      time_t t = now - back * 86400;
      struct tm tm;
      localtime_r(&t, &tm);
      char d[12], y[6], m[4];
      strftime(d, sizeof d, "%Y%m%d", &tm);
      strftime(y, sizeof y, "%Y", &tm);
      strftime(m, sizeof m, "%m", &tm);
      addPath(String(SD_LOGDIR) + "/" + d + ".csv", String("log/") + d + ".csv");
      addPath(String("/bluetti/data/") + y + "/" + m + "/" + d + ".csv", String("data/") + d + ".csv");
    }
  }
  z.finish();
}
static void handleLogsZip() {
  String name = "cores3-logs-" + (clockValid() ? clockText("%Y%m%d-%H%M") : String("now")) + ".zip";
  web.sendHeader("Content-Disposition", "attachment; filename=" + name);
  web.setContentLength(CONTENT_LENGTH_UNKNOWN);
  web.send(200, "application/zip", "");
  ZipW z;
  z.sink = [](const uint8_t *p, size_t n) {
    web.sendContent((const char *)p, n);
    return true;
  };
  buildLogZip(z);
  web.sendContent("");
}
static bool logSendOnce(const String &why) {
  if (!LOGSEND_WEBHOOK[0]) { logSendMsg = "no Discord address in this build"; return false; }
  if (!logNick.length()) { logSendMsg = "no nickname"; return false; }
  if (!wifiConnected()) { logSendMsg = "no Wi-Fi"; return false; }
  const size_t CAP = 4u * 1024 * 1024;
  uint8_t *buf = (uint8_t *)ps_malloc(CAP);
  if (!buf) { logSendMsg = "no memory"; return false; }
  size_t n = 0;
  ZipW z;
  z.sink = [&](const uint8_t *p, size_t k) {
    if (n + k > CAP) return false;
    memcpy(buf + n, p, k);
    n += k;
    return true;
  };
  buildLogZip(z);
  if (!z.ok) { free(buf); logSendMsg = "logs too large"; return false; }
  // The upload can take longer than the 20 s watchdog when many units share
  // the radio (masapp, 8 units: restarted in the middle of sending).
  struct WdtPause {
    WdtPause() { esp_task_wdt_delete(nullptr); }
    ~WdtPause() { esp_task_wdt_add(nullptr); esp_task_wdt_reset(); }
  } wdtPause;
  String head = "**" + logNick + "**  CoreS3 v" FW_VER " (" + String(bluetti_ota_channel()) + ")  -  " + why;
  String json = "{\"content\":\"";
  for (size_t i = 0; i < head.length(); i++) {
    char c = head[i];
    if (c == '"' || c == '\\') json += '\\';
    if ((unsigned char)c >= 32) json += c;
  }
  json += "\"}";
  String fname = logNick + "-cores3-" + (clockValid() ? clockText("%Y%m%d-%H%M") : String("now")) + ".zip";
  for (size_t i = 0; i < fname.length(); i++)
    if (strchr(" \"/\\", fname[i])) fname[i] = '_';
  const char *B = "----displayplus7f3a9c";
  String p1 = String("--") + B + "\r\nContent-Disposition: form-data; name=\"payload_json\"\r\nContent-Type: application/json\r\n\r\n" +
              json + "\r\n--" + B + "\r\nContent-Disposition: form-data; name=\"files[0]\"; filename=\"" + fname +
              "\"\r\nContent-Type: application/zip\r\n\r\n";
  String p2 = String("\r\n--") + B + "--\r\n";
  String url = String(LOGSEND_WEBHOOK) + "?wait=true";
  esp_http_client_config_t cfg = {};
  cfg.url = url.c_str();
  cfg.method = HTTP_METHOD_POST;
  cfg.timeout_ms = 30000;
  cfg.crt_bundle_attach = esp_crt_bundle_attach;
  esp_http_client_handle_t c = esp_http_client_init(&cfg);
  bool ok = false;
  logSendMsg = "no connection to Discord";
  if (c) {
    String ct = String("multipart/form-data; boundary=") + B;
    esp_http_client_set_header(c, "Content-Type", ct.c_str());
    if (esp_http_client_open(c, p1.length() + n + p2.length()) == ESP_OK) {
      bool w = esp_http_client_write(c, p1.c_str(), p1.length()) == (int)p1.length();
      for (size_t o = 0; w && o < n; o += 4096) {
        int k = (int)min((size_t)4096, n - o);
        w = esp_http_client_write(c, (const char *)buf + o, k) == k;
      }
      if (w) w = esp_http_client_write(c, p2.c_str(), p2.length()) == (int)p2.length();
      if (w && esp_http_client_fetch_headers(c) >= 0) {
        int stc = esp_http_client_get_status_code(c);
        ok = stc == 200 || stc == 204;
        logSendMsg = ok ? "sent (" + String(n / 1024) + " KB)" : "Discord answered " + String(stc);
      } else {
        logSendMsg = "sending broke off";
      }
    }
    esp_http_client_cleanup(c);
  }
  free(buf);
  evLog("log send (" + why + "): " + logSendMsg);
  return ok;
}
static void logSendLoop() {
  if (!logSendReq || !wifiConnected()) return;
  logSendReq = 0;
  logSendOnce(logSendWhy);
}
static void handleLogs() {
  if (web.hasArg("send")) {
    logSendWhy = "sent from the web page";
    logSendReq = 1;
    logSendMsg = "sending...";
    web.sendHeader("Location", "/logs");
    web.send(303);
    return;
  }
  if (web.hasArg("nick")) {
    logNick = web.arg("nick");
    logNick.trim();
    if (logNick.length() > 20) logNick = logNick.substring(0, 20);
    logAuto = web.arg("auto") == "1";
    saveLogPrefs();
  }
  String h = "<h2>ログ</h2><p><a href='/logs.zip'>ログを ZIP でダウンロード</a>（設定ファイルは入りません）</p>";
  if (LOGSEND_WEBHOOK[0]) {
    h += "<h3>開発者に送る（Discord）</h3><form method=get action=/logs>ニックネーム<input name=nick value='" + htmlEsc(logNick) +
         "' maxlength=20><label><input type=checkbox name=auto value=1" + String(logAuto ? " checked" : "") +
         "> 異常な再起動のあと自動で送る</label><button type=submit>保存</button></form>";
    h += "<p><a href='/logs?send=1'>今すぐログを送る</a></p>";
    if (logSendMsg.length()) h += "<p class=s>前回：" + htmlEsc(logSendMsg) + "</p>";
  }
  sendPage(h);
}


// ---- data API for a PC analyzer (DisplayPlusCollector), as on the Tab5 ----
// /api/info  -> {"version":..,"columns":..,"units":[{"n":1,"name":..,"model":..,"connected":..}]}
// /api/days  -> {"days":[{"d":"20261221","size":12345},...]}  (oldest first)
// /api/csv?d=YYYYMMDD[&from=BYTES] -> that day's record (Tab5 columns) from byte BYTES on;
//    X-File-Size = the whole size. Read only; never the settings file.
// /api/units -> every unit with its live values (for a Tab5 that shows this CoreS3's units)
static String jsonQ(const String &s) {
  String o = "\"";
  for (size_t i = 0; i < s.length(); i++) {
    char c = s[i];
    if (c == '"' || c == '\\') o += '\\';
    o += (unsigned char)c < 32 ? ' ' : c;
  }
  return o + "\"";
}
static void apiJson(const String &j) {
  web.sendHeader("Access-Control-Allow-Origin", "*");
  web.send(200, "application/json", j);
}
static void handleApiInfo() {
  String j = "{\"version\":" + jsonQ(String("cores3 ") + FW_VER) +
             ",\"columns\":\"time,unit,model,soc,ac_in,dc_in,ac_out,dc_out,pack_v,pack_a,temp_c,rem_wh\",\"units\":[";
  {
    Lock l;
    bool first = true;
    for (int i = 0; i < MAX_SLOTS; i++) {
      if (!slots[i].valid()) continue;
      j += String(first ? "" : ",") + "{\"n\":" + String(i + 1) + ",\"name\":" + jsonQ(deviceLabel(slots[i])) +
           ",\"model\":" + jsonQ(links[i].status.model) + ",\"connected\":" + (links[i].st == Link::Live ? "true" : "false") + "}";
      first = false;
    }
  }
  apiJson(j + "]}");
}
static void handleApiDays() {
  std::vector<std::pair<String, size_t>> days;
  if (sdOk) {
    File top = SD.open("/bluetti/data");
    for (File y = top ? top.openNextFile() : File(); y; y = top.openNextFile()) {
      if (!y.isDirectory()) continue;
      String yp = String("/bluetti/data/") + y.name();
      File yd = SD.open(yp.c_str());
      for (File m = yd ? yd.openNextFile() : File(); m; m = yd.openNextFile()) {
        if (!m.isDirectory()) continue;
        File md = SD.open((yp + "/" + m.name()).c_str());
        for (File f = md ? md.openNextFile() : File(); f; f = md.openNextFile()) {
          String n = f.name();
          if (!f.isDirectory() && n.length() == 12 && n.endsWith(".csv")) days.push_back({n.substring(0, 8), f.size()});
        }
      }
    }
  }
  std::sort(days.begin(), days.end(), [](const std::pair<String, size_t> &a, const std::pair<String, size_t> &b) { return a.first < b.first; });
  String j = "{\"days\":[";
  for (size_t i = 0; i < days.size(); i++)
    j += String(i ? "," : "") + "{\"d\":\"" + days[i].first + "\",\"size\":" + String((unsigned long)days[i].second) + "}";
  apiJson(j + "]}");
}
// ---- the Tab5's STATS graphs for one of this CoreS3's units ----
// p 0: a day by hour (24), 1: a month by day (31), 2: a year by month (12), from
// the day files. Energy (Wh), average SOC / IN / OUT watts per bucket (soc -1 =
// no data), and the period's highest per-minute IN / OUT and lowest SOC.
struct BAcc {
  double in = 0, out = 0, soc = 0, inW = 0, outW = 0;
  long n = 0;
};
static void bucketsFile(const String &path, int unit, BAcc *a, int nb, int fixedBin, int &pkIn, int &pkOut, int &minSoc) {
  File f = SD.open(path.c_str(), FILE_READ);
  if (!f) return;
  static char buf[2048];
  char line[200];
  int ln = 0, k;
  while ((k = f.read((uint8_t *)buf, sizeof(buf))) > 0) {
    for (int i = 0; i < k; i++) {
      char c = buf[i];
      if (c != '\n') {
        if (ln < (int)sizeof(line) - 1) line[ln++] = c;
        continue;
      }
      line[ln] = 0;
      ln = 0;
      int hh, u, soc, ai, di, ao, dd;
      if (sscanf(line, "%*d-%*d-%*d %d:%*d:%*d,%d,%*[^,],%d,%d,%d,%d,%d", &hh, &u, &soc, &ai, &di, &ao, &dd) != 7 ||
          u != unit)
        continue;
      int b = fixedBin >= 0 ? fixedBin : hh;
      if (b < 0 || b >= nb) continue;
      int in = max(0, ai) + max(0, di), out = max(0, ao) + max(0, dd);
      a[b].in += in / 60.0;
      a[b].out += out / 60.0;
      a[b].inW += in;
      a[b].outW += out;
      a[b].soc += soc;
      a[b].n++;
      pkIn = max(pkIn, in);
      pkOut = max(pkOut, out);
      if (soc >= 0 && soc <= 100 && (minSoc < 0 || soc < minSoc)) minSoc = soc;
    }
    esp_task_wdt_reset();
  }
  f.close();
}
static String bucketsJson(int slot, int p, int y, int m, int d) {
  if (slot < 0 || !sdOk || p < 0 || p > 2 || y < 2000 || y > 2100) return "{\"ok\":false}";
  int nb = p == 0 ? 24 : p == 1 ? 31 : 12;
  static BAcc a[31];
  for (int i = 0; i < 31; i++) a[i] = BAcc();
  int pkIn = 0, pkOut = 0, minSoc = -1;
  char path[48];
  if (p == 0) {
    snprintf(path, sizeof path, "/bluetti/data/%04d/%02d/%04d%02d%02d.csv", y, m, y, m, d);
    bucketsFile(path, slot + 1, a, nb, -1, pkIn, pkOut, minSoc);
  } else {
    for (int mo = (p == 1 ? m : 1); mo <= (p == 1 ? m : 12); mo++)
      for (int dd = 1; dd <= 31; dd++) {
        snprintf(path, sizeof path, "/bluetti/data/%04d/%02d/%04d%02d%02d.csv", y, mo, y, mo, dd);
        if (!SD.exists(path)) continue;
        bucketsFile(path, slot + 1, a, nb, p == 1 ? dd - 1 : mo - 1, pkIn, pkOut, minSoc);
      }
  }
  String j = "{\"ok\":true,\"st\":" + String(slot + 1) + ",\"p\":" + String(p) + ",\"n\":" + String(nb) +
             ",\"pkIn\":" + String(pkIn) + ",\"pkOut\":" + String(pkOut) + ",\"minSoc\":" + String(minSoc);
  const char *names[5] = {"in", "out", "soc", "inW", "outW"};
  for (int f = 0; f < 5; f++) {
    j += String(",\"") + names[f] + "\":[";
    for (int i = 0; i < nb; i++) {
      double v = f == 0 ? a[i].in : f == 1 ? a[i].out
                 : a[i].n == 0 ? (f == 2 ? -1 : 0)
                 : (f == 2 ? a[i].soc : f == 3 ? a[i].inW : a[i].outW) / a[i].n;
      j += String(i ? "," : "") + String(v, 1);
    }
    j += "]";
  }
  return j + "}";
}
static void handleApiCsv() {
  String d = web.arg("d");
  bool ok = d.length() == 8;
  for (size_t i = 0; ok && i < 8; i++) ok = isdigit((unsigned char)d[i]);
  if (!ok || !sdOk) {
    web.send(400, "text/plain", "d=YYYYMMDD required");
    return;
  }
  String path = "/bluetti/data/" + d.substring(0, 4) + "/" + d.substring(4, 6) + "/" + d + ".csv";
  File f = SD.open(path.c_str(), FILE_READ);
  if (!f) {
    web.send(404, "text/plain", "not found");
    return;
  }
  size_t size = f.size();
  long from = web.arg("from").toInt();
  if (from > 0) f.seek(min((size_t)from, size));
  web.sendHeader("X-File-Size", String((unsigned long)size));
  web.sendHeader("Access-Control-Allow-Origin", "*");
  web.sendHeader("Access-Control-Expose-Headers", "X-File-Size");
  web.setContentLength(CONTENT_LENGTH_UNKNOWN);
  web.send(200, "text/csv; charset=utf-8", "");
  static uint8_t buf[2048];
  int k;
  while ((k = f.read(buf, sizeof(buf))) > 0) web.sendContent((const char *)buf, k);
  f.close();
  web.sendContent("");
}
static String cellsJson(int i) {  // asks for the cells for the next 10 s; answers the last ones read
  if (i < 0) return "{\"ok\":false}";
  cellWantAt[i] = millis() | 1;
  Lock l;
  const Status &st = links[i].status;
  String j = "{\"ok\":true,\"st\":" + String(i + 1) + ",\"age\":" +
             String(st.cellAt ? (long)(millis() - st.cellAt) : -1L) + ",\"packV\":" + String(st.packV100) +
             ",\"packI\":" + String(st.packI) + ",\"temp\":" + String(st.packTemp) + ",\"chg\":" +
             String(st.chgState) + ",\"mv\":[";
  for (int k = 0; k < st.cellN; k++) j += String(k ? "," : "") + String(st.cellMv[k]);
  return j + "]}";
}
struct TimeLeft;
static TimeLeft timeLeft(int i);
// everything the Tab5's single-unit screen shows, for one unit
static String unitJson(int i) {
  if (i < 0) return "{\"ok\":false}";
  TimeLeft t = timeLeft(i);
  Lock l;
  Link &L = links[i];
  const Status &st = L.status;
  const Energy &E = L.energy;
  uint32_t now = millis();
  char b[640];
  snprintf(b, sizeof b,
           "{\"ok\":true,\"st\":%d,\"model\":\"%s\",\"connected\":%s,\"soc\":%d,\"temp\":%d,"
           "\"acIn\":%d,\"acOut\":%d,\"dcIn\":%d,\"dcOut\":%d,\"ac\":%d,\"dc\":%d,\"hasLed\":%d,\"led\":%d,"
           "\"remWh\":%d,\"calcPct10\":%d,\"hourIn\":%d,\"hourOut\":%d,\"totIn\":%d,\"totOut\":%d,"
           "\"packV\":%d,\"packI\":%d,\"chg\":%d,\"capWh\":%lu,"
           "\"tlOk\":%d,\"tlSt\":%d,\"tlChg\":%d,\"tlIdle\":%d,\"tlMin\":%d}",
           i + 1, deviceLabel(slots[i]).c_str(), L.st == Link::Live ? "true" : "false", st.soc, st.packTemp,
           st.acIn, st.acOut, st.dcIn, st.dcOut, st.acOn, st.dcOn, st.hasLed ? 1 : 0, st.ledMode,
           E.remValid ? (int)(E.remWh + 0.5f) : -1,
           (E.remValid && capWh[i]) ? (int)(E.remWh * 1000.0f / capWh[i] + 0.5f) : -1,
           (int)(E.hourIn(now) + 0.5f), (int)(E.hourOut(now) + 0.5f), (int)(E.inWh + 0.5f), (int)(E.outWh + 0.5f),
           st.packV100, st.packI, st.chgState, (unsigned long)capWh[i],
           t.ok, t.station, t.charging, t.idle, (int)(t.hours * 60.0f + 0.5f));
  return b;
}
static String unitsJson() {
  // its own address on its Wi-Fi: the Tab5 links to its pages and the PC app collects from it
  String ip = wifiConnected() ? WiFi.localIP().toString() : String("");
  String j = "{\"device\":\"cores3\",\"id\":\"" + deviceId() + "\",\"version\":" + jsonQ(FW_VER) +
             ",\"ip\":\"" + ip + "\",\"host\":\"" + mdnsUsed + "\",\"units\":[";
  bool first = true;
  for (int i = 0; i < MAX_SLOTS; i++) {
    bool valid;
    {
      Lock l;
      valid = slots[i].valid();
    }
    if (!valid) continue;
    j += String(first ? "" : ",") + statusJson(i);
    first = false;
  }
  return j + "]}";
}
static void handleApiUnits() { apiJson(unitsJson()); }


// ---- outside temperature from the weather (Open-Meteo), as on the Tab5 ----
// Home set by postal code (/settings); the place comes from HeartRails Geo once,
// the temperature every 15 minutes, in its own task (no pause on the screen).
static String wxZip;                 // 7 digits, no hyphen
static float wxLat = 0, wxLon = 0;   // from the postal code (saved)
static volatile bool wxKick = false;
static void loadWx() {
  Preferences p;
  p.begin("wx", true);
  wxZip = p.getString("zip", "");
  wxLat = p.getFloat("lat", 0);
  wxLon = p.getFloat("lon", 0);
  p.end();
}
static void saveWx() {
  Preferences p;
  p.begin("wx", false);
  p.putString("zip", wxZip);
  p.putFloat("lat", wxLat);
  p.putFloat("lon", wxLon);
  p.end();
  sdSettingsDirty = true;
}
static bool httpsGet(const String &url, String &out) {
  esp_http_client_config_t cfg = {};
  cfg.url = url.c_str();
  cfg.timeout_ms = 15000;
  cfg.crt_bundle_attach = esp_crt_bundle_attach;
  esp_http_client_handle_t c = esp_http_client_init(&cfg);
  if (!c) return false;
  bool ok = false;
  if (esp_http_client_open(c, 0) == ESP_OK && esp_http_client_fetch_headers(c) >= 0 &&
      esp_http_client_get_status_code(c) == 200) {
    char buf[512];
    int n;
    out = "";
    while ((n = esp_http_client_read(c, buf, sizeof(buf) - 1)) > 0 && out.length() < 8192) {
      buf[n] = 0;
      out += buf;
    }
    ok = out.length() > 0;
  }
  esp_http_client_cleanup(c);
  return ok;
}
static bool jsonNum(const String &j, const char *key, float &v, int from = 0) {
  int k = j.indexOf(String("\"") + key + "\"", from);
  if (k < 0) return false;
  k = j.indexOf(':', k);
  if (k < 0) return false;
  k++;
  while (k < (int)j.length() && (j[k] == ' ' || j[k] == '"')) k++;
  v = j.substring(k).toFloat();
  return true;
}
static void wxTask(void *) {
  for (;;) {
    vTaskDelay(pdMS_TO_TICKS(5000));
    if (!wifiConnected() || (wxZip.length() != 7 && wxLat == 0 && wxLon == 0)) continue;  // home by code or by place
    if (!wxKick && wxAt && millis() - wxAt < 15 * 60000UL) continue;
    if (!wxKick && !wxAt && millis() < 20000) continue;  // let Wi-Fi settle after boot
    wxKick = false;
    String j;
    if (wxLat == 0 && wxLon == 0 && wxZip.length() == 7) {  // the place for this postal code (once)
      float x, y;
      if (httpsGet("https://geoapi.heartrails.com/api/json?method=searchByPostal&postal=" + wxZip, j) &&
          jsonNum(j, "x", x) && jsonNum(j, "y", y)) {
        wxLon = x;
        wxLat = y;
        saveWx();
      } else {
        evLog("weather: postal code not found");
        wxAt = millis();  // try again in 15 min
        continue;
      }
    }
    char url[160];
    snprintf(url, sizeof url, "https://api.open-meteo.com/v1/forecast?latitude=%.5f&longitude=%.5f&current=temperature_2m", wxLat,
             wxLon);
    float t;
    if (httpsGet(url, j) && jsonNum(j, "temperature_2m", t, j.indexOf("\"current\""))) {
      wxTemp10 = (int)lroundf(t * 10);
      requestRender();
    }
    wxAt = millis();
  }
}

static void sdWebRoutes();

static void webBegin() {
  if (webStarted) return;
  web.on("/", handleRoot);
  web.on("/wifi", HTTP_GET, handleWifiForm);
  web.on("/wifi", HTTP_POST, handleWifiSave);
  web.on("/api/ac", [] { handleSwitch(true); });
  web.on("/api/led", [] {  // built-in light: ?m=0..3 (0 off,1 cool,2 warm,3 SOS), ?st optional
    webText(200, setLed(webSlot(), web.arg("m").toInt()));
  });
  web.on("/api/extlight", [] {  // external MOSFET light: ?level=0..10, or ?on=1|0
    int lvl;
    if (web.hasArg("on")) lvl = web.arg("on") == "1" ? extLightLast : 0;
    else lvl = web.arg("level").toInt();
    webText(200, extLightMsg(lvl));
  });
  web.on("/api/dc", [] { handleSwitch(false); });
  web.on("/api/say", [] { webText(200, sayStatus(webSlot())); });
  web.on("/api/status", [] { web.send(200, "application/json", statusJson(webSlot())); });
  web.on("/api/info", HTTP_GET, handleApiInfo);
  web.on("/api/days", HTTP_GET, handleApiDays);
  web.on("/api/csv", HTTP_GET, handleApiCsv);
  web.on("/api/units", HTTP_GET, handleApiUnits);
  web.on("/api/buckets", HTTP_GET, [] {
    int i = webSlot();
    apiJson(bucketsJson(i >= 0 ? i : -1, web.arg("p").toInt(), web.arg("y").toInt(), web.arg("m").toInt(), web.arg("d").toInt()));
  });
  web.on("/api/unit", HTTP_GET, [] {
    int i = webSlot();
    apiJson(unitJson(i >= 0 ? i : -1));
  });
  web.on("/api/cells", HTTP_GET, [] {
    int i = webSlot();
    apiJson(cellsJson(i >= 0 ? i : -1));
  });
  sdWebRoutes();
  web.onNotFound([] { webText(404, "not found"); });
  web.begin();
  webStarted = true;
}

// bring the radio into the state the settings ask for
// Which saved network to start with, as on the Tab5's WI-FI CHOICE.
static int wifiStartNet() {
  int k = wifiPrefNet();
  if (!netSsid(k).length() && wifiPref >= 2) k ^= 1;  // the first choice is not set: the other one
  return k;
}
static void wifiBegin(int k) {
  wifiCur = k;
  WiFi.setAutoReconnect(true);
  WiFi.begin(netSsid(k).c_str(), netPass(k).c_str());
  Serial.printf("[wifi] connecting to network %d\n", k + 1);
  evLog("wifi: connecting to " + wname(k));
}
static void wifiApply() {
  wifiResting = false;
  viaSince = 0;
  wfSeeking = false;
  wfLostAt = 0;
  WiFi.setHostname(MDNS_NAME);
  bool canJoin = wifiOn && netSsid(wifiStartNet()).length();
  if (wifiSetup) {
    WiFi.mode(WIFI_AP_STA);
    WiFi.softAP(SETUP_SSID, SETUP_PASS);
    Serial.printf("[wifi] setup access point %s up\n", SETUP_SSID);
  } else if (canJoin) {
    WiFi.softAPdisconnect(true);
    WiFi.mode(WIFI_STA);
  } else {
    WiFi.disconnect(true);
    WiFi.mode(WIFI_OFF);
    Serial.println("[wifi] off");
    return;
  }
  if (canJoin) {
    WiFi.disconnect(false);  // let go of the old network first: a new one takes effect at once
    wifiBegin(wifiStartNet());
  }
  webBegin();
}

// Disconnect reasons in the history: the start of a run, then every 20th.
static volatile int wifiLastReason = 0;
static int wifiFails = 0;
static const char *wreason(int r) {
  switch (r) {
    case 2: return "auth expired";
    case 15: case 204: return "wrong password?";
    case 201: return "not found";
    case 200: return "signal lost";
    case 202: return "auth failed";
    case 203: return "assoc failed";
    case 8: return "left";
    default: return "other";
  }
}

// Wi-Fi rests a minute after a Tab5 took over, and comes back 2 min after it went.
static void wifiViaTick() {
  static uint32_t goneAt = 0;
  bool awake = wifiAwakeUntil && !due(wifiAwakeUntil);
  if (wifiAwakeUntil && !awake) {
    wifiAwakeUntil = 0;
    if (fwWant) {
      fwWant = false;
      evLog("update: no Wi-Fi within 3 min, not updated");
      showFlash("NO WI-FI: NOT UPDATED");
    }
  }
  ota_state_t os = bluetti_ota_state();
  bool busy = os == OTA_CHECKING || os == OTA_UPDATING || os == OTA_DONE || logSendReq || wifiApplyAt;
  bool must = !wifiVia || !wifiOn || wifiSetup || !paired() || awake || busy;
  if (viaTab5 && linkUp && !must) {
    goneAt = 0;
    if (!viaSince) viaSince = max<uint32_t>(1, millis());
    if (!wifiResting && webStarted && millis() - viaSince > 60000) {
      evLog("wifi: resting, the Tab5 does its work over Bluetooth");
      if (mdnsStarted) MDNS.end();
      mdnsStarted = false;
      mdnsUsed = "";
      WiFi.disconnect(true);
      WiFi.mode(WIFI_OFF);
      lastWifiStatus = WL_DISCONNECTED;
      wifiJoinUntil = 0;
      wifiResting = true;
      requestRender();
    }
    return;
  }
  viaSince = 0;
  if (!wifiResting) {
    goneAt = 0;
    return;
  }
  if (!goneAt) goneAt = max<uint32_t>(1, millis());
  if (must || millis() - goneAt > 120000) {
    evLog(must ? "wifi: on again" : "wifi: on again, no Tab5 for 2 min");
    goneAt = 0;
    wifiApply();
    requestRender();
  }
}
static void wifiLoop() {
  static bool evHooked = false;
  if (!evHooked) {
    evHooked = true;
    WiFi.onEvent([](WiFiEvent_t, WiFiEventInfo_t info) { wifiLastReason = info.wifi_sta_disconnected.reason; },
                 ARDUINO_EVENT_WIFI_STA_DISCONNECTED);
  }
  if (wifiApplyAt && due(wifiApplyAt)) {  // the form was saved: leave setup, join the network
    wifiApplyAt = 0;
    wifiSetup = false;
    wifiApply();
    requestRender();
  }
  wifiViaTick();
  if (!webStarted || wifiResting) return;
  web.handleClient();
  wl_status_t ws = WiFi.status();
  if (fwWant && ws == WL_CONNECTED) {  // asked from the Tab5
    fwWant = false;
    evLog("update: started from the Tab5");
    bluetti_ota_apply();
  }
  if (mdnsRestart) {  // the name changed (registered to / released from a Tab5)
    mdnsRestart = false;
    if (mdnsStarted) MDNS.end();
    mdnsStarted = false;
  }
  static uint32_t mdnsTry = 0;
  if (ws == WL_CONNECTED && !mdnsStarted && millis() - mdnsTry > 10000) {
    mdnsTry = millis();
    // a name another device already answers to gets "-2", "-3"... (shown on the Wi-Fi page)
    if (MDNS.begin(("dpc-" + deviceId()).c_str())) {
      String want = mdnsName(), nm = want;
      for (int n = 2; n <= 9; n++) {
        IPAddress ip = MDNS.queryHost(nm.c_str(), 1000);  // blocks the loop a second, once per join
        if (ip == IPAddress(0, 0, 0, 0) || ip == WiFi.localIP()) break;
        nm = want + "-" + String(n);
      }
      mdns_hostname_set(nm.c_str());
      mdnsUsed = nm;
      if (nm != want) evLog("mdns: " + want + ".local is taken, using " + nm + ".local");
      MDNS.addService("http", "tcp", 80);
      MDNS.addServiceTxt("http", "tcp", "dp", "cores3");
      MDNS.addService("dpcores3", "tcp", 80);  // a Tab5 finds its CoreS3s by this and the id
      MDNS.addServiceTxt("dpcores3", "tcp", "id", deviceId());
      mdnsStarted = true;
    }
  }
  if (!mdnsStarted) mdnsUsed = "";
  if (ws != lastWifiStatus) {
    wl_status_t was = lastWifiStatus;
    lastWifiStatus = ws;
    if (ws == WL_CONNECTED) {
      Serial.printf("[wifi] connected, http://%s/  (http://%s.local/)\n", WiFi.localIP().toString().c_str(), mdnsName().c_str());
      evLog("wifi: joined " + wname(wifiCur) + " ip " + WiFi.localIP().toString() + " rssi " + String(WiFi.RSSI()));
      wifiFails = 0;
      configTzTime("JST-9", "ntp.nict.jp", "pool.ntp.org");  // clock from the network (kept in the RTC)
    }
    if (ws != WL_CONNECTED) {
      Serial.printf("[wifi] link lost (status %d)\n", (int)ws);
      int r = wifiLastReason;
      if (was == WL_CONNECTED) evLog("wifi: lost " + wname(wifiCur) + " (" + wreason(r) + " " + String(r) + ")");
    }
    requestRender();
  }
  // Watchdog: the built-in auto-reconnect sometimes stalls and the screen stays
  // on "connecting". If the link is down for 20 s, restart the connection
  // ourselves (the other saved network when the choice allows), then again
  // every 30 s until it comes back.
  if (ws == WL_CONNECTED) wifiJoinUntil = 0;
  if (ws == WL_CONNECTED || wifiSetup || !wifiOn || !wifiAny()) {
    wfLostAt = 0;
  } else if (!wfLostAt) {
    wfLostAt = millis();
  } else if (!wfSeeking && millis() - wfLostAt > 20000 && millis() - wfKickAt > 30000) {
    wfKickAt = millis();
    wifiFails++;
    int r = wifiLastReason;
    if (wifiFails <= 3 || wifiFails % 20 == 0)
      evLog("wifi: " + wname(wifiCur) + " not joined (" + wreason(r) + " " + String(r) + ") try " + String(wifiFails));
    WiFi.disconnect(false);  // a scan is refused while a join is running
    wfSeeking = WiFi.scanNetworks(true, false, false, 120) == WIFI_SCAN_RUNNING;
    wfSeekAt = millis();
    if (!wfSeeking) wifiBegin(wifiPref >= 2 && netSsid(wifiCur ^ 1).length() ? wifiCur ^ 1 : wifiCur);
  }
  // Which saved network is in range? At home the car's router is not: no point in
  // trying it (each try kept the home one waiting). Both in range: take turns.
  // Neither: take turns too (an iPhone hotspot can hide until it is asked for).
  if (wfSeeking && (wifiSetup || !wifiOn)) wfSeeking = false;  // switched off or to setup meanwhile
  if (wfSeeking) {
    int n = WiFi.scanComplete();
    if (ws == WL_CONNECTED || (n == WIFI_SCAN_RUNNING && millis() - wfSeekAt > 10000)) n = 0;
    if (n != WIFI_SCAN_RUNNING) {
      wfSeeking = false;
      int rssi[2] = {-127, -127};
      for (int i = 0; i < n; i++)
        for (int k = 0; k < 2; k++)
          if (netSsid(k).length() && WiFi.SSID(i) == netSsid(k)) rssi[k] = max(rssi[k], (int)WiFi.RSSI(i));
      WiFi.scanDelete();
      if (ws != WL_CONNECTED) {
        int k = wifiCur, o = k ^ 1;
        if (wifiPref >= 2 && netSsid(o).length() && (rssi[k] == -127 || rssi[o] > -127)) k = o;
        if (wifiFails <= 3 || wifiFails % 20 == 0)
          evLog("wifi: in range: network 1 " + (rssi[0] > -127 ? String(rssi[0]) : String("no")) + ", network 2 " +
                (rssi[1] > -127 ? String(rssi[1]) : String("no")) + " (" + linksText() + ")");
        if (rssi[k] > -127) wifiJoinUntil = millis() + 12000;
        wfKickAt = millis();
        wifiBegin(k);
      }
    }
  }
  // Preferred network back in range (an iPhone hotspot hides after a while):
  // look for it by name every 30 s while on the other one, as on the Tab5.
  static uint32_t scanAt = 0;
  static bool scanning = false;
  int want = wifiPrefNet();
  if (ws == WL_CONNECTED && wifiPref >= 2 && wifiCur != want && netSsid(want).length() && !wifiSetup) {
    if (!scanning && millis() - scanAt > 30000) {
      scanAt = millis();
      scanning = WiFi.scanNetworks(true, false, false, 120, 0, netSsid(want).c_str()) == WIFI_SCAN_RUNNING;
    } else if (scanning) {
      int n = WiFi.scanComplete();
      if (n != WIFI_SCAN_RUNNING) {
        scanning = false;
        bool found = false;
        for (int i = 0; i < n; i++) found |= WiFi.SSID(i) == netSsid(want);
        WiFi.scanDelete();
        if (found) {
          evLog("wifi: " + wname(want) + " is back in range - switching");
          WiFi.disconnect(false);
          wifiBegin(want);
        }
      }
    }
  }
}

static void cancelDcHold(bool hint) {
  if (!dcHolding) return;
  dcHolding = false;
  if (hint) showFlash("HOLD 5S: DC OFF");
  requestRender();
}

// Drives the hold-to-turn-off countdown for DC. Called every loop.
static void updateDcHold() {
  if (!dcHolding) return;
  if (S().dcOn != 1 || !activeLive()) {  // changed elsewhere / link lost
    cancelDcHold(false);
    return;
  }
  if (!(touch.isDown() && curTDC.hit(touch.x(), touch.y()))) {
    sndTap();
    cancelDcHold(true);  // let go too early
    return;
  }
  if (millis() - dcHoldStart >= DC_OFF_HOLD_MS) {
    dcHolding = false;
    toggle(false);  // DC off
    return;
  }
  static uint32_t lastFrame = 0;
  if (millis() - lastFrame > 100) {  // animate the countdown
    lastFrame = millis();
    requestRender();
  }
}

// Main screen: switch to the next registered station (ascending, wraps 4 -> 1).
// All registered stations stay connected, so this only changes what is shown.
static void switchToNextStation() {
  Lock l;
  if (registeredCount() < 2) return;
  sndTap();
  cancelDcHold(false);
  activeSlot = nextSlot(activeSlot);
  saveSlots();
  Serial.printf("[ui] show No.%d %s\n", activeSlot + 1, slots[activeSlot].addr.c_str());
  requestRender();
}

static void openList() {
  sndTap();
  Serial.println("[ui] station list");
  listScroll = 0;
  sbEdit = -1;
  delConfirm = -1;
  listPage = registeredCount() ? PAGE_REG : PAGE_NEAR;
  listOpen = true;
  requestRender();
  send(Cmd::OpenList);
}

// Station list: a tap (release without dragging) at x, y.
static void showPage(ListPage pg) {
  listPage = pg;
  calStep = 0;
  listScroll = 0;
  delConfirm = -1;
  flash = nullptr;
  requestRender();
}

static void wifiApply();

static void listTap(int x, int y) {
  Lock l;
  if (listPage == PAGE_SD) {
    sdPageTap(x, y);
    return;
  }
  if (listPage == PAGE_WIFI && calStep) {
    calTap(x, y);
    return;
  }
  if (listPage == PAGE_WIFI) {
    if (R_TOUCH_BTN.hit(x, y)) {
      sndTap();
      calStep = 1;
      calSumX = calSumY = 0;
      requestRender();
      return;
    }
    if (R_SD_BTN.hit(x, y)) {
      sndTap();
      if (!sdOk) sdMount(false);  // a card put in since boot
      sdUpdateSpace();
      showPage(PAGE_SD);
      return;
    }
    if (R_DONE.hit(x, y)) {  // BACK
      sndTap();
      showPage(PAGE_REG);
    } else if (R_WIFI_TAB5.hit(x, y)) {
      sndTap();
      if (pairPhase == 2) pairAnswer(true);
      else if (pairPhase == 1) pairStop();
      else pairStart();
    } else if (R_WIFI_SETUP.hit(x, y)) {
      sndTap();
      wifiSetup = !wifiSetup;
      wifiApply();
      requestRender();
    } else if (R_WIFI_ONOFF.hit(x, y)) {
      if (!wifiAny()) {
        sndError();
        flash = "SET A NETWORK WITH SETUP";
        flashUntil = millis() + 3000;
      } else {
        sndTap();
        // registered to a Tab5: on (rests while linked) -> always on -> off
        if (paired() && wifiOn && wifiVia) {
          wifiVia = false;
        } else {
          wifiOn = !wifiOn;
          wifiVia = true;
        }
        saveWifi();
        wifiApply();
      }
      requestRender();
    }
    return;
  }
  if (listPage == PAGE_NEAR) {
    if (R_DONE.hit(x, y)) {  // BACK
      sndTap();
      showPage(PAGE_REG);
      return;
    }
    if (x >= LIST_X && y >= LIST_TOP && y < LIST_BOT) {
      int i = (y - LIST_TOP + listScroll) / LIST_ROW;
      if (i < 0 || i >= (int)found.size()) return;
      int already = slotOf(found[i].addr);
      int r = already >= 0 ? already : registerDevice(found[i]);
      static char msg[24];
      if (r < 0) sndError();
      else sndTap();
      if (already >= 0) snprintf(msg, sizeof(msg), "ALREADY No.%d", already + 1);
      else if (r < 0) snprintf(msg, sizeof(msg), "FULL (MAX %d)", slotLimit);
      else snprintf(msg, sizeof(msg), "ADDED AS No.%d", r + 1);
      if (r >= 0 && already < 0) Serial.printf("[ui] registered %s as No.%d\n", found[i].addr.c_str(), r + 1);
      flash = msg;
      flashUntil = millis() + 3000;
      requestRender();
    }
    return;
  }

  // registered page
  if (R_DONE.hit(x, y)) {
    if (registeredCount() == 0) {
      flash = "ADD A STATION FIRST";
      flashUntil = millis() + 3000;
      sndError();
    } else {
      sndTap();
      delConfirm = -1;
      listOpen = false;
      send(Cmd::CloseList);
    }
    requestRender();
    return;
  }
  if (R_WIFI.hit(x, y)) {
    sndTap();
    showPage(PAGE_WIFI);
    return;
  }
  if (R_ADD.hit(x, y)) {
    if (registeredCount() >= slotLimit) {
      static char m[24];
      snprintf(m, sizeof(m), "FULL (MAX %d)", slotLimit);
      flash = m;
      flashUntil = millis() + 3000;
      sndError();
      requestRender();
      return;
    }
    sndTap();
    showPage(PAGE_NEAR);
    return;
  }
  if (x >= REG_X && x < REG_X + REG_W && y >= REG_TOP) {
    int i = (y - REG_TOP + listScroll) / REG_ROW;
    if (i == regRows()) {  // MAX row
      int lim = slotLimit;
      if (x >= MAXROW_PLUS_X - 4) lim++;
      else if (x >= MAXROW_MINUS_X - 4 && x < MAXROW_MINUS_X + MAXROW_BTN_W + 4) lim--;
      else {  // the "MAX n" label: connection counts on / off
        sndTap();
        regDiag = !regDiag;
        requestRender();
        return;
      }
      lim = constrain(lim, max(1, registeredCount()), MAX_SLOTS);
      if (lim == slotLimit) {
        sndError();
        if (lim < MAX_SLOTS && x < MAXROW_PLUS_X - 4) {
          flash = "DELETE ONE FIRST";
          flashUntil = millis() + 3000;
        }
      } else {
        sndTap();
        slotLimit = lim;
        saveSlots();
        Serial.printf("[ui] limit %d\n", slotLimit);
      }
      requestRender();
      return;
    }
    if (i < 0 || i >= regRows()) return;
    if (regDiag) return;  // counts on screen: rows have no buttons
    if (!slots[i].valid()) {  // empty row: go and pick a station
      sndTap();
      showPage(PAGE_NEAR);
      return;
    }
    sndTap();
    if (x >= DEL_X - 3) {
      if (delConfirm == i && millis() < delConfirmUntil) {
        Serial.printf("[ui] delete No.%d\n", i + 1);
        deleteSlot(i);
        delConfirm = -1;
        flash = "DELETED";
      } else {
        delConfirm = i;  // ask for a second tap
        delConfirmUntil = millis() + 3000;
        flash = "TAP OK? TO DELETE";
      }
      flashUntil = millis() + 3000;
    } else if (x >= SET_X - 3) {
      delConfirm = -1;
      sbEdit = i;  // standby watts editor
    } else if (x >= CAP_X - 3) {
      return;  // capacity is automatic: nothing there to press
    } else {
      activeSlot = i;  // shown on the main screen after DONE
      saveSlots();
    }
    requestRender();
  }
}

// ---- touch controller (FT6336U on the CoreS3) ----
// The chip is left at the library's own settings. (Forcing it into active /
// polling mode every 10 s was tried against missed first presses, whose real
// cause was the hit area; it is the prime suspect for the touch freezes.)
static const uint8_t FT_ADDR = 0x38;
static void touchKeepAwake() {  // re-run the library's own touch setup
  auto *t = M5.Display.touch();
  if (t) t->init();
}

static const char *FW_VERSION = "BLUETTI CoreS3 fw " FW_VER " (register dump: D key or hold the % area 3 s)";

static const char *ledName(int m) {
  return m == 0 ? "消灯" : m == 1 ? "クールホワイト" : m == 2 ? "暖色" : m == 3 ? "SOS" : "不明";
}
// set the built-in light (register 2007) on stations that have one
static String setLed(int i, int mode) {
  Lock l;
  if (i == -2) return "その号機は登録されていません";
  if (i < 0) return "機器が登録されていません";
  if (mode < 0 || mode > 3) return "照明の値が不正です";
  Link &L = links[i];
  if (L.st != Link::Live) return stationName(i) + " に接続していません";
  if (!L.status.hasLed) return stationName(i) + " に内蔵照明はありません";
  if (L.busyLed) return "前の照明の操作を送信中です";
  if (L.status.ledMode == mode) return String("照明はすでに") + ledName(mode) + "です";
  int was = L.status.ledMode;
  L.status.ledMode = mode;
  L.busyLed = true;
  sndTap();
  send(Cmd::Toggle, i, REG_LED, mode, was);
  const char *ascii = mode == 1 ? "LIGHT COOL" : mode == 2 ? "LIGHT WARM" : mode == 3 ? "LIGHT SOS" : "LIGHT OFF";
  showFlash(ascii);  // header font has no Japanese, so keep the on-screen flash ASCII
  requestRender();
  return stationName(i) + " の照明を" + ledName(mode) + "にしました";
}

static void startDump() {
  if (activeSlot < 0 || !activeLive()) {
    Serial.println("[dump] the station on screen is not connected");
    sndError();
    showFlash("NOT CONNECTED");
    return;
  }
  Serial.printf("[dump] starting for No.%d, keep hands off the buttons (a press stops it)\n", activeSlot + 1);
  sndTap();
  showFlash("READING ALL REGS");
  send(Cmd::Dump, activeSlot);
}

// Hard reset of the touch chip (its reset line is P0_0 of the AW9523 IO
// expander on the CoreS3), then the settings above again.
static const uint8_t AW9523_ADDR = 0x58;
static void touchReset(const char *why) {
  uint8_t out = 0;
  // only touch bit 0 of the expander's port 0; if its current value can't be
  // read, leave it alone (writing a wrong value would hit other lines on that port)
  if (!M5.In_I2C.readRegister(AW9523_ADDR, 0x02, &out, 1, 400000)) {
    Serial.printf("[touch] reset skipped (%s): IO expander not readable\n", why);
    touchKeepAwake();
    return;
  }
  Serial.printf("[touch] resetting the touch chip (%s), port0=0x%02x\n", why, out);
  M5.In_I2C.writeRegister8(AW9523_ADDR, 0x02, out & ~0x01, 400000);  // TP_RST low
  delay(20);
  M5.In_I2C.writeRegister8(AW9523_ADDR, 0x02, out | 0x01, 400000);   // release
  delay(300);
  touchKeepAwake();
}

// Every 10 s: check that the touch chip still answers, re-apply its settings.
static void touchHealth() {
  static uint8_t silent = 0;
  uint8_t id = 0;
  if (!M5.In_I2C.readRegister(FT_ADDR, 0xA8, &id, 1, 400000)) {  // vendor id
    Serial.println("[touch] chip did not answer");
    if (++silent >= 2) {
      silent = 0;
      touchReset("chip not answering");
    }
    return;
  }
  silent = 0;
}

static bool waitForNoTouch = false;  // after a touch reset: ignore input until the glass is clear

static void handleInput() {
  int16_t tx, ty, rx, ry;
  bool moved;
  touch.update();
  if (waitForNoTouch) {  // drop everything the (possibly phantom) press produces
    if (!M5.Touch.getDetail().isPressed()) waitForNoTouch = false;
    touch.reset();
  }
  bool tapped = touch.takeTap(tx, ty);
  bool released = touch.takeRelease(rx, ry, moved);
  static bool swallowRelease = false;  // the touch that woke the screen does nothing else
  bool onList = listOpen;

  if (M5.BtnPWR.wasClicked()) {  // power button: screen on/off
    sndTap();
    const auto &d = M5.Touch.getDetail();
    Serial.printf("[touch] PWR: screen %s, touch count %d, pressed %d, ui down %d\n", screenOn ? "off" : "on",
                  (int)M5.Touch.getCount(), (int)d.isPressed(), (int)touch.isDown());
    setScreen(!screenOn);
    if (screenOn) {  // turning the screen on also restarts touch handling
      touch.reset();
      touchKeepAwake();  // re-run the touch setup on every screen-on (software only)
      swallowRelease = false;
      cancelDcHold(false);
    }
    return;
  }
  // a touch that never ends (stuck controller / something lying on the glass)
  // would block every tap: forget it after 20 s
  if (touch.isDown() && touch.heldMs() > 20000) {
    Serial.println("[touch] stuck pressed for 20 s, resetting touch");
    touch.reset();
    touchReset("stuck press");
    waitForNoTouch = true;  // a phantom press must not turn into a tap
    cancelDcHold(false);
    return;
  }
  if (screenOn && splashUntil && (tapped || released)) {  // taps during the splash do nothing
    swallowRelease = false;
    return;
  }
  if (!screenOn && tapped) {  // first tap only wakes the screen
    sndTap();
    setScreen(true);
    swallowRelease = true;
    return;
  }
  if (released && swallowRelease) {
    swallowRelease = false;
    return;
  }

  if (onList && sbEdit >= 0) {  // standby editor: act on press, repeat while held
    static uint32_t nextRepeat = 0;
    if (tapped) {
      standbyPress(tx, ty, false);
      nextRepeat = millis() + 500;
    } else if (touch.isDown() && !touch.dragging() && due(nextRepeat)) {
      standbyPress(touch.x(), touch.y(), true);
      nextRepeat = millis() + 120;
    }
    return;
  }
  if (onList) {
    // drag the nearby list; act on taps when the finger lifts
    static int scrollAtPress = 0;
    static bool pressInList = false;
    if (tapped) {
      pressInList = (listPage == PAGE_NEAR && ty >= LIST_TOP) || (listPage == PAGE_REG && ty >= REG_TOP);
      scrollAtPress = listScroll;
    }
    if (pressInList && touch.dragging()) {
      int sc = constrain(scrollAtPress - (touch.y() - touch.startY()), 0,
                         listPage == PAGE_REG ? regMaxScroll() : listMaxScroll());
      if (sc != listScroll) {
        listScroll = sc;
        requestRender();
      }
    }
    if (released && !moved) listTap(rx, ry);
    return;
  }

  // main screen. The header acts on release (tap) or after a 2 s hold (list).
  static bool headPress = false, headHoldFired = false;
  static bool socPress = false, socHoldFired = false;
  if (tapped) {
    socPress = ty >= 40 && ty < 166;  // big % / watts area
    socHoldFired = false;
    Serial.printf("[touch] %d,%d at %lu ms\n", tx, ty, (unsigned long)millis());
    headPress = R_HEAD.hit(tx, ty);
    headHoldFired = false;
    if (T_ENERGY.hit(tx, ty) && !headPress) {
      sndTap();
      energyMode = (energyMode + 1) % EM_COUNT;  // 1H -> TOTAL -> REMAIN -> TIME -> CLOCK -> BATT
      saveEnergyMode();
      requestRender();
    } else if (curHasPack && curTLED.hit(tx, ty) && A()) {
      sndTap();
      int n = S().packCount, c = A()->selPack > 0 ? A()->selPack : (S().packCur > 0 ? S().packCur : 1);
      A()->selPack = c % n + 1;  // 1 -> 2 -> ... -> n -> 1; the BLE task writes R3006
      A()->nextPoll = millis();
      requestRender();
    } else if (curHasLed && curTLED.hit(tx, ty)) {
      int m = S().ledMode;
      Serial.printf("[ui] LIGHT tap, mode %d -> %d\n", m, (m + 1) & 3);
      setLed(activeSlot, (m >= 0 ? (m + 1) & 3 : 1));  // off->cool->warm->SOS->off
    } else if (curTAC.hit(tx, ty)) {
      toggle(true);
    } else if (curTDC.hit(tx, ty)) {
      if (S().dcOn == 1 && activeLive() && !A()->busyDC && !S().cgKind) {
        sndTap();
        dcHolding = true;  // DC off needs a 5 s hold
        dcHoldStart = millis();
        requestRender();
      } else {
        toggle(false);  // DC on
      }
    }
  }
  if (headPress && !headHoldFired && touch.isDown() && touch.heldMs() >= HEAD_HOLD_MS) {
    headHoldFired = true;
    openList();
  }
  if (socPress && !socHoldFired && touch.isDown() && !touch.dragging() && touch.heldMs() >= 3000) {
    socHoldFired = true;
    startDump();
  }
  if (released) {
    socPress = false;
    if (headPress && !headHoldFired && !moved) switchToNextStation();
    headPress = false;
  }
  updateDcHold();
}

static uint32_t restartAt = 0;  // reboot after a restore (once the answer has been sent)

// ======================================================================
// microSD card: settings backup, energy backup, data log, clock
// ----------------------------------------------------------------------
// Files on the card (FAT32):
//   /bluetti/settings.txt       every setting as key=value lines (rewritten a
//                               moment after any setting changes; editable on a PC)
//   /bluetti/energy.txt         energy meters (rewritten with the 5-minute save)
//   /bluetti/log/YYYYMMDD.csv   one line per connected station per minute
// When the flash has no registered station (new chip, or the installer was
// used) and the card holds settings.txt, everything is restored at boot.
// All card access happens on the UI loop (same task as the display, which
// shares the SPI bus with the card).
// ======================================================================
static const int SD_CS = 4;
static const char *SD_DIR = "/bluetti";
static const char *SD_SETTINGS = "/bluetti/settings.txt";
static const uint32_t LOG_INTERVAL_MS = 60000;
static const uint32_t SD_RETRY_MS = 300000;  // no card: look again every 5 min (or when an SD page is opened)
static String sdLastBackup = "-";
static uint32_t sdDirtySince = 0;
static volatile bool ntpSynced = false;  // set by the SNTP callback

// ---- clock (RTC on the CoreS3 keeps time while powered off) ----
static bool clockValid() { return time(nullptr) > 1700000000; }

static String clockText(const char *fmt) {
  if (!clockValid()) return "-";
  time_t e = time(nullptr);
  tm t;
  localtime_r(&e, &t);
  char b[32];
  strftime(b, sizeof b, fmt, &t);
  return b;
}

static void clockFromRtc() {
  setenv("TZ", "JST-9", 1);
  tzset();
  if (!M5.Rtc.isEnabled()) return;
  auto dt = M5.Rtc.getDateTime();
  if (dt.date.year < 2024) {
    Serial.println("[time] RTC not set yet");
    return;
  }
  tm t = {};
  t.tm_year = dt.date.year - 1900;
  t.tm_mon = dt.date.month - 1;
  t.tm_mday = dt.date.date;
  t.tm_hour = dt.time.hours;
  t.tm_min = dt.time.minutes;
  t.tm_sec = dt.time.seconds;
  time_t e = mktime(&t);
  timeval tv = {e, 0};
  settimeofday(&tv, nullptr);
  Serial.printf("[time] from RTC: %s\n", clockText("%Y-%m-%d %H:%M:%S").c_str());
}

static void clockToRtc() {
  if (!clockValid() || !M5.Rtc.isEnabled()) return;
  time_t e = time(nullptr);
  tm t;
  localtime_r(&e, &t);
  m5::rtc_datetime_t dt;
  dt.date.year = t.tm_year + 1900;
  dt.date.month = t.tm_mon + 1;
  dt.date.date = t.tm_mday;
  dt.date.weekDay = t.tm_wday;
  dt.time.hours = t.tm_hour;
  dt.time.minutes = t.tm_min;
  dt.time.seconds = t.tm_sec;
  M5.Rtc.setDateTime(dt);
}

static void clockSet(time_t e, const char *from) {
  if (e < 1700000000) return;
  timeval tv = {e, 0};
  settimeofday(&tv, nullptr);
  clockToRtc();
  Serial.printf("[time] set from %s: %s\n", from, clockText("%Y-%m-%d %H:%M:%S").c_str());
}

static void onNtpSync(struct timeval *) { ntpSynced = true; }

// ---- card ----
static void sdFail(const char *what) {
  Serial.printf("[sd] %s failed, card released\n", what);
  sdOk = false;
  SD.end();
}

static bool sdMount(bool formatIfUnreadable) {
  SPI.begin(36, 35, 37, SD_CS);
  sdOk = SD.begin(SD_CS, SPI, 25000000, "/sd", 5, formatIfUnreadable);
  if (sdOk && SD.cardType() == CARD_NONE) {
    SD.end();
    sdOk = false;
  }
  if (sdOk) {
    SD.mkdir(SD_DIR);
    SD.mkdir(SD_LOGDIR);
    SD.mkdir("/bluetti/logs");
    SD.mkdir("/bluetti/data");
  }
  Serial.printf("[sd] %s\n", sdOk ? "card ready" : "no card");
  return sdOk;
}

static bool sdWriteFile(const char *path, const String &text) {
  if (!sdOk) return false;
  String tmp = String(path) + ".tmp";
  File f = SD.open(tmp.c_str(), FILE_WRITE);
  if (!f) {
    sdFail("write");
    return false;
  }
  f.print(text);
  f.close();
  SD.remove(path);
  SD.rename(tmp.c_str(), path);
  return true;
}

struct KV {
  String k, v;
};

static bool sdReadKV(const char *path, std::vector<KV> &out) {
  out.clear();
  if (!sdOk || !SD.exists(path)) return false;
  File f = SD.open(path, FILE_READ);
  if (!f) return false;
  while (f.available()) {
    String line = f.readStringUntil('\n');
    line.trim();
    if (!line.length() || line[0] == '#') continue;
    int eq = line.indexOf('=');
    if (eq <= 0) continue;
    out.push_back({line.substring(0, eq), line.substring(eq + 1)});
  }
  f.close();
  return true;
}

static String kvGet(const std::vector<KV> &v, const String &k, const String &def = "") {
  for (auto &e : v)
    if (e.k == k) return e.v;
  return def;
}

static String settingsText() {
  String s = "# BLUETTI CoreS3 settings - written automatically, can be edited on a PC\n";
  s += "# " + clockText("%Y-%m-%d %H:%M:%S") + "\nversion=1\n";
  {
    Lock l;
    for (int i = 0; i < MAX_SLOTS; i++) {
      String p = "slot" + String(i + 1) + ".";
      s += p + "addr=" + slots[i].addr + "\n";
      s += p + "type=" + String((int)slots[i].type) + "\n";
      s += p + "name=" + slots[i].name + "\n";
      s += p + "sbac=" + String((int)sbAC[i]) + "\n";
      s += p + "sbdc=" + String((int)sbDC[i]) + "\n";
    }
    s += "active=" + String(activeSlot + 1) + "\n";
    s += "maxunits=" + String(slotLimit) + "\n";       // MAX on the REGISTERED page (1-9)
    s += "charger1.type=" + String(cg1Type) + "\n";   // Charger 1 A/B choices (bits, /charger page)
  }
  s += "emode=" + String((int)energyMode) + "\n";
  s += "bright=" + String((int)brightMode) + "\n";
  s += "ui.lang=" + String(uiLang) + "\n";
  s += "ui.touch=" + String(touchHold) + "\n";
  s += "ui.look=" + String(uiLook) + "\n";
  s += "ui.vol=" + String(sndVol) + "\n";
  s += "log.nick=" + logNick + "\n";          // the name the logs are sent under
  s += "log.auto=" + String(logAuto ? 1 : 0) + "\n";
  if (wxZip.length()) s += "weather.zip=" + wxZip + "\n";
  s += "wifi.ssid=" + wifiSsid + "\n";
  s += "wifi.pass=" + wifiPass + "\n";
  s += "wifi.on=" + String(wifiOn ? 1 : 0) + "\n";
  s += "wifi.ssid2=" + wifiSsid2 + "\n";
  s += "wifi.pass2=" + wifiPass2 + "\n";
  s += "wifi.pref=" + String(wifiPref) + "\n";
  s += "wifi.via=" + String(wifiVia ? 1 : 0) + "\n";
  for (int k = 0; k < SC_MAX; k++) {
    if (!scUrl[k].length()) continue;
    s += "shortcut" + String(k + 1) + ".name=" + scName[k] + "\n";
    s += "shortcut" + String(k + 1) + ".url=" + scUrl[k] + "\n";
  }
  return s;
}

static String energyText() {
  String s = "# BLUETTI CoreS3 energy meters - written automatically\n";
  Lock l;
  for (int i = 0; i < MAX_SLOTS; i++) {
    const Energy &E = links[i].energy;
    String p = "slot" + String(i + 1) + ".";
    s += p + "addr=" + links[i].dev.addr + "\n";
    s += p + "in=" + String(E.inWh, 2) + "\n";
    s += p + "out=" + String(E.outWh, 2) + "\n";
    s += p + "soc=" + String(E.lastSoc) + "\n";
    s += p + "rem=" + String(E.remWh, 2) + "\n";
    s += p + "flags=" + String((E.remValid ? 1 : 0) | (E.remEst ? 2 : 0)) + "\n";
  }
  return s;
}

// write whatever changed (settings: 2 s after the last change)
static void sdFlush(bool now = false) {
  if (!sdOk) return;
  if (sdSettingsDirty) {
    if (!sdDirtySince) sdDirtySince = millis();
    if (now || millis() - sdDirtySince > 2000) {
      sdSettingsDirty = false;
      sdDirtySince = 0;
      if (sdWriteFile(SD_SETTINGS, settingsText())) {
        sdLastBackup = clockText("%m/%d %H:%M");
        if (sdLastBackup == "-") sdLastBackup = "OK";
        Serial.println("[sd] settings saved");
      }
    }
  }
  if (sdEnergyDirty) {
    sdEnergyDirty = false;
    sdWriteFile(SD_ENERGY, energyText());
  }
}

static bool sdHasSettings() {
  std::vector<KV> kv;
  if (!sdReadKV(SD_SETTINGS, kv)) return false;
  for (int i = 0; i < MAX_SLOTS; i++)
    if (kvGet(kv, "slot" + String(i + 1) + ".addr").length()) return true;
  return false;
}

// card -> flash. Returns false if the card has no settings.
static bool sdRestore() {
  std::vector<KV> kv;
  if (!sdReadKV(SD_SETTINGS, kv)) return false;
  {
    Lock l;
    for (int i = 0; i < MAX_SLOTS; i++) {
      String p = "slot" + String(i + 1) + ".";
      slots[i] = Device();
      slots[i].addr = kvGet(kv, p + "addr");
      slots[i].type = kvGet(kv, p + "type", "0").toInt();
      slots[i].name = kvGet(kv, p + "name");
      capWh[i] = capDefaultFor(slots[i].name);  // automatic; a saved "cap" is ignored
      sbAC[i] = constrain((int)kvGet(kv, p + "sbac", String(SB_AC_DEFAULT)).toInt(), 0, (int)SB_MAX);
      sbDC[i] = constrain((int)kvGet(kv, p + "sbdc", String(SB_DC_DEFAULT)).toInt(), 0, (int)SB_MAX);
    }
    activeSlot = kvGet(kv, "active", "0").toInt() - 1;
    if (activeSlot < 0 || activeSlot >= MAX_SLOTS || !slots[activeSlot].valid()) activeSlot = nextSlot(-1);
    // older backups have no maxunits: the full 9; never below what is registered
    slotLimit = constrain((int)kvGet(kv, "maxunits", String(MAX_SLOTS)).toInt(), max(1, registeredCount()), MAX_SLOTS);
    cg1Type = kvGet(kv, "charger1.type", "0").toInt() & 7;
    saveSlots();
    for (int i = 0; i < MAX_SLOTS; i++) saveStandby(i);
  }
  energyMode = constrain((int)kvGet(kv, "emode", "0").toInt(), 0, EM_COUNT - 1);
  saveEnergyMode();
  brightMode = constrain((int)kvGet(kv, "bright", "0").toInt(), 0, BR_COUNT - 1);
  saveBrightMode();
  uiLang = kvGet(kv, "ui.lang", "0").toInt() ? 1 : 0;
  touchHold = constrain((int)kvGet(kv, "ui.touch", "0").toInt(), 0, 2);
  uiLook = constrain((int)kvGet(kv, "ui.look", "0").toInt(), 0, 2);
  applyLook();
  sndVol = constrain((int)kvGet(kv, "ui.vol", "5").toInt(), 0, 10);
  applyVol();
  saveVol();
  if (kvGet(kv, "log.auto").length()) {  // backups from before 2026-12-23b have no log lines: keep what is set
    String nk = kvGet(kv, "log.nick");
    nk.trim();
    logNick = nk.substring(0, 20);
    logAuto = kvGet(kv, "log.auto", "0").toInt() != 0;
    saveLogPrefs();
  }
  if (kvGet(kv, "weather.zip").length() == 7 && kvGet(kv, "weather.zip") != wxZip) {
    wxZip = kvGet(kv, "weather.zip");
    wxLat = wxLon = 0;
    saveWx();
  }
  {
    Preferences p;
    p.begin("ui", false);
    p.putUChar("lang", uiLang);
    p.putUChar("touch", touchHold);
    p.putUChar("look", uiLook);
    p.end();
  }
  if (kvGet(kv, "wifi.ssid").length() || kvGet(kv, "wifi.ssid2").length()) {
    wifiSsid = kvGet(kv, "wifi.ssid");
    wifiPass = kvGet(kv, "wifi.pass");
    wifiSsid2 = kvGet(kv, "wifi.ssid2");
    wifiPass2 = kvGet(kv, "wifi.pass2");
    wifiPref = constrain((int)kvGet(kv, "wifi.pref", "0").toInt(), 0, 3);
    wifiOn = kvGet(kv, "wifi.on", "0") == "1";
    wifiVia = kvGet(kv, "wifi.via", "1") == "1";
    saveWifi();
  }
  for (int k = 0; k < SC_MAX; k++) {
    scName[k] = kvGet(kv, "shortcut" + String(k + 1) + ".name");
    scUrl[k] = kvGet(kv, "shortcut" + String(k + 1) + ".url");
  }
  saveShortcuts();

  // energy meters: straight into the flash area the BLE side loads from
  std::vector<KV> ev;
  if (sdReadKV(SD_ENERGY, ev)) {
    Preferences p;
    p.begin("energy", false);
    for (int i = 0; i < MAX_SLOTS; i++) {
      String s = "slot" + String(i + 1) + ".", k = String(i);
      String addr = kvGet(ev, s + "addr");
      if (!addr.length() || addr != slots[i].addr) continue;
      p.putString(("a" + k).c_str(), addr);
      p.putFloat(("i" + k).c_str(), kvGet(ev, s + "in", "0").toFloat());
      p.putFloat(("o" + k).c_str(), kvGet(ev, s + "out", "0").toFloat());
      p.putInt(("s" + k).c_str(), kvGet(ev, s + "soc", "-1").toInt());
      p.putFloat(("r" + k).c_str(), kvGet(ev, s + "rem", "0").toFloat());
      p.putInt(("f" + k).c_str(), kvGet(ev, s + "flags", "0").toInt());
    }
    p.end();
  }
  sdSettingsDirty = false;  // the card already says this
  Serial.println("[sd] settings restored from the card");
  return true;
}

// everything on the card is deleted (a readable card keeps its FAT32 format);
// a card that can't be read at all is formatted as FAT
static bool sdFormat() {
  if (sdOk) {
    for (int pass = 0; pass < 8; pass++) {  // delete the deepest entries first, folder by folder
      std::vector<String> files, dirs;
      std::vector<String> todo = {"/"};
      while (!todo.empty()) {
        String d = todo.back();
        todo.pop_back();
        File dir = SD.open(d.c_str());
        if (!dir) continue;
        File e;
        while ((e = dir.openNextFile())) {
          String p = e.path();
          if (e.isDirectory()) {
            dirs.push_back(p);
            todo.push_back(p);
          } else {
            files.push_back(p);
          }
          e.close();
          esp_task_wdt_reset();
        }
        dir.close();
      }
      if (files.empty() && dirs.empty()) break;
      for (auto &f : files) SD.remove(f.c_str());
      for (int i = (int)dirs.size() - 1; i >= 0; i--) SD.rmdir(dirs[i].c_str());
    }
  } else {
    SD.end();
    sdMount(true);
  }
  if (!sdOk) return false;
  SD.mkdir(SD_DIR);
  SD.mkdir(SD_LOGDIR);
  sdSettingsDirty = sdEnergyDirty = true;  // write the current settings straight back
  sdFlush(true);
  sdUpdateSpace();
  Serial.println("[sd] card cleared");
  return true;
}

// free-space figures can take a while on a big card: worked out on demand, then cached
static String sdSpace = "-";
static void sdUpdateSpace() {
  if (!sdOk) {
    sdSpace = "-";
    return;
  }
  uint64_t used = SD.usedBytes() / (1024 * 1024), total = SD.totalBytes() / (1024 * 1024);
  sdSpace = String((unsigned long)used) + " / " + String((unsigned long)total) + " MB";
}
static String sdSpaceText() { return sdSpace; }

// one line per connected station each minute
static void sdLogTick() {
  static uint32_t last = 0;
  if (millis() - last < LOG_INTERVAL_MS) return;
  last = millis();
  if (!sdOk) return;
  String lines;
  {
    Lock l;
    String t = clockValid() ? clockText("%Y-%m-%d %H:%M:%S") : String("");
    for (int i = 0; i < MAX_SLOTS; i++) {
      Link &L = links[i];
      if (L.st != Link::Live || !L.status.valid) continue;
      const Status &st = L.status;
      const Energy &E = L.energy;
      char b[260];
      // columns after calc_pct come from the station's battery registers (100-105, 6005)
      float v = st.packV100 >= 0 ? st.packV100 / 100.0f : -1, a = st.packI >= 0 ? st.packI / 10.0f : -1;
      int bw = (v >= 0 && a >= 0) ? (int)(v * a + 0.5f) : -1;
      snprintf(b, sizeof b, "%s,%lu,%d,%s,%s,%d,%d,%d,%d,%d,%d,%d,%.0f,%.1f,%.2f,%.1f,%d,%d,%d,%d,%d,%d\n", t.c_str(),
               (unsigned long)(millis() / 60000), i + 1, deviceLabel(slots[i]).c_str(), slots[i].addr.c_str(), st.soc,
               st.acIn, st.acOut, st.dcIn, st.dcOut, st.acOn, st.dcOn, E.remValid ? E.remWh : -1.0f,
               (E.remValid && capWh[i]) ? E.remWh * 100.0f / capWh[i] : -1.0f, v, a, bw, st.chgState, st.minFull,
               st.minEmpty, st.packSoc, st.packTemp > -100 ? st.packTemp : -99);
      lines += b;
    }
  }
  if (!lines.length()) return;
  String fn = String(SD_LOGDIR) + "/" + (clockValid() ? clockText("%Y%m%d") : String("notime")) + ".csv";
  bool isNew = !SD.exists(fn.c_str());
  File f = SD.open(fn.c_str(), FILE_APPEND);
  if (!f) {
    sdFail("log");
    return;
  }
  if (isNew)
    f.print("time,uptime_min,station,model,address,soc,ac_in_w,ac_out_w,dc_in_w,dc_out_w,ac_on,dc_on,remain_wh,calc_pct,"
            "batt_v,batt_a,batt_w,state,min_to_full,min_to_empty,pack_soc,pack_temp_c\n");
  f.print(lines);
  f.close();
  // the same minute in the Tab5's columns (DATA/YYYY/MM/YYYYMMDD.csv): what the
  // Windows app DisplayPlusCollector reads through /api/csv
  if (clockValid()) {
    String y = clockText("%Y"), m = clockText("%m"), d = clockText("%Y%m%d");
    SD.mkdir("/bluetti/data");
    String dir = String("/bluetti/data/") + y;
    SD.mkdir(dir.c_str());
    dir += "/" + m;
    SD.mkdir(dir.c_str());
    String fn2 = dir + "/" + d + ".csv";
    bool isNew2 = !SD.exists(fn2.c_str());
    String rows;
    {
      Lock l;
      String t = clockText("%Y-%m-%d %H:%M");
      for (int i = 0; i < MAX_SLOTS; i++) {
        Link &L = links[i];
        if (L.st != Link::Live || !L.status.valid) continue;
        const Status &st = L.status;
        char b[200];
        snprintf(b, sizeof b, "%s,%d,%s,%d,%d,%d,%d,%d,%.2f,%.1f,%d,%.0f\n", t.c_str(), i + 1, st.model.c_str(), st.soc,
                 st.acIn, st.dcIn, st.acOut, st.dcOut, st.packV100 >= 0 ? st.packV100 / 100.0f : 0.0f,
                 st.packI >= 0 ? st.packI / 10.0f : 0.0f, st.packTemp > -100 ? st.packTemp : 0,
                 L.energy.remValid ? L.energy.remWh : 0.0f);
        rows += b;
      }
    }
    File g = SD.open(fn2.c_str(), FILE_APPEND);
    if (g) {
      if (isNew2) g.print("time,unit,model,soc,ac_in,dc_in,ac_out,dc_out,pack_v,pack_a,temp_c,rem_wh\n");
      g.print(rows);
      g.close();
    }
  }
}

static void sdLoop() {
  static uint32_t lastTry = 0;
  if (!sdOk && millis() - lastTry > SD_RETRY_MS) {  // card put in later
    lastTry = millis();
    if (sdMount(false)) {
      sdSettingsDirty = sdEnergyDirty = true;
      requestRender();
    }
  }
  if (ntpSynced) {  // network time arrived: keep it in the RTC too
    ntpSynced = false;
    clockToRtc();
    Serial.printf("[time] from the network: %s\n", clockText("%Y-%m-%d %H:%M:%S").c_str());
  }
  sdFlush();
  sdLogTick();
  // operation history: append what has been logged since the last pass
  if (sdOk && !evPending.empty()) {
    std::vector<String> lines;
    {
      Lock l;
      lines.swap(evPending);
    }
    SD.mkdir("/bluetti/logs");
    File f = SD.open(SD_EVENTS, FILE_APPEND);
    if (f) {
      if (f.size() > 512 * 1024) {  // keep it small: start over (the old one kept as .OLD)
        f.close();
        SD.remove(SD_EVENTS_OLD);
        SD.rename(SD_EVENTS, SD_EVENTS_OLD);
        f = SD.open(SD_EVENTS, FILE_APPEND);
      }
      for (auto &t : lines) f.println(t);
      f.close();
    }
  }
}

// ---- device screen: SD page (WI-FI page > SD) ----
static const Rect R_SD_BACKUP = {6, 190, 98, 44}, R_SD_RESTORE = {111, 190, 98, 44}, R_SD_FORMAT = {216, 190, 98, 44};
static int sdConfirm = 0;  // 1 = restore, 2 = format: waiting for the second tap
static uint32_t sdConfirmUntil = 0;

static void renderSd() {
  drawListHeader("SD CARD", nullptr);
  drawHeaderButton(R_DONE, "BACK", C_OFF, C_TEXT);
  drawListFlash();
  canvas.fillRoundRect(6, 40, 308, 142, 8, C_CARD);
  String rows[5][2] = {{"CARD", sdOk ? "READY" : "NONE"},
                       {"SPACE", sdSpaceText()},
                       {"CLOCK", clockText()},
                       {"BACKUP", sdOk ? sdLastBackup : String("-")},
                       {"LOG", sdOk ? String("EVERY 1 MIN") : String("-")}};
  for (int i = 0; i < 5; i++) {
    int y = 56 + i * 26;
    canvas.setFont(&fLbl.font);
    canvas.setTextColor(C_SUB);
    canvas.setTextDatum(textdatum_t::middle_left);
    drawT(rows[i][0], 16, y);
    canvas.setFont(&fHdr.font);
    canvas.setTextColor(i == 0 && sdOk ? C_GREEN : C_TEXT);
    drawT(rows[i][1], 110, y);
  }
  bool armed = millis() < sdConfirmUntil;
  canvas.setFont(&fHdr.font);
  drawHeaderButton(R_SD_BACKUP, "BACKUP", sdOk ? C_BLUE : C_OFF, sdOk ? C_TEXT : C_SUB);
  drawHeaderButton(R_SD_RESTORE, armed && sdConfirm == 1 ? "OK?" : "RESTORE", armed && sdConfirm == 1 ? C_AMBER : C_OFF,
                   sdOk ? C_TEXT : C_SUB);
  drawHeaderButton(R_SD_FORMAT, armed && sdConfirm == 2 ? "OK?" : "FORMAT", armed && sdConfirm == 2 ? C_RED : C_OFF,
                   C_TEXT);
}

static void sdPageTap(int x, int y) {
  bool armed = millis() < sdConfirmUntil;
  if (R_DONE.hit(x, y)) {
    sndTap();
    sdConfirm = 0;
    showPage(PAGE_WIFI);
    return;
  }
  if (R_SD_BACKUP.hit(x, y)) {
    if (!sdOk) {
      sndError();
      flash = "NO SD CARD";
    } else {
      sndTap();
      sdSettingsDirty = sdEnergyDirty = true;
      sdFlush(true);
      flash = sdOk ? "BACKED UP" : "SD WRITE FAILED";
    }
  } else if (R_SD_RESTORE.hit(x, y)) {
    if (!sdOk || !sdHasSettings()) {
      sndError();
      flash = "NO BACKUP ON SD";
    } else if (armed && sdConfirm == 1) {
      sndTap();
      sdRestore();
      flash = "RESTORED: RESTARTING";
      restartAt = millis() + 1500;
    } else {
      sndTap();
      sdConfirm = 1;
      sdConfirmUntil = millis() + 3000;
      flash = "TAP OK? TO RESTORE";
    }
  } else if (R_SD_FORMAT.hit(x, y)) {
    if (armed && sdConfirm == 2) {
      sndTap();
      flash = sdFormat() ? "SD CLEARED" : "FORMAT FAILED";
      sdConfirm = 0;
    } else {
      sndTap();
      sdConfirm = 2;
      sdConfirmUntil = millis() + 3000;
      flash = "TAP OK? TO ERASE SD";
    }
  } else {
    return;
  }
  flashUntil = millis() + 3000;
  requestRender();
}

static String htmlEsc(const String &s);
// ---- firmware update over Wi-Fi (same as the Tab5's FIRMWARE screen) ----
// Each station drops its encrypted session before the restart, so it takes
// the fresh key exchange right after (called from the update task).
extern "C" bool bluetti_ota_wifi_ok(void) { return WiFi.status() == WL_CONNECTED; }
extern "C" void bluetti_ota_before_reboot(void) {
  for (int i = 0; i < MAX_SLOTS; i++)
    if (links[i].client && links[i].client->isConnected()) links[i].client->disconnect();
}
static void handleUpdate() {
  String a = web.arg("a");
  if (a == "check") bluetti_ota_check();
  else if (a == "apply") bluetti_ota_apply();
  else if (a == "list") bluetti_ota_list_fetch();
  else if (a == "ver" && web.arg("v").length()) bluetti_ota_apply_version(web.arg("v").c_str());
  ota_state_t st = bluetti_ota_state();
  bool busy = st == OTA_CHECKING || st == OTA_UPDATING || st == OTA_DONE || bluetti_ota_list_state() == -1;
  String h = PAGE_HEAD;
  if (busy || a.length()) {  // keep the page up to date while something runs
    h.replace("<title>", "<meta http-equiv=refresh content='2;url=/update'><title>");
  }
  h += "<h2>ファームウェアの更新</h2>";
  h += "<p>今の版：<b>" + String(FW_VER) + "</b>（" + bluetti_ota_channel() + "・" + bluetti_ota_slot() + "）</p>";
  if (bluetti_ota_rolled_back()) h += "<p><b>前回の更新はうまく起動しなかったので、元の版に戻しました。</b></p>";
  switch (st) {
    case OTA_CHECKING: h += "<p>確認しています...</p>"; break;
    case OTA_UPTODATE: h += "<p>最新です（公開中：" + String(bluetti_ota_latest()) + "）。</p>"; break;
    case OTA_AVAILABLE:
      h += "<p>新しい版があります：<b>" + String(bluetti_ota_latest()) + "</b></p>"
           "<a class=b href='/update?a=apply'>更新する（1〜2分。終わると自動で再起動）</a>";
      break;
    case OTA_UPDATING: h += "<p>書き込み中... " + String(bluetti_ota_progress()) + "%（電源と Wi-Fi を切らないでください）</p>"; break;
    case OTA_DONE: h += "<p>書き込みました。再起動します。</p>"; break;
    case OTA_ERROR: h += "<p>うまくいきませんでした：" + htmlEsc(bluetti_ota_error()) + "</p>"; break;
    default: break;
  }
  if (!busy) h += "<a class=b href='/update?a=check'>新しい版を確認</a>";
  if (strcmp(bluetti_ota_channel(), "beta") == 0 && !busy) {
    int n = bluetti_ota_list_state();
    if (n > 0) {
      h += "<h3>最近の検証版（前の版に戻すとき）</h3>";
      for (int i = 0; i < n; i++)
        h += "<a class='b off' href='/update?a=ver&v=" + String(bluetti_ota_list_item(i)) + "'>" + bluetti_ota_list_item(i) +
             " を入れる</a>";
    } else {
      h += "<a class='b off' href='/update?a=list'>最近の検証版を表示</a>";
    }
  }
  h += "<p class=s>新しい版は使っていない側の場所に書き込みます。うまく書けなかったときは今の版のまま動きます。</p>";
  h += "<p><a href='/'>戻る</a></p></body></html>";
  web.send(200, "text/html; charset=utf-8", h);
}

// ---- Charger page: live values and, for Charger 1, the A / B reading choices ----
static void handleCharger() {
  // a Charger 2 setting from the form: /charger?u=<slot>&w=<which>&v=<value>
  if (web.hasArg("u") && web.hasArg("w") && web.hasArg("v")) {
    int u = web.arg("u").toInt(), w = web.arg("w").toInt();
    float fv = web.arg("v").toFloat();
    int v = w == 0 ? (int)lroundf(fv * 10) : (int)lroundf(fv);  // voltage typed in V, sent in 0.1 V
    if (u >= 0 && u < MAX_SLOTS && cgSetValid(w, v)) {
      {
        Lock l;
        cgSetMsg = "sending...";
      }
      send(Cmd::CgSet, u, w, v);
    } else {
      Lock l;
      cgSetMsg = "out of range - not sent";
    }
    web.sendHeader("Location", "/charger");
    web.send(303);
    return;
  }
  String h = PAGE_HEAD;
  h += "<h2>Charger</h2>";
  String msg;
  {
    Lock l;
    msg = cgSetMsg;
  }
  if (msg.length()) h += "<p class=s>前回の設定：" + htmlEsc(msg) + "</p>";
  bool any = false;
  for (int i = 0; i < MAX_SLOTS; i++) {
    Status v;
    {
      Lock l;
      if (!slots[i].valid() || !links[i].charger) continue;
      v = links[i].status;
    }
    any = true;
    String n = String(i);
    h += "<h3>" + String(i + 1) + "号機 " + htmlEsc(deviceLabel(slots[i])) + "</h3>";
    if (v.cgKind == 2 || links[i].charger == 2) {
      h += "<p>ソーラー " + String(v.cgSolarW) + " W ／ 車のバッテリー " + String(abs(v.cgAltW)) + " W " +
           String(v.cgAltDV / 10.0f, 1) + " V" + (v.cgDplus == 1 ? "（D+ ON）" : v.cgDplus == 0 ? "（D+ OFF）" : "") +
           " ／ PPS（CHGポート）" + String(v.cgOutW) + " W ／ BLUETTI電池 " + String(v.cgBatW) + " W</p>";
      auto form = [&](int w, const char *label, const String &now, const char *range, const char *step) {
        return String("<form method=get action=/charger><input type=hidden name=u value=") + n +
               "><input type=hidden name=w value=" + String(w) + ">" + label + "（今 " + now + "、" + range +
               "）<input name=v type=number step=" + step + " required><input type=submit value='送る'></form>";
      };
      h += "<p class=s>アプリと同じ範囲です。送ったあと読み返して確かめます。次の変更まで 10 秒あけてください。</p>";
      h += form(0, "充電電圧 V", String(v.cgSetDV / 10.0f, 1) + " V", "12.0〜56.0", "0.1");
      h += form(1, "最大 W（蓄電システム入力パワー）", String(v.cgSetW) + " W", "1〜1200", "1");
      if (v.cgRev >= 0) {
        const char *mn = v.cgRevMode == 1 ? "トリクル" : v.cgRevMode == 2 ? "パルス" : v.cgRevMode == 4 ? "充電補填" : "?";
        h += "<p>逆充電（号機 → 車のバッテリー、12.6V で自動停止）：<b>" + String(v.cgRev ? "オン" : "オフ") + "</b> ・ モード " + mn +
             "<br><a href='/charger?u=" + n + "&w=2&v=1'>オン</a> ・ <a href='/charger?u=" + n +
             "&w=2&v=0'>オフ</a> ／ モード：<a href='/charger?u=" + n + "&w=3&v=1'>トリクル</a> ・ <a href='/charger?u=" + n +
             "&w=3&v=2'>パルス</a> ・ <a href='/charger?u=" + n + "&w=3&v=4'>充電補填</a></p>";
        h += form(4, "充電補填の電力 W", String(v.cgTopUpW) + " W", "100〜800", "1");
        h += "<p class=s>パルスの周波数（50/60Hz）は BLUETTI アプリで変えてください。</p>";
      }
      h += "<p class=s>生の値（DC1〜DC6：電圧 0.1V・電力 W）：";
      for (int k = 0; k < 6; k++) h += " DC" + String(k + 1) + " " + String(v.cgPortDV[k]) + "/" + String(v.cgPortW[k]);
      h += "</p>";
    } else {
      h += "<p>車のバッテリー " + String(v.cgCarDV / 10.0f, 1) + " V ／ 号機へ " + String(v.cgOutW) + " W " +
           String(v.cgOutDV / 10.0f, 1) + " V</p>";
      h += "<p class=s>生の値：15510 車 " + String(v.cgCarDV) + " ／ 15511 " + String(v.cgR511) + " ／ 15512 " +
           String(v.cgR512) + " ／ 15513 " + String(v.cgR513) + " ／ 状態 " + String(v.cgState) + " ／ 故障 " +
           String(v.cgFault) + "</p>";
    }
  }
  if (!any) h += "<p>Charger は登録されていません。</p>";
  h += "<p><a href='/charger'>更新</a> ・ <a href='/'>戻る</a></p></body></html>";
  web.send(200, "text/html; charset=utf-8", h);
}

// ---- web pages for settings, SD and shortcuts ----
static String htmlEsc(const String &s) {
  String o;
  for (size_t i = 0; i < s.length(); i++) {
    char c = s[i];
    if (c == '&') o += "&amp;";
    else if (c == '<') o += "&lt;";
    else if (c == '>') o += "&gt;";
    else if (c == '\'') o += "&#39;";
    else if (c == '"') o += "&quot;";
    else o += c;
  }
  return o;
}

static void sendPage(const String &body) {
  String h = PAGE_HEAD;
  h += body;
  h += "<p><a href='/'>操作</a> ・ <a href='/settings'>設定</a> ・ <a href='/charger'>Charger</a> ・ <a href='/update'>更新</a> ・ <a href='/stats'>統計</a> ・ <a href='/sd'>SD</a> ・ <a href='/logs'>ログ</a> ・ "
       "<a href='/shortcuts'>ショートカット</a></p></body></html>";
  web.send(200, "text/html; charset=utf-8", h);
}

static void handleSettingsForm() {
  String h = "<h2>設定</h2><form method=post action=/settings>";
  {
    Lock l;
    for (int i = 0; i < MAX_SLOTS; i++) {
      if (!slots[i].valid()) continue;
      String n = String(i + 1);
      h += "<h3>" + n + "番 " + htmlEsc(deviceLabel(slots[i])) + "</h3><p class=s>" + slots[i].addr + "</p>";
      h += "<p class=s>定格容量：" + (capWh[i] ? String(capWh[i]) + " Wh（機種から自動）" : String("不明な機種")) + "</p>";
      h += "AC 待機電力（W）<input name=sbac" + n + " type=number min=0 max=99 value='" + String((int)sbAC[i]) + "'>";
      h += "DC 待機電力（W）<input name=sbdc" + n + " type=number min=0 max=99 value='" + String((int)sbDC[i]) + "'>";
      h += String("<label><input type=radio name=active value=") + n + (i == activeSlot ? " checked" : "") +
           "> 画面に表示する</label>";
    }
  }
  if (!registeredCount()) h += "<p>登録した機器がありません。機器の登録は CoreS3 の画面で行います。</p>";
  h += "<h3>電力量パネルの表示</h3><select name=emode>";
  const char *em[6] = {"1H（直近1時間）", "TOTAL（満充電からの合計）", "REMAIN（残量）", "TIME LEFT（あと何時間）", "時計",
                       "BATT（電池の電圧と電池側の W）"};
  for (int k = 0; k < 6; k++)
    h += String("<option value=") + k + (energyMode == k ? " selected" : "") + ">" + em[k] + "</option>";
  h += "</select>";
  h += "<h3>画面の明るさ</h3><select name=bright>";
  const char *bm[3] = {"自動（照度センサー）", "固定：明るい", "固定：暗い"};
  for (int k = 0; k < 3; k++)
    h += String("<option value=") + k + (brightMode == k ? " selected" : "") + ">" + bm[k] + "</option>";
  h += "</select>";
  if (lightOk) h += "<p class=s>今の周りの明るさ（センサー値）：" + String(lightRaw) + "　画面：" + String(brightNow) + " / 255</p>";
  h += "<h3>画面</h3>表示の言語<select name=lang><option value=0" + String(uiLang == 0 ? " selected" : "") +
       ">日本語</option><option value=1" + String(uiLang == 1 ? " selected" : "") + ">English</option></select>";
  h += "画面の色<select name=look>";
  {
    const char *ln[3] = {"標準", "くっきり文字（明るい場所）", "白背景（昼間・窓辺）"};
    for (int k = 0; k < 3; k++) h += String("<option value=") + k + (uiLook == k ? " selected" : "") + ">" + ln[k] + "</option>";
  }
  h += "</select>";
  h += "タッチの感度<select name=touch>";
  {
    const char *tn[3] = {"標準", "低め（短く触れただけでは反応しない）", "もっと低く"};
    for (int k = 0; k < 3; k++) h += String("<option value=") + k + (touchHold == k ? " selected" : "") + ">" + tn[k] + "</option>";
  }
  h += "</select>";
  h += "操作音の音量<select name=vol>";
  for (int k = 0; k <= 10; k++)
    h += String("<option value=") + k + (sndVol == k ? " selected" : "") + ">" + (k == 0 ? String("0（消音）") : String(k)) + "</option>";
  h += "</select>";
  h += "<h3>Wi-Fi</h3>ネットワーク名（SSID）<input name=ssid value='" + htmlEsc(wifiSsid) +
       "'>パスワード<input name=pass type=password placeholder='変えない場合は空欄'>"
       "<p class=s>2つめのネットワーク（車の iPhone と家の Wi-Fi など）</p>ネットワーク名 2<input name=ssid2 value='" +
       htmlEsc(wifiSsid2) + "'>パスワード 2<input name=pass2 type=password placeholder='変えない場合は空欄'>"
       "使い方<select name=wpref>" + [&]() {
         const char *n[4] = {"1 だけ", "2 だけ", "1 を優先（なければ 2）", "2 を優先（なければ 1）"};
         String o;
         for (int k = 0; k < 4; k++) o += String("<option value=") + k + (wifiPref == k ? " selected" : "") + ">" + n[k] + "</option>";
         return o;
       }() + "</select><p class=s>優先の方が見えなくなったらもう一方へ、戻ってきたら 30 秒以内に優先の方へ切り替えます。</p>"
       "<label><input type=checkbox name=wifion value=1" +
       String(wifiOn ? " checked" : "") + "> Wi-Fi を使う</label><label><input type=checkbox name=wvia value=1" + String(wifiVia ? " checked" : "") +
       "> Tab5 とつながっている間は Wi-Fi を止める（ログと時計は Tab5 が代わりにします）</label>";
  h += "<h3>追加のショートカット</h3><p class=s>標準の「電源」ショートカットのほかに配りたいものがあれば、iCloud の共有リンクを登録します。</p>";
  for (int k = 0; k < SC_MAX; k++) {
    String n = String(k + 1);
    h += "名前" + n + "<input name=scn" + n + " value='" + htmlEsc(scName[k]) + "'>";
    h += "リンク" + n + "<input name=scu" + n + " value='" + htmlEsc(scUrl[k]) + "' placeholder='https://www.icloud.com/shortcuts/...'>";
  }
  h += "<button type=submit>保存</button></form>";
  sendPage(h);
}

static void handleSettingsSave() {
  bool wifiChanged = false;
  {
    Lock l;
    for (int i = 0; i < MAX_SLOTS; i++) {
      if (!slots[i].valid()) continue;
      String n = String(i + 1);
      if (web.hasArg("sbac" + n)) sbAC[i] = constrain((int)web.arg("sbac" + n).toInt(), 0, (int)SB_MAX);
      if (web.hasArg("sbdc" + n)) sbDC[i] = constrain((int)web.arg("sbdc" + n).toInt(), 0, (int)SB_MAX);
      saveStandby(i);
    }
    int a = web.arg("active").toInt() - 1;
    if (a >= 0 && a < MAX_SLOTS && slots[a].valid() && a != activeSlot) {
      activeSlot = a;
      saveSlots();
    }
  }
  if (web.hasArg("emode")) {
    energyMode = constrain((int)web.arg("emode").toInt(), 0, EM_COUNT - 1);
    saveEnergyMode();
  }
  if (web.hasArg("bright")) {
    brightMode = constrain((int)web.arg("bright").toInt(), 0, BR_COUNT - 1);
    saveBrightMode();
  }
  if (web.hasArg("vol")) {
    int v = constrain((int)web.arg("vol").toInt(), 0, 10);
    if (v != sndVol) {
      sndVol = v;
      applyVol();
      saveVol();
      sndTap();  // hear the new level
    }
  }
  if (web.hasArg("wxzip")) {
    String z = web.arg("wxzip");
    z.trim();
    z.replace("-", "");
    bool ok = z.length() == 7;
    for (size_t i = 0; ok && i < 7; i++) ok = isdigit((unsigned char)z[i]);
    if (!ok) z = "";
    if (z != wxZip) {
      wxZip = z;
      wxLat = wxLon = 0;  // look the place up again
      wxTemp10 = -9999;
      saveWx();
      wxKick = true;
    }
  }
  if (web.hasArg("lang") || web.hasArg("touch")) {
    uiLang = web.arg("lang").toInt() ? 1 : 0;
    touchHold = constrain((int)web.arg("touch").toInt(), 0, 2);
    uiLook = constrain((int)web.arg("look").toInt(), 0, 2);
    applyLook();
    Preferences p;
    p.begin("ui", false);
    p.putUChar("lang", uiLang);
    p.putUChar("touch", touchHold);
    p.putUChar("look", uiLook);
    p.end();
    sdSettingsDirty = true;
  }
  String ss = web.arg("ssid");
  ss.trim();
  bool on = web.arg("wifion") == "1";
  String ss2 = web.arg("ssid2");
  ss2.trim();
  bool via = web.arg("wvia") == "1";
  if (via != wifiVia) {
    wifiVia = via;
    saveWifi();
  }
  int pref = constrain((int)web.arg("wpref").toInt(), 0, 3);
  if ((ss.length() || ss2.length()) &&
      (ss != wifiSsid || web.arg("pass").length() || ss2 != wifiSsid2 || web.arg("pass2").length() || on != wifiOn || pref != wifiPref)) {
    if (ss != wifiSsid || web.arg("pass").length()) wifiPass = web.arg("pass");
    if (ss2 != wifiSsid2 || web.arg("pass2").length()) wifiPass2 = web.arg("pass2");
    wifiSsid = ss;
    wifiSsid2 = ss2;
    wifiPref = pref;
    wifiOn = on;
    saveWifi();
    wifiChanged = true;
  }
  for (int k = 0; k < SC_MAX; k++) {
    String n = String(k + 1);
    scName[k] = web.arg("scn" + n);
    scName[k].trim();
    scUrl[k] = web.arg("scu" + n);
    scUrl[k].trim();
  }
  saveShortcuts();
  requestRender();
  sendPage(String("<h2>保存しました</h2>") +
           (wifiChanged ? "<p>Wi-Fi の設定が変わったので、つなぎ直します。少し待ってから開き直してください。</p>" : "") +
           (sdOk ? "<p>SD カードにもバックアップしました。</p>" : "<p>SD カードがないため、本体にだけ保存しました。</p>"));
  if (wifiChanged) wifiApplyAt = millis() + 1500;
}

// ---- statistics page: one day of the CSV log as graphs and totals ----
// /stats?d=YYYYMMDD&st=N  (defaults: the newest log, the station on screen)
static const int ST_BUCKETS = 288;  // 5-minute buckets over 24 h

static std::vector<String> logDays() {  // "20261208", newest first
  std::vector<String> d;
  File dir = SD.open(SD_LOGDIR);
  if (dir) {
    File e;
    while ((e = dir.openNextFile())) {
      String n = e.name();
      e.close();
      int sl = n.lastIndexOf('/');
      if (sl >= 0) n = n.substring(sl + 1);
      if (n.length() == 12 && n.endsWith(".csv")) d.push_back(n.substring(0, 8));
    }
    dir.close();
  }
  std::sort(d.begin(), d.end());
  std::reverse(d.begin(), d.end());
  return d;
}

// chart helpers shared by the day / month / year pages
static const char *STATS_JS = R"JS(
function draw(id,sets,maxv){var c=document.getElementById(id),r=window.devicePixelRatio||1,w=c.clientWidth,ht=c.clientHeight;
c.width=w*r;c.height=ht*r;var x=c.getContext('2d');x.scale(r,r);var L=34,B=18,T=6,W=w-L-6,H=ht-B-T;
x.font='11px sans-serif';x.fillStyle='#9aa7b6';x.strokeStyle='#263241';x.lineWidth=1;
for(var i=0;i<=4;i++){var y=T+H-H*i/4;x.beginPath();x.moveTo(L,y);x.lineTo(L+W,y);x.stroke();x.fillText(Math.round(maxv*i/4),2,y+4);}
for(var hr=0;hr<=24;hr+=3){var X=L+W*hr/24;x.fillText(hr,X-4,ht-4);}
sets.forEach(function(s){x.strokeStyle=s.c;x.lineWidth=2;x.beginPath();var on=false;
s.d.forEach(function(v,k){if(v===null){on=false;return;}var X=L+W*(k+0.5)/288,Y=T+H-H*Math.min(v,maxv)/maxv;
if(on)x.lineTo(X,Y);else x.moveTo(X,Y);on=true;});x.stroke();});}
function bars(id,labels,sets,maxv){var c=document.getElementById(id),r=window.devicePixelRatio||1,w=c.clientWidth,ht=c.clientHeight;
c.width=w*r;c.height=ht*r;var x=c.getContext('2d');x.scale(r,r);var L=40,B=18,T=6,W=w-L-6,H=ht-B-T,n=labels.length,bw=W/n;
x.font='11px sans-serif';x.fillStyle='#9aa7b6';x.strokeStyle='#263241';x.lineWidth=1;
for(var i=0;i<=4;i++){var y=T+H-H*i/4;x.beginPath();x.moveTo(L,y);x.lineTo(L+W,y);x.stroke();x.fillText(Math.round(maxv*i/4),2,y+4);}
for(var k=0;k<n;k++){var base=0;if(labels[k]!=='')x.fillStyle='#9aa7b6',x.fillText(labels[k],L+bw*k+bw/2-(labels[k].length*3),ht-4);
sets.forEach(function(s){var v=s.d[k]||0;if(v<=0)return;var y0=T+H-H*Math.min(base,maxv)/maxv,y1=T+H-H*Math.min(base+v,maxv)/maxv;
x.fillStyle=s.c;x.fillRect(L+bw*k+bw*0.15,y1,bw*0.7,y0-y1);base+=v;});}}
function mx(a){var m=10;a.forEach(function(v){if(v>m)m=v;});var s=[50,100,200,300,500,1000,1500,2000,3000,5000];
for(var i=0;i<s.length;i++)if(m<=s[i])return s[i];return m;}
)JS";

static String statsTabs(int view, int st) {
  const char *n[3] = {"日", "月", "年"};
  const char *v[3] = {"day", "month", "year"};
  String h = "<h2>統計</h2><p style='font-size:18px'>";
  for (int k = 0; k < 3; k++)
    h += k == view ? String("<b style='background:#2f6fd6;padding:4px 14px;border-radius:8px'>") + n[k] + "</b>　"
                   : String("<a href='/stats?v=") + v[k] + "&st=" + String(st) + "' style='padding:4px 14px'>" + n[k] + "</a>　";
  return h + "</p>";
}
static void handleStatsRange(bool year);

static void handleStats() {
  if (web.arg("v") == "month" || web.arg("v") == "year") {
    handleStatsRange(web.arg("v") == "year");
    return;
  }
  if (!sdOk) sdMount(false);
  int stArg = web.hasArg("st") ? web.arg("st").toInt() : activeSlot + 1;
  String h = statsTabs(0, stArg);
  if (!sdOk) {
    sendPage(h + "<p>SD カードがありません。統計は SD カードの記録（1分ごと）から作ります。</p>");
    return;
  }
  std::vector<String> days = logDays();
  if (days.empty()) {
    sendPage(h + "<p>まだ記録がありません。時計が合っていて機器に接続していると、1分ごとに記録されます。</p>");
    return;
  }
  String day = web.arg("d");
  int di = 0;
  for (int k = 0; k < (int)days.size(); k++)
    if (days[k] == day) di = k;
  day = days[di];
  int st = web.hasArg("st") ? web.arg("st").toInt() : activeSlot + 1;

  // read the day's file: 5-minute buckets for the graphs, sums for the totals
  static float bSoc[ST_BUCKETS], bAi[ST_BUCKETS], bDi[ST_BUCKETS], bAo[ST_BUCKETS], bDo[ST_BUCKETS];
  static uint8_t bN[ST_BUCKETS];
  for (int k = 0; k < ST_BUCKETS; k++) {
    bSoc[k] = bAi[k] = bDi[k] = bAo[k] = bDo[k] = 0;
    bN[k] = 0;
  }
  uint8_t seen = 0;  // stations that appear in the file (bit per station)
  String names[MAX_SLOTS];
  float inWh = 0, outWh = 0, acInWh = 0, dcInWh = 0;
  int peakOut = 0, peakIn = 0, socMin = 101, socMax = -1, socFirst = -1, socLast = -1, rows = 0;
  String peakAt;
  uint32_t t0 = millis();
  File f = SD.open((String(SD_LOGDIR) + "/" + day + ".csv").c_str(), FILE_READ);
  if (f) {
    char line[256];
    int len = 0;
    uint8_t buf[512];
    bool header = true;
    for (;;) {
      int n = f.read(buf, sizeof buf);
      if (n <= 0) break;
      for (int b = 0; b < n; b++) {
        char c = (char)buf[b];
        if (c != '\n') {
          if (len < (int)sizeof line - 1) line[len++] = c;
          continue;
        }
        line[len] = 0;
        len = 0;
        if (header) {  // first line: column names
          header = false;
          continue;
        }
        // time,uptime_min,station,model,address,soc,ac_in_w,ac_out_w,dc_in_w,dc_out_w,ac_on,dc_on,remain_wh,calc_pct
        char *fld[24];
        int nf = 0;
        char *q = line;
        fld[nf++] = q;
        while (*q && nf < 24) {
          if (*q == ',') {
            *q = 0;
            fld[nf++] = q + 1;
          }
          q++;
        }
        if (nf < 10 || strlen(fld[0]) < 16) continue;  // no clock: can't place it in the day
        int sn = atoi(fld[2]);
        if (sn < 1 || sn > MAX_SLOTS) continue;
        if (!(seen & (1 << (sn - 1)))) {
          seen |= 1 << (sn - 1);
          names[sn - 1] = fld[3];
        }
        if (sn != st) continue;
        int hh = atoi(fld[0] + 11), mm = atoi(fld[0] + 14);
        int k = constrain((hh * 60 + mm) / 5, 0, ST_BUCKETS - 1);
        int soc = atoi(fld[5]), ai = atoi(fld[6]), ao = atoi(fld[7]), dci = atoi(fld[8]), dco = atoi(fld[9]);
        int in = max(0, ai) + max(0, dci), out = max(0, ao) + max(0, dco);
        bSoc[k] += soc;
        bAi[k] += max(0, ai);
        bDi[k] += max(0, dci);
        bAo[k] += max(0, ao);
        bDo[k] += max(0, dco);
        bN[k]++;
        inWh += in / 60.0f;  // one row = one minute
        outWh += out / 60.0f;
        acInWh += max(0, ai) / 60.0f;
        dcInWh += max(0, dci) / 60.0f;
        if (out > peakOut) {
          peakOut = out;
          peakAt = String(fld[0] + 11).substring(0, 5);
        }
        peakIn = max(peakIn, in);
        socMin = min(socMin, soc);
        socMax = max(socMax, soc);
        if (socFirst < 0) socFirst = soc;
        socLast = soc;
        rows++;
      }
    }
    f.close();
  }
  Serial.printf("[stats] %s No.%d: %d rows in %lu ms\n", day.c_str(), st, rows, (unsigned long)(millis() - t0));
  if (!(seen & (1 << (st - 1)))) {  // that station isn't in this file: show the first one that is
    for (int k = 0; k < MAX_SLOTS; k++)
      if (seen & (1 << k)) {
        web.sendHeader("Location", "/stats?d=" + day + "&st=" + String(k + 1), true);
        web.send(302, "text/plain", "");
        return;
      }
  }

  // header: day and station pickers
  String dl = day.substring(0, 4) + "/" + day.substring(4, 6) + "/" + day.substring(6, 8);
  h += "<p>";
  if (di + 1 < (int)days.size()) h += "<a href='/stats?d=" + days[di + 1] + "&st=" + String(st) + "'>◀ 前の日</a>　";
  h += "<b>" + dl + "</b>";
  if (di > 0) h += "　<a href='/stats?d=" + days[di - 1] + "&st=" + String(st) + "'>次の日 ▶</a>";
  h += "</p><p>";
  for (int k = 0; k < MAX_SLOTS; k++)
    if (seen & (1 << k))
      h += String(k + 1 == st ? "<b>" : "<a href='/stats?d=" + day + "&st=" + String(k + 1) + "'>") + String(k + 1) +
           "号機 " + htmlEsc(names[k]) + (k + 1 == st ? "</b>" : "</a>") + "　";
  h += "</p>";
  if (!rows) {
    sendPage(h + "<p>この日の記録はありません。</p>");
    return;
  }

  // totals
  char b[96];
  h += "<table style='width:100%;border-collapse:collapse;font-size:15px'>";
  auto row = [&](const char *k, const String &v) {
    h += String("<tr><td style='padding:6px 0;color:#9aa7b6'>") + k + "</td><td style='text-align:right'>" + v + "</td></tr>";
  };
  snprintf(b, sizeof b, "%.0f Wh（AC %.0f ／ DC %.0f）", inWh, acInWh, dcInWh);
  row("充電した量", b);
  snprintf(b, sizeof b, "%.0f Wh", outWh);
  row("使った量", b);
  row("最大出力", String(peakOut) + " W（" + peakAt + "）");
  row("最大入力", String(peakIn) + " W");
  row("残量", String(socFirst) + "% → " + String(socLast) + "%（最低 " + String(socMin) + "%・最高 " + String(socMax) + "%）");
  snprintf(b, sizeof b, "%d 時間 %d 分", rows / 60, rows % 60);
  row("記録した時間", b);
  h += "</table><p class=s>1分ごとの記録から計算しています（待機電力は含みません）。</p>";

  // graphs: data as arrays, drawn by the browser
  String arr[5];
  float *src[5] = {bSoc, bAi, bDi, bAo, bDo};
  for (int j = 0; j < 5; j++) {
    arr[j] = "[";
    for (int k = 0; k < ST_BUCKETS; k++) {
      if (k) arr[j] += ",";
      arr[j] += bN[k] ? String((int)(src[j][k] / bN[k] + 0.5f)) : String("null");
    }
    arr[j] += "]";
  }
  const char *legend = "<p class=s><span style='color:#ffb340'>■</span> AC　<span style='color:#5ab4ff'>■</span> DC</p>";
  h += "<h3>残量（%）</h3><canvas id=g1 style='width:100%;height:150px'></canvas>";
  h += "<h3>入力（充電・W）</h3><canvas id=g2 style='width:100%;height:160px'></canvas>";
  h += legend;
  h += "<h3>出力（使用・W）</h3><canvas id=g3 style='width:100%;height:160px'></canvas>";
  h += legend;
  h += "<script>var S=" + arr[0] + ",AI=" + arr[1] + ",DI=" + arr[2] + ",AO=" + arr[3] + ",DO=" + arr[4] + ";";
  h += STATS_JS;
  h += R"JS(
draw('g1',[{d:S,c:'#3ccf7a'}],100);
draw('g2',[{d:AI,c:'#ffb340'},{d:DI,c:'#5ab4ff'}],mx(AI.concat(DI)));
draw('g3',[{d:AO,c:'#ffb340'},{d:DO,c:'#5ab4ff'}],mx(AO.concat(DO)));
)JS";
  h += "</script>";
  sendPage(h);
}

// ---- month / year statistics ----
// Every finished day is summed up once into /bluetti/daily.csv (one line per
// day and station), so a month or a year opens without reading every log.
static const char *SD_DAILY = "/bluetti/daily.csv";
struct DayTot {
  String day, model;
  int st = 0;
  float ai = 0, di = 0, ao = 0, dout = 0;  // Wh: AC in, DC in, AC out, DC out
  int peak = 0, smin = 101, smax = -1, mins = 0;
};

// calls fn(fields, count) for every data line of a CSV file (header skipped)
template <typename F>
static void csvForEach(const String &path, F fn) {
  File f = SD.open(path.c_str(), FILE_READ);
  if (!f) return;
  char line[256];
  int len = 0;
  uint8_t buf[512];
  bool header = true;
  for (;;) {
    int n = f.read(buf, sizeof buf);
    if (n <= 0) break;
    for (int b = 0; b < n; b++) {
      char c = (char)buf[b];
      if (c != '\n') {
        if (len < (int)sizeof line - 1) line[len++] = c;
        continue;
      }
      line[len] = 0;
      len = 0;
      if (header) {
        header = false;
        continue;
      }
      char *fld[24];
      int nf = 0;
      char *q = line;
      fld[nf++] = q;
      while (*q && nf < 24) {
        if (*q == ',') {
          *q = 0;
          fld[nf++] = q + 1;
        }
        q++;
      }
      fn(fld, nf);
    }
  }
  f.close();
}

// sums one day's log for every station in it
static void sumDay(const String &day, std::vector<DayTot> &out) {
  DayTot t[MAX_SLOTS];
  csvForEach(String(SD_LOGDIR) + "/" + day + ".csv", [&](char **fld, int nf) {
    if (nf < 10 || strlen(fld[0]) < 16) return;
    int sn = atoi(fld[2]);
    if (sn < 1 || sn > MAX_SLOTS) return;
    DayTot &d = t[sn - 1];
    if (!d.mins) d.model = fld[3];
    int soc = atoi(fld[5]), ai = max(0, atoi(fld[6])), ao = max(0, atoi(fld[7])), di = max(0, atoi(fld[8])),
        dout = max(0, atoi(fld[9]));
    d.ai += ai / 60.0f;
    d.ao += ao / 60.0f;
    d.di += di / 60.0f;
    d.dout += dout / 60.0f;
    d.peak = max(d.peak, ao + dout);
    d.smin = min(d.smin, soc);
    d.smax = max(d.smax, soc);
    d.mins++;
  });
  for (int k = 0; k < MAX_SLOTS; k++)
    if (t[k].mins) {
      t[k].day = day;
      t[k].st = k + 1;
      out.push_back(t[k]);
    }
}

static String dayTotLine(const DayTot &d) {
  char b[160];
  snprintf(b, sizeof b, "%s,%d,%s,%.1f,%.1f,%.1f,%.1f,%d,%d,%d,%d\n", d.day.c_str(), d.st, d.model.c_str(), d.ai, d.di,
           d.ao, d.dout, d.peak, d.smin, d.smax, d.mins);
  return b;
}

// all day totals: the cached ones, plus up to a few missing days summed now
// (the rest next time, so the page never stalls), plus today live.
static std::vector<DayTot> dailyTotals(int &pending) {
  std::vector<DayTot> v;
  csvForEach(SD_DAILY, [&](char **fld, int nf) {
    if (nf < 11) return;
    DayTot d;
    d.day = fld[0];
    d.st = atoi(fld[1]);
    d.model = fld[2];
    d.ai = atof(fld[3]);
    d.di = atof(fld[4]);
    d.ao = atof(fld[5]);
    d.dout = atof(fld[6]);
    d.peak = atoi(fld[7]);
    d.smin = atoi(fld[8]);
    d.smax = atoi(fld[9]);
    d.mins = atoi(fld[10]);
    v.push_back(d);
  });
  String today = clockValid() ? clockText("%Y%m%d") : String("");
  std::vector<String> days = logDays();
  std::vector<String> todo;
  for (auto &d : days) {
    if (d == today) continue;
    bool have = false;
    for (auto &x : v)
      if (x.day == d) {
        have = true;
        break;
      }
    if (!have) todo.push_back(d);
  }
  pending = 0;
  uint32_t t0 = millis();
  for (auto &d : todo) {
    if (millis() - t0 > 6000) {  // enough for one page; the rest next time
      pending++;
      continue;
    }
    size_t before = v.size();
    sumDay(d, v);
    if (v.size() == before) {  // empty file: remember it as empty
      DayTot e;
      e.day = d;
      e.st = 0;
      v.push_back(e);
    }
    bool isNew = !SD.exists(SD_DAILY);
    File f = SD.open(SD_DAILY, FILE_APPEND);
    if (f) {
      if (isNew) f.print("day,station,model,ac_in_wh,dc_in_wh,ac_out_wh,dc_out_wh,peak_out_w,soc_min,soc_max,minutes\n");
      for (size_t k = before; k < v.size(); k++) f.print(dayTotLine(v[k]));
      f.close();
    }
    esp_task_wdt_reset();
  }
  if (today.length()) sumDay(today, v);
  Serial.printf("[stats] %u day totals, %u summed now, %d left, %lu ms\n", (unsigned)v.size(),
                (unsigned)(todo.size() - pending), pending, (unsigned long)(millis() - t0));
  return v;
}

static void handleStatsRange(bool year) {
  if (!sdOk) sdMount(false);
  int st = web.hasArg("st") ? web.arg("st").toInt() : activeSlot + 1;
  String h = statsTabs(year ? 2 : 1, st);
  if (!sdOk) {
    sendPage(h + "<p>SD カードがありません。</p>");
    return;
  }
  int pending = 0;
  std::vector<DayTot> all = dailyTotals(pending);
  // period: YYYYMM (month) or YYYY (year); default = the newest day's
  String newest;
  for (auto &d : all)
    if (d.st && d.day > newest) newest = d.day;
  if (!newest.length()) {
    sendPage(h + "<p>まだ記録がありません。</p>");
    return;
  }
  String per = web.arg("p");
  if (per.length() != (year ? 4 : 6)) per = newest.substring(0, year ? 4 : 6);
  int Y = per.substring(0, 4).toInt(), M = year ? 0 : per.substring(4, 6).toInt();

  uint8_t seen = 0;
  String names[MAX_SLOTS];
  for (auto &d : all)
    if (d.st >= 1 && d.st <= MAX_SLOTS && d.day.startsWith(per)) {
      seen |= 1 << (d.st - 1);
      names[d.st - 1] = d.model;
    }
  if (seen && !(seen & (1 << (st - 1))))
    for (int k = 0; k < MAX_SLOTS; k++)
      if (seen & (1 << k)) {
        st = k + 1;
        break;
      }

  // buckets: days of the month, or months of the year
  const int NB = year ? 12 : 31;
  float ai[31] = {0}, di[31] = {0}, ao[31] = {0}, dout[31] = {0};
  int peak = 0, peakIdx = -1, smin = 101, daysRec = 0, mins = 0;
  float tai = 0, tdi = 0, tao = 0, tdo = 0;
  for (auto &d : all) {
    if (d.st != st || !d.day.startsWith(per)) continue;
    int k = year ? d.day.substring(4, 6).toInt() - 1 : d.day.substring(6, 8).toInt() - 1;
    if (k < 0 || k >= NB) continue;
    ai[k] += d.ai;
    di[k] += d.di;
    ao[k] += d.ao;
    dout[k] += d.dout;
    tai += d.ai;
    tdi += d.di;
    tao += d.ao;
    tdo += d.dout;
    if (d.peak > peak) {
      peak = d.peak;
      peakIdx = d.day.substring(6, 8).toInt();
    }
    smin = min(smin, d.smin);
    daysRec++;
    mins += d.mins;
  }

  // navigation
  String prev, next, label;
  if (year) {
    prev = String(Y - 1);
    next = String(Y + 1);
    label = String(Y) + " 年";
  } else {
    char b[8];
    snprintf(b, sizeof b, "%04d%02d", M == 1 ? Y - 1 : Y, M == 1 ? 12 : M - 1);
    prev = b;
    snprintf(b, sizeof b, "%04d%02d", M == 12 ? Y + 1 : Y, M == 12 ? 1 : M + 1);
    next = b;
    label = String(Y) + " 年 " + String(M) + " 月";
  }
  String v = year ? "year" : "month";
  String oldest = newest;
  for (auto &d : all)
    if (d.st && d.day < oldest) oldest = d.day;
  h += "<p>";
  if (prev >= oldest.substring(0, prev.length()))
    h += "<a href='/stats?v=" + v + "&p=" + prev + "&st=" + String(st) + "'>◀ 前</a>　";
  h += "<b>" + label + "</b>";
  if (next <= newest.substring(0, next.length()))
    h += "　<a href='/stats?v=" + v + "&p=" + next + "&st=" + String(st) + "'>次 ▶</a>";
  h += "</p><p>";
  for (int k = 0; k < MAX_SLOTS; k++)
    if (seen & (1 << k))
      h += String(k + 1 == st ? "<b>" : "<a href='/stats?v=" + v + "&p=" + per + "&st=" + String(k + 1) + "'>") +
           String(k + 1) + "号機 " + htmlEsc(names[k]) + (k + 1 == st ? "</b>" : "</a>") + "　";
  h += "</p>";
  if (pending) h += "<p class=s>古い記録を集計中です（残り " + String(pending) + " 日）。もう一度開くと続きを集計します。</p>";
  if (!daysRec) {
    sendPage(h + "<p>この期間の記録はありません。</p>");
    return;
  }

  char b[96];
  h += "<table style='width:100%;border-collapse:collapse;font-size:15px'>";
  auto row = [&](const char *k, const String &val) {
    h += String("<tr><td style='padding:6px 0;color:#9aa7b6'>") + k + "</td><td style='text-align:right'>" + val + "</td></tr>";
  };
  auto kwh = [](float wh) {
    char t[24];
    if (wh >= 10000) snprintf(t, sizeof t, "%.1f kWh", wh / 1000);
    else snprintf(t, sizeof t, "%.0f Wh", wh);
    return String(t);
  };
  row("充電した量", kwh(tai + tdi) + "（AC " + kwh(tai) + " ／ DC " + kwh(tdi) + "）");
  row("使った量", kwh(tao + tdo) + "（AC " + kwh(tao) + " ／ DC " + kwh(tdo) + "）");
  snprintf(b, sizeof b, "%.0f Wh", (tao + tdo) / daysRec);
  row("1日あたりの使用", b);
  row("最大出力", String(peak) + " W" + (!year && peakIdx > 0 ? "（" + String(peakIdx) + " 日）" : String("")));
  row("最低残量", String(smin) + "%");
  snprintf(b, sizeof b, "%d 日（%d 時間）", daysRec, mins / 60);
  row("記録した日", b);
  h += "</table>";

  String lab = "[", A[4];
  float *src[4] = {ai, di, ao, dout};
  for (int j = 0; j < 4; j++) A[j] = "[";
  for (int k = 0; k < NB; k++) {
    String c = k ? "," : "";
    bool show = year || k == 0 || (k + 1) % 5 == 0;
    lab += c + "'" + (show ? String(k + 1) : String("")) + "'";
    for (int j = 0; j < 4; j++) A[j] += c + String((int)(src[j][k] + 0.5f));
  }
  lab += "]";
  for (int j = 0; j < 4; j++) A[j] += "]";
  const char *legend = "<p class=s><span style='color:#ffb340'>■</span> AC　<span style='color:#5ab4ff'>■</span> DC</p>";
  String unit = year ? "月ごと" : "日ごと";
  h += "<h3>入力（充電・Wh、" + unit + "）</h3><canvas id=g2 style='width:100%;height:170px'></canvas>";
  h += legend;
  h += "<h3>出力（使用・Wh、" + unit + "）</h3><canvas id=g3 style='width:100%;height:170px'></canvas>";
  h += legend;
  if (!year) {  // days of the month: links to the day page
    h += "<p>";
    for (auto &d : all)
      if (d.st == st && d.day.startsWith(per))
        h += "<a href='/stats?d=" + d.day + "&st=" + String(st) + "'>" + String(d.day.substring(6, 8).toInt()) + "日</a>　";
    h += "</p>";
  }
  h += "<script>";
  h += STATS_JS;
  h += "var LB=" + lab + ",AI=" + A[0] + ",DI=" + A[1] + ",AO=" + A[2] + ",DO=" + A[3] + ";";
  h += R"JS(
function sum(a,b){return a.map(function(v,k){return v+b[k];});}
function mx2(a){var m=10;a.forEach(function(v){if(v>m)m=v;});var p=Math.pow(10,Math.floor(Math.log10(m)));
var s=[1,1.5,2,2.5,3,4,5,6,8,10];for(var i=0;i<s.length;i++)if(m<=s[i]*p)return s[i]*p;return 10*p;}
bars('g2',LB,[{d:AI,c:'#ffb340'},{d:DI,c:'#5ab4ff'}],mx2(sum(AI,DI)));
bars('g3',LB,[{d:AO,c:'#ffb340'},{d:DO,c:'#5ab4ff'}],mx2(sum(AO,DO)));
)JS";
  h += "</script>";
  sendPage(h);
}

static void handleSdPage() {
  if (!sdOk) sdMount(false);
  sdUpdateSpace();
  String h = "<h2>SD カードとログ</h2>";
  h += "<p>カード：" + String(sdOk ? "使用中" : "なし") + "<br>容量：" + sdSpaceText() + "<br>時計：" + clockText() +
       "<br>最後のバックアップ：" + sdLastBackup + "</p>";
  if (sdOk) {
    h += "<form method=post action=/sd/backup><button type=submit>今すぐバックアップ</button></form>";
    h += "<form method=post action=/sd/restore onsubmit=\"return confirm('SD カードの設定で上書きして再起動します。よろしいですか？')\">"
         "<button type=submit class=off>SD から設定を復元</button></form>";
  }
  h += "<form method=post action=/sd/format onsubmit=\"return confirm('SD カードの中身をすべて消します（ログも消えます）。よろしいですか？')\">"
       "<button type=submit class=off>SD カードを消去・フォーマット</button></form>";
  if (sdOk) {
    h += "<h3>ファイル</h3><p>";
    File dir = SD.open(SD_LOGDIR);
    std::vector<String> names;
    if (dir) {
      File e;
      while ((e = dir.openNextFile())) {
        if (!e.isDirectory()) names.push_back(String(e.name()) + "|" + String((unsigned long)e.size()));
        e.close();
      }
      dir.close();
    }
    std::sort(names.begin(), names.end());
    h += "<a href='/sd/file?f=settings.txt'>settings.txt</a>（設定）<br><a href='/sd/file?f=energy.txt'>energy.txt</a>（電力量）<br>";
    for (int i = (int)names.size() - 1; i >= 0; i--) {
      int bar = names[i].indexOf('|');
      String n = names[i].substring(0, bar);
      int slash = n.lastIndexOf('/');
      if (slash >= 0) n = n.substring(slash + 1);
      h += "<a href='/sd/file?f=log/" + n + "'>" + n + "</a>（" + names[i].substring(bar + 1) + " バイト）<br>";
    }
    h += "</p><p class=s>ログ（CSV）は1分ごとに、接続中の機器の残量・入出力・AC/DC の状態を記録しています。Excel で開けます。</p>";
  }
  sendPage(h);
}

static void handleSdFile() {
  String f = web.arg("f");
  bool okName = f.length() > 0 && f.length() < 40 && f.indexOf("..") < 0;
  for (size_t i = 0; okName && i < f.length(); i++) {
    char c = f[i];
    okName = isalnum((unsigned char)c) || c == '.' || c == '_' || c == '-' || c == '/';
  }
  if (!sdOk || !okName) {
    webText(404, "ファイルがありません");
    return;
  }
  String path = String(SD_DIR) + "/" + f;
  File file = SD.open(path.c_str(), FILE_READ);
  if (!file) {
    webText(404, "ファイルがありません");
    return;
  }
  int slash = f.lastIndexOf('/');
  web.sendHeader("Content-Disposition", "attachment; filename=" + f.substring(slash + 1));
  web.streamFile(file, f.endsWith(".csv") ? "text/csv" : "text/plain");
  file.close();
}

static void handleSdAction(int what) {  // 0 backup, 1 restore, 2 format
  String msg;
  if (what == 0) {
    sdSettingsDirty = sdEnergyDirty = true;
    sdFlush(true);
    msg = sdOk ? "バックアップしました。" : "SD カードに書けませんでした。";
  } else if (what == 1) {
    if (sdOk && sdRestore()) {
      msg = "復元しました。CoreS3 を再起動します。";
      restartAt = millis() + 2000;
    } else {
      msg = "SD カードに設定のバックアップがありません。";
    }
  } else {
    msg = sdFormat() ? "SD カードを消去しました。今の設定を書き直しました。" : "SD カードを使えませんでした。カードを入れ直すか、PC でフォーマットしてください。";
  }
  sendPage("<h2>SD カード</h2><p>" + msg + "</p>");
  requestRender();
}

// ---- spoken commands (one Siri shortcut for everything) ----
// /api/voice?text=...  e.g. "ACオン" "2番のDCをつけて" "AORA10に切り替え" "残量は"
static String voiceNormalize(String t) {
  static const char *rep[][2] = {
      {"０", "0"}, {"１", "1"}, {"２", "2"}, {"３", "3"}, {"４", "4"}, {"５", "5"}, {"６", "6"}, {"７", "7"},
      {"８", "8"}, {"９", "9"}, {"Ａ", "A"}, {"Ｃ", "C"}, {"Ｄ", "D"}, {"Ｏ", "O"}, {"Ｎ", "N"}, {"Ｆ", "F"},
      {"エーシー", "AC"}, {"えーしー", "AC"}, {"エイシー", "AC"}, {"ＡＣ", "AC"}, {"Ac", "AC"}, {"ac", "AC"}, {"交流", "AC"}, {"ディーシー", "DC"}, {"でぃーしー", "DC"}, {"ディシー", "DC"}, {"デイシー", "DC"}, {"ＤＣ", "DC"}, {"Dc", "DC"}, {"dc", "DC"},
      {"デーシー", "DC"}, {"直流", "DC"}, {"一番", "1番"}, {"二番", "2番"}, {"三番", "3番"}, {"四番", "4番"},
      {"いちばん", "1番"}, {"にばん", "2番"}, {"さんばん", "3番"}, {"よんばん", "4番"}, {" ", ""}, {"　", ""},
      // "ポタ電2" (portable power station No.2) and the ways dictation may write it
      {"ポータブル電源", "ポタ電"}, {"ポータブルでんげん", "ポタ電"}, {"ぽた電", "ポタ電"}, {"ポタデン", "ポタ電"},
      {"ぽたでん", "ポタ電"}, {"ポタ電一", "ポタ電1"}, {"ポタ電二", "ポタ電2"}, {"ポタ電三", "ポタ電3"},
      {"ポタ電四", "ポタ電4"}, {"ポタ電いち", "ポタ電1"}, {"ポタ電さん", "ポタ電3"}, {"ポタ電よん", "ポタ電4"},
      // "2号機" = station 2
      {"一号機", "1号機"}, {"二号機", "2号機"}, {"三号機", "3号機"}, {"四号機", "4号機"}, {"いちごうき", "1号機"},
      {"にごうき", "2号機"}, {"さんごうき", "3号機"}, {"よんごうき", "4号機"}, {"号器", "号機"},
      {"五号機", "5号機"}, {"六号機", "6号機"}, {"七号機", "7号機"}, {"八号機", "8号機"}, {"九号機", "9号機"},
      {"十号機", "10号機"}, {"じゅうごうき", "10号機"}, {"ごごうき", "5号機"}, {"ろくごうき", "6号機"},
      {"ななごうき", "7号機"}, {"はちごうき", "8号機"}, {"きゅうごうき", "9号機"},
      {"転倒", "点灯"}, {"店頭", "点灯"}};  // "てんとう" homophones of 点灯
  for (auto &r : rep) t.replace(r[0], r[1]);
  for (size_t i = 0; i < t.length(); i++)  // ASCII to upper case only (leave UTF-8 bytes alone)
    if (t[i] >= 'a' && t[i] <= 'z') t.setCharAt(i, t[i] - 32);
  return t;
}

static bool hasAny(const String &t, std::initializer_list<const char *> words) {
  for (auto w : words)
    if (t.indexOf(w) >= 0) return true;
  return false;
}


// "%E3%81%82..." -> UTF-8 text (when the shortcut encoded the words twice)
static String urlDecode(const String &in) {
  String out;
  for (size_t i = 0; i < in.length(); i++) {
    char c = in[i];
    if (c == '+') out += ' ';
    else if (c == '%' && i + 2 < in.length() + 0 && isxdigit((unsigned char)in[i + 1]) && isxdigit((unsigned char)in[i + 2])) {
      char h[3] = {in[i + 1], in[i + 2], 0};
      out += (char)strtol(h, nullptr, 16);
      i += 2;
    } else out += c;
  }
  return out;
}

// A level 0..10 from the text, else -1. Siri writes spoken numbers as kana or
// homophone kanji ("に"=2, "後"=5, "級"=9, "寿"=10 ...), so accept those too.
// Only called once the text is already known to be a light command.
static int parseLevel(const String &t) {
  if (t.indexOf("10") >= 0) return 10;
  // Longer / more specific readings first so "しち"(7) is not caught as "し"(4).
  static const struct { const char *w; int n; } R[] = {
      {"じゅう", 10}, {"十", 10}, {"寿", 10},
      {"きゅう", 9}, {"九", 9}, {"級", 9},
      {"はち", 8}, {"八", 8},
      {"しち", 7}, {"なな", 7}, {"七", 7},
      {"ろく", 6}, {"六", 6},
      {"いち", 1}, {"一", 1}, {"位置", 1},
      {"さん", 3}, {"三", 3},
      {"よん", 4}, {"四", 4}, {"師", 4},
      {"ご", 5}, {"五", 5}, {"後", 5}, {"語", 5}, {"御", 5},
      {"に", 2}, {"二", 2},
      {"し", 4}, {"く", 9},            // single-char fallbacks last
      {"ぜろ", 0}, {"零", 0}};
  for (auto &e : R)
    if (t.indexOf(e.w) >= 0) return e.n;
  for (size_t i = 0; i < t.length(); i++)
    if (t[i] >= '0' && t[i] <= '9') return t[i] - '0';
  return -1;
}

// Spoken commands (fixed set, always about the station on screen except the
// switching ones):
//   1号機 / 2号機 / 3号機 / 4号機   show that station
//   次の号機                        show the next one
//   残量                            read out the station on screen
//   ACオン / ACオフ / DCオン / DCオフ  switch the station on screen (no confirmation)
static String voiceCommand(String text, bool confirmed) {
  (void)confirmed;
  Serial.printf("[voice] raw '%s'\n", text.c_str());
  for (int k = 0; k < 2 && text.indexOf('%') >= 0; k++) text = urlDecode(text);
  String t = voiceNormalize(text);
  Serial.printf("[voice] '%s'\n", t.c_str());
  if (!t.length()) return "言葉が届いていません。ショートカットの URL の最後に「音声入力されたテキスト」が付いているか確認してください";
  const char *help = "「1号機」から「9号機」、「次の号機」、「残量」、「AC オン」「AC オフ」「DC オン」「DC オフ」、照明の「明るさ0〜10」のどれかを話してください";

  // 外部照明（MOSFET）: 「明るさN」(N=0..10)。0=消灯、10=全灯。点灯/消灯も可。
  // Siri はこの照明用に確保。認識が安定する「明るさ」のみを合言葉にする。
  if (hasAny(t, {"明るさ", "あかるさ", "点灯", "消灯"})) {
    if (hasAny(t, {"消灯", "けして", "けす"})) return extLightMsg(0);
    int n = parseLevel(t);
    if (n >= 0) return extLightMsg(n);
    if (hasAny(t, {"点灯", "つけて", "つけ"})) return extLightMsg(extLightLast);
    return "照明は「明るさ0」から「明るさ10」で操作してください（0で消灯）";
  }

  bool ac = t.indexOf("AC") >= 0, dc = t.indexOf("DC") >= 0;
  bool on = hasAny(t, {"オン", "ON", "音"});
  bool off = hasAny(t, {"オフ", "OFF"});
  if (ac || dc) {  // AC / DC: always the station on screen
    if (ac && dc) return help;
    if (on == off) return String(ac ? "AC" : "DC") + " オンか " + (ac ? "AC" : "DC") + " オフで話してください";
    return setOutput(activeSlot, ac, on ? 1 : 0, true);
  }
  if (hasAny(t, {"次", "つぎ"})) {  // 次の号機
    Lock l;
    int to = nextSlot(activeSlot);
    if (to < 0) return "機器が登録されていません";
    activeSlot = to;
    saveSlots();
    requestRender();
    return stationName(to) + " を表示しました";
  }
  for (int i = MAX_SLOTS - 1; i >= 0; i--) {  // 1号機 - 9号機
    String n = String(i + 1);
    if (t.indexOf(n + "号") < 0) continue;
    Lock l;
    if (!slots[i].valid()) return n + "号機は登録されていません";
    activeSlot = i;
    saveSlots();
    requestRender();
    Serial.printf("[voice] show No.%d\n", i + 1);
    return stationName(i) + " を表示しました";
  }
  if (hasAny(t, {"残量", "残り", "ざんりょう"})) return sayStatus(activeSlot);
  return String("分かりませんでした。") + help;
}

static void handleShortcuts() {
  String h = "<h2>iPhone ショートカット</h2>";
  h += String("<a class=b href='") + SC_DEFAULT_URL + "'>" + SC_DEFAULT_NAME + " を追加</a>";
  for (int k = 0; k < SC_MAX; k++) {
    if (!scUrl[k].length()) continue;
    h += "<a class=b href='" + htmlEsc(scUrl[k]) + "'>" + htmlEsc(scName[k].length() ? scName[k] : scUrl[k]) + " を追加</a>";
  }
  h += "<p class=s>押すとショートカットアプリが開きます。「ショートカットを追加」を押してください。"
         "追加したら「Hey Siri、電源」と呼び、続けて命令を話します。</p>";
  h += "<h3>自分で作る場合（「電源」ショートカットの中身）</h3><ol>"
       "<li>「テキストを音声入力」（言語：日本語）</li>"
       "<li>「URLの内容を取得」 <code>http://bluetti-cores3.local/api/voice?text=</code>＋「音声入力されたテキスト」</li>"
       "<li>「テキストを読み上げる」（URLの内容）</li></ol>"
       "<p>「Hey Siri、電源」→ 続けて「1号機」〜「9号機」「次の号機」「残量」「AC オン」「AC オフ」「DC オン」「DC オフ」、外部照明の「明るさ0」〜「明るさ10」（0で消灯）のどれかで答えます。AC / DC は画面に表示中の号機を操作します。"
       "音声での DC オフは確認なしで実行します。</p>"
       "<h3>共有リンクの作り方</h3><p>ショートカットを長押し →「共有」→「iCloud リンクをコピー」。コピーしたリンクを「設定」ページに貼り付けます。</p>";
  sendPage(h);
}

static void sdWebRoutes() {
  web.on("/charger", HTTP_GET, handleCharger);
  web.on("/logs", HTTP_GET, handleLogs);
  web.on("/logs.zip", HTTP_GET, handleLogsZip);
  web.on("/update", HTTP_GET, handleUpdate);
  web.on("/settings", HTTP_GET, handleSettingsForm);
  web.on("/settings", HTTP_POST, handleSettingsSave);
  web.on("/sd", HTTP_GET, handleSdPage);
  web.on("/sd/file", HTTP_GET, handleSdFile);
  web.on("/sd/backup", HTTP_POST, [] { handleSdAction(0); });
  web.on("/sd/restore", HTTP_POST, [] { handleSdAction(1); });
  web.on("/sd/format", HTTP_POST, [] { handleSdAction(2); });
  web.on("/shortcuts", HTTP_GET, handleShortcuts);
  web.on("/stats", HTTP_GET, handleStats);
  web.on("/api/time", [] {  // the page sends the phone's clock
    time_t e = (time_t)web.arg("epoch").toInt();
    if (e > 1700000000 && (!clockValid() || labs((long)(e - time(nullptr))) > 30)) clockSet(e, "phone");
    webText(200, clockText("%Y-%m-%d %H:%M:%S"));
  });
  web.on("/api/show", [] {  // show another station on the screen: ?st=N, or the next one
    int i = web.hasArg("st") ? webSlot() : -3;
    String r;
    {
      Lock l;
      if (i == -3) i = nextSlot(activeSlot);
      if (i < 0) r = "その号機は登録されていません";
      else {
        activeSlot = i;
        saveSlots();
        requestRender();
        r = stationName(i) + " を表示しました";
      }
    }
    webText(200, r);
  });
  web.on("/api/next", [] {
    String r;
    {
      Lock l;
      int i = nextSlot(activeSlot);
      if (i < 0) r = "機器が登録されていません";
      else {
        activeSlot = i;
        saveSlots();
        requestRender();
        r = stationName(i) + " を表示しました";
      }
    }
    webText(200, r);
  });
  web.on("/api/voice", [] { webText(200, voiceCommand(web.arg("text"), web.arg("confirm") == "1")); });
}

void setup() {
  auto cfg = M5.config();
  cfg.serial_baudrate = 115200;
  M5.begin(cfg);
  Serial.println(FW_VERSION);
  {
    static const char *why[] = {"unknown", "power on", "reset pin", "software", "crash", "int watchdog",
                                "task watchdog", "watchdog", "deep sleep", "brownout", "sdio"};
    int r = (int)esp_reset_reason();
    Serial.printf("[sys] boot, reset reason: %s\n", (r >= 0 && r <= 10) ? why[r] : "?");
  }
  // UI watchdog: if loop() stops for 20 s (a hang), the chip reboots by itself
  esp_task_wdt_init(20, true);
  esp_task_wdt_add(nullptr);
  // The CoreS3 panel is landscape (320x240) at its default rotation 0.
  // Make sure we end up landscape whatever the library default is.
  if (M5.Display.width() < M5.Display.height()) M5.Display.setRotation(M5.Display.getRotation() ^ 1);
  loadVol();
  M5.Display.setBrightness(0);
  dataLock = xSemaphoreCreateRecursiveMutex();
  clockFromRtc();
  {  // black box: after an abnormal restart, say what each part was doing
    esp_reset_reason_t r = esp_reset_reason();
    bool abnormal = r == ESP_RST_PANIC || r == ESP_RST_INT_WDT || r == ESP_RST_TASK_WDT || r == ESP_RST_WDT ||
                    r == ESP_RST_BROWNOUT;
    static const char *why[] = {"unknown", "power on", "reset pin", "software", "crash", "int watchdog",
                                "task watchdog", "watchdog", "deep sleep", "brownout", "sdio"};
    evKeepRestore(r == ESP_RST_POWERON);
    evLog(String("boot: ") + ((int)r >= 0 && (int)r <= 10 ? why[(int)r] : "?") + " code=" + String((int)r));
    if (abnormal && g_bb.magic != BB_MAGIC) evLog("blackbox: empty - the power was cut (power button or supply), not a freeze");
    if (abnormal && g_bb.magic == BB_MAGIC) {
      static const char *sn[BB_SLOTS] = {"main", "ble", "web", "sd"};
      String line = "blackbox:";
      for (int k = 0; k < BB_SLOTS; k++) {
        if (!g_bb.s[k].ms) continue;
        uint32_t age = g_bb.now - g_bb.s[k].ms;
        line += String(" ") + sn[k] + "=" + bbName(k, g_bb.s[k].code);
        if (g_bb.s[k].arg) line += "(" + String(g_bb.s[k].arg) + ")";
        line += " " + String(age / 1000) + "." + String(age % 1000 / 100) + "s";
      }
      evLog(line);
    }
    memset(&g_bb, 0, sizeof(g_bb));
    g_bb.magic = BB_MAGIC;
    loadLogPrefs();
    if (abnormal && logAuto) {  // sent once Wi-Fi is up
      logSendWhy = String("after an abnormal restart (") + why[(int)r] + ")";
      logSendReq = 1;
    }
  }
  sntp_set_time_sync_notification_cb(onNtpSync);
  loadSlots();
  loadShortcuts();
  bool restored = false;
  if (sdMount(false) && registeredCount() == 0 && sdHasSettings()) {  // empty flash (installer) + backup on the card
    restored = sdRestore();
    loadSlots();
  }
  loadStandby();
  bluetti_ota_set_version(FW_VER);
  bluetti_ota_boot_check();
  bluetti_ota_begin();
  loadEnergyMode();
  loadBrightMode();
  if (restored) {
    flash = "SETTINGS RESTORED FROM SD";
    flashUntil = millis() + 5000;
  }
  for (int i = 0; i < MAX_SLOTS; i++)  // rated capacity: always from the model (no manual value)
    capWh[i] = capDefaultFor(slots[i].name);

  applyLook();
  canvas.setPsram(true);
  canvas.setColorDepth(16);
  canvas.createSprite(SCR_W, SCR_H);
  loadFonts();
  readBoardBattery();
  lightBegin();
  extLightBegin();
  render();
  setScreen(true);

  uint32_t t0 = millis();
  while (!Serial && millis() - t0 < 1500) delay(10);
  Serial.println("\nBLUETTI controller (M5Stack CoreS3)");
  Serial.printf("[power] battery %d%%%s\n", boardBat, boardCharging ? " (charging)" : "");
  for (int i = 0; i < MAX_SLOTS; i++)
    if (slots[i].valid())
      Serial.printf("No.%d %s (%s)%s\n", i + 1, slots[i].addr.c_str(), slots[i].name.c_str(), i == activeSlot ? " *" : "");

  for (int i = 0; i < MAX_SLOTS; i++) links[i].rx = xQueueCreate(8, sizeof(Chunk));
  advQueue = xQueueCreate(32, sizeof(Advert));
  cmdQueue = xQueueCreate(8, sizeof(Cmd));
  NimBLEDevice::init("");
  NimBLEDevice::setMTU(517);
  pairSetup();  // the Tab5 pairing service (advertised only from the Wi-Fi page)
  NimBLEDevice::setPower(ESP_PWR_LVL_P9);
  NimBLEScan *scan = NimBLEDevice::getScan();
  scan->setAdvertisedDeviceCallbacks(&scanCB, true);
  scan->setMaxResults(0);
  scan->setActiveScan(true);
  scan->setInterval(100);
  scan->setWindow(99);
  xTaskCreatePinnedToCore(bleTask, "ble", 16 * 1024, nullptr, 1, nullptr, 0);
  xTaskCreatePinnedToCore(keyTask, "blekey", 16 * 1024, nullptr, 2, nullptr, 0);  // key exchanges (ECDH needs stack)

  {
    Preferences p;
    p.begin("ui", true);
    uiLang = p.getUChar("lang", 0) ? 1 : 0;
    touchHold = constrain((int)p.getUChar("touch", 0), 0, 2);
    touchDx = constrain((int)p.getShort("tdx", 0), -40, 40);
    touchDy = constrain((int)p.getShort("tdy", 0), -40, 40);
    uiLook = constrain((int)p.getUChar("look", 0), 0, 2);
    p.end();
    applyLook();
    p.begin("pair", true);
    pairTab5 = p.getString("tab5", "");
    pairNum = p.getUChar("num", 0);
    pairKey = p.getString("key", "");
    if (paired()) advStart();  // the Tab5 finds it again after a restart
    p.end();
  }
  loadWx();
  // outside temperature: not on the CoreS3 (2026-12-22, the Tab5 shows it); wxTask kept for later
  (void)wxTask;
  loadWifi();  // Wi-Fi remote: only if a network has been set and switched on
  if (wifiOn && wifiAny()) wifiApply();
}

// Serial debug: 'F' forgets all registered stations and reboots, 'T' shows sample data.
static void handleSerial() {
  while (Serial.available()) {
    int c = Serial.read();
    if (c == 'F') {
      forgetAllSlots();
      sdFlush(true);  // otherwise the card would bring them back at the next boot
      Serial.println("forgot all registered stations, rebooting");
      Serial.flush();
      ESP.restart();
    }
    if (c == 'D' || c == 'd') startDump();  // survey all registers of the station on screen
  if (c == 'L' || c == 'l') {  // watch for changing registers (find a setting's register)
    if (activeSlot < 0 || !activeLive()) {
      Serial.println("[watch] the station on screen is not connected");
    } else {
      watchHave[activeSlot] = false;
      watchUntil = millis() + 180000;
      watchSlot = activeSlot;
      Serial.printf("[watch] started for No.%d for 3 min. Keep still, wait for 'baseline captured', then toggle the feature.\n",
                    activeSlot + 1);
    }
  }
    if (c == 'V' || c == 'v') Serial.println(FW_VERSION);
    if (c == 'T' && A()) {
      Lock l;
      Status &st = S();
      st.valid = true;
      st.model = "AORA300";
      st.soc = 87;
      st.acIn = 0;
      st.dcIn = 212;
      st.acOut = 145;
      st.dcOut = 12;
      st.acOn = 1;
      st.dcOn = 0;
      A()->conn = "CONNECTED";
      requestRender();
    }
  }
}

static uint32_t lastFrame = 0;

void loop() {
  static uint32_t lastLoop = 0, lastSys = 0;
  uint32_t now = millis();
  esp_task_wdt_reset();
  if (bleBeat && now - bleBeat > BLE_HANG_MS) {  // BLE task stuck: start over
    Serial.printf("[sys] BLE task stuck for %lu s, rebooting\n", (unsigned long)((now - bleBeat) / 1000));
    Serial.flush();
    ESP.restart();
  }
  if (now - lastSys > 600000) {  // every 10 min: memory health, to catch leaks
    lastSys = now;
    Serial.printf("[sys] up %lu min, heap %u free (min %u, largest %u)\n", (unsigned long)(now / 60000),
                  (unsigned)ESP.getFreeHeap(), (unsigned)ESP.getMinFreeHeap(), (unsigned)ESP.getMaxAllocHeap());
  }
  static uint32_t lastTouchCheck = 0;
  if (now - lastTouchCheck > 10000) {
    lastTouchCheck = now;
    touchHealth();
  }
  if (lastLoop && now - lastLoop > 80) Serial.printf("[ui] loop stalled %lu ms\n", (unsigned long)(now - lastLoop));
  lastLoop = now;
  bbMark(BB_MAIN, 1);
  M5.update();
  handleSerial();
  handleInput();
  bbMark(BB_MAIN, 2);
  wifiLoop();
  pairLoop();
  logSendLoop();
  bbMark(BB_MAIN, 3);
  sdLoop();
  bbMark(BB_MAIN, 4);
  if (restartAt && due(restartAt)) {
    Serial.println("[sys] restarting after a restore");
    Serial.flush();
    ESP.restart();
  }
  if (readBoardBattery()) requestRender();
  lightLoop();
  timeDiagLoop();
  if (splashUntil && (int32_t)(splashUntil - millis()) <= 0) {  // splash over: show the real screen
    splashUntil = 0;
    requestRender();
  }
  if (energyMode == EM_CLOCK) {  // the clock panel: redraw when the minute turns
    static int lastMin = -1;
    time_t now = time(nullptr);
    int m = (int)(now / 60);
    if (m != lastMin) {
      lastMin = m;
      requestRender();
    }
  }
  if (errorSoundPending) {  // a switch the station didn't accept
    errorSoundPending = false;
    sndError();
  }
  if (flash && millis() > flashUntil) {  // the header message expires on its own
    Lock l;
    flash = nullptr;
    requestRender();
  }
  if (needRender && screenOn && millis() - lastFrame > 30) {
    needRender = false;
    lastFrame = millis();
    render();
  }
  bbMark(BB_MAIN, 5);
  delay(5);
}

// ---- settings from the Tab5's screen (requests over the Tab5 link) ----
static String cfgJson() {
  String j = "{\"lang\":" + String(uiLang) + ",\"look\":" + String(uiLook) + ",\"touch\":" + String(touchHold) +
             ",\"bright\":" + String(brightMode) + ",\"vol\":" + String(sndVol) + ",\"limit\":" + String(slotLimit) + ",\"max\":" + String(MAX_SLOTS) +
             ",\"nick\":" + jsonQ(logNick) + ",\"auto\":" + String(logAuto ? 1 : 0) +
             ",\"wx\":" + String((wxZip.length() == 7 || wxLat != 0 || wxLon != 0) ? 1 : 0) + ",\"ssid1\":" + jsonQ(wifiSsid) +
             ",\"ssid2\":" + jsonQ(wifiSsid2) + ",\"pref\":" + String(wifiPref) + ",\"units\":[";
  Lock l;
  bool first = true;
  for (int i = 0; i < MAX_SLOTS; i++) {
    if (!slots[i].valid()) continue;
    j += String(first ? "" : ",") + "{\"st\":" + String(i + 1) + ",\"name\":" + jsonQ(deviceLabel(slots[i])) +
         ",\"cap\":" + String((unsigned long)capWh[i]) + ",\"sbac\":" + String(sbAC[i]) + ",\"sbdc\":" + String(sbDC[i]) + "}";
    first = false;
  }
  return j + "]}";
}
static String nearJson() {  // stations seen, not registered here, strongest first (at most 8)
  Lock l;
  std::vector<const Device *> v;
  for (const Device &d : found)
    if (slotOf(d.addr) < 0 && millis() - d.seen < 60000) v.push_back(&d);
  std::sort(v.begin(), v.end(), [](const Device *a, const Device *b) { return a->rssi > b->rssi; });
  String j = "{\"full\":" + String(registeredCount() >= slotLimit ? 1 : 0) + ",\"near\":[";
  for (size_t k = 0; k < v.size() && k < 8; k++)
    j += String(k ? "," : "") + "{\"name\":" + jsonQ(deviceLabel(*v[k])) + ",\"addr\":" + jsonQ(v[k]->addr) +
         ",\"rssi\":" + String(v[k]->rssi) + "}";
  return j + "]}";
}
static void logNickSet(const String &nick, bool autoSend) {
  logNick = nick.substring(0, 20);
  logAuto = autoSend;
  saveLogPrefs();
  evLog("settings: log nickname copied from the Tab5");
}
static String settingsCall(const String &route, const String &q, int slot) {
  if (route == "/api/cfg") return cfgJson();
  if (route == "/api/setui") {
    if (qArg(q, "lang").length()) uiLang = qArg(q, "lang").toInt() ? 1 : 0;
    if (qArg(q, "look").length()) uiLook = constrain((int)qArg(q, "look").toInt(), 0, 2);
    if (qArg(q, "touch").length()) touchHold = constrain((int)qArg(q, "touch").toInt(), 0, 2);
    if (qArg(q, "bright").length()) {
      brightMode = constrain((int)qArg(q, "bright").toInt(), 0, BR_COUNT - 1);
      saveBrightMode();
    }
    if (qArg(q, "vol").length()) {
      sndVol = constrain((int)qArg(q, "vol").toInt(), 0, 10);
      applyVol();
      saveVol();
      sndTap();  // the CoreS3 beeps at the new level
    }
    applyLook();
    Preferences p;
    p.begin("ui", false);
    p.putUChar("lang", uiLang);
    p.putUChar("touch", touchHold);
    p.putUChar("look", uiLook);
    p.end();
    sdSettingsDirty = true;
    requestRender();
    evLog("settings: display changed from the Tab5");
    return "ok";
  }
  if (route == "/api/setwx") {  // the Tab5's home spot (1/100000 degrees), "clear" = none
    if (qArg(q, "clear") == "1") {
      wxZip = "";
      wxLat = wxLon = 0;
    } else {
      wxZip = "";
      wxLat = qArg(q, "lat").toInt() / 100000.0f;
      wxLon = qArg(q, "lon").toInt() / 100000.0f;
    }
    wxTemp10 = -9999;
    saveWx();
    wxKick = true;
    evLog("settings: weather place copied from the Tab5");
    return "ok";
  }
  if (route == "/api/setlog") {
    logNickSet(urlDec(qArg(q, "nick")), qArg(q, "auto") == "1");
    return "ok";
  }
  if (route == "/api/setwifi") {
    String s1 = urlDec(qArg(q, "s1")), s2 = urlDec(qArg(q, "s2"));
    if (!s1.length() && !s2.length()) return "no network";
    wifiSsid = s1;
    wifiPass = urlDec(qArg(q, "p1"));
    wifiSsid2 = s2;
    wifiPass2 = urlDec(qArg(q, "p2"));
    wifiPref = constrain((int)qArg(q, "pref").toInt(), 0, 3);
    wifiOn = true;
    saveWifi();
    wifiApplyAt = millis() + 3000;
    evLog("settings: Wi-Fi copied from the Tab5");
    return "ok";
  }
  if (route == "/api/setsb") {
    if (slot < 0) return "unknown unit";
    Lock l;
    if (qArg(q, "ac").length()) sbAC[slot] = constrain((int)qArg(q, "ac").toInt(), 0, (int)SB_MAX);
    if (qArg(q, "dc").length()) sbDC[slot] = constrain((int)qArg(q, "dc").toInt(), 0, (int)SB_MAX);
    saveStandby(slot);
    return "ok";
  }
  if (route == "/api/near") {
    nearWantAt = millis() | 1;
    return nearJson();
  }
  if (route == "/api/reg") {
    String a = urlDec(qArg(q, "addr"));
    Lock l;
    for (const Device &d : found)
      if (d.addr == a) {
        int r = registerDevice(d);
        if (r < 0) return "full";
        evLog("registered from the Tab5: No." + String(r + 1) + " " + deviceLabel(slots[r]));
        requestRender();
        return "ok";
      }
    return "not found";
  }
  if (route == "/api/del") {
    if (slot < 0) return "unknown unit";
    Lock l;
    evLog("deleted from the Tab5: No." + String(slot + 1) + " " + deviceLabel(slots[slot]));
    deleteSlot(slot);
    requestRender();
    return "ok";
  }
  return "unknown request";
}
