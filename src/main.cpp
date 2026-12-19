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
#include <math.h>
#include <esp_task_wdt.h>
#include <esp_system.h>
#include <vector>

#include "bluetti_crypto.h"
#include "bluetti_ota.h"
#include <mbedtls/md5.h>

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
  bool locked = false;  // waiting for its Bluetooth password
  // old-layout units with expansion batteries (AC200L / AC300 / AC240 + B300 ...):
  int packCount = 0;   // R91 packs incl. the internal one
  int packCur = 0;     // R96 the pack R92-99 describe now
  int expSoc = -1;     // R99 that pack's own %
  // BLUETTI Charger 1 / 2 (DC chargers), registers 15500-15631 as on the Tab5
  int cgKind = 0;      // 0 = a power station, 1 / 2 = Charger 1 / 2
  int cgSolarW = 0, cgSolarDV = 0, cgOutW = 0, cgOutDV = 0, cgOutCA = 0, cgAltW = 0, cgAltDV = 0;
  int cgBatW = 0, cgBatDV = 0, cgSetDV = 0, cgSetW = 0, cgTopUpW = 0, cgRev = -1;
  int cgState = 0, cgFault = 0, cgBatType = 0, cgCarDV = 0, cgR511 = 0, cgR512 = 0, cgR513 = 0;
  int cgPortDV[6] = {}, cgPortW[6] = {};
  int cgEnIn = 0, cgEnOut = 0;  // Charger 1 totals, 0.1 kWh
  uint16_t cgEnRaw[4] = {};     // 15553-15556 as read (for the A/B choice on /charger)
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
static Preferences prefs;

// ---- registered stations: slots No.1-No.9 (index 0-8), kept in flash ----
// MAX_SLOTS is what the firmware can hold; slotLimit (set on the REGISTERED
// page, saved) is how many the user lets it register and connect at once.
// 9 = the ESP32-S3 controller's 10 activities minus the scan; measured on a
// CoreS3: 9 units held, the 10th refused with HCI 0x07 (memory capacity exceeded).
static const int MAX_SLOTS = 9;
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
static String wifiSsid, wifiPass;
static bool wifiOn = false;     // user switch (saved)
static bool wifiSetup = false;  // setup access point running (not saved)

static void loadWifi() {
  Preferences p;
  p.begin("wifi", true);
  wifiSsid = p.getString("ssid", "");
  wifiPass = p.getString("pass", "");
  wifiOn = p.getBool("on", false);
  p.end();
}
static void saveWifi() {
  Preferences p;
  p.begin("wifi", false);
  p.putString("ssid", wifiSsid);
  p.putString("pass", wifiPass);
  p.putBool("on", wifiOn);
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
  if (!wifiSsid.length()) return "NOT SET";
  if (!wifiOn) return "OFF";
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

static void lockSave(int i, bool on);  // Bluetooth password lock (below)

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
      lockSave(i, true);  // ask for its Bluetooth password, if it has one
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
  int lastLost = 0, lastFail = 0;  // NimBLE codes (520 = link lost, 531 = the unit ended it)
  Status status;
  const char *conn = "SEARCHING";
  volatile bool busyAC = false, busyDC = false, busyLed = false;  // a switch write is in flight
  Energy energy;
};
static Link links[MAX_SLOTS];  // links[i] serves slots[i]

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

static void dropLink(Link &L) {
  if (L.client && L.client->isConnected()) {
    L.client->disconnect();
    for (int i = 0; i < 100 && L.client->isConnected(); i++) delay(20);
  }
  Lock l;
  L.st = Link::Off;
  L.busyAC = L.busyDC = false;
  L.retryAt = millis() + 1000;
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
  bleWrite(L, L.encrypted ? L.crypto.encrypt(req) : req);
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
      return true;
    }
    delay(5);
  }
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

// ---- Bluetooth password (R7-R9), as on the Tab5 ----
// A newly registered station stays locked (only R7-R9 is read, nothing is
// shown or switched) until its 6-character password is typed on the keypad,
// or it turns out to have none, or it matches the common password. The
// password itself is never stored here; the common one only as an MD5.
static const uint16_t REG_PW = 7;
// Recovery password: only its MD5 is in the firmware. Typed at the keypad it
// unlocks without the station's own password (and never changes the station).
static const uint8_t RECOVERY_MD5[16] = {0xb3, 0x58, 0xd1, 0x29, 0x76, 0x77, 0xae, 0x4e,
                                         0x2c, 0x21, 0xdf, 0x74, 0x4e, 0x43, 0x34, 0x03};
static void md5Of(const String &s, uint8_t out[16]) {
  mbedtls_md5_ret((const unsigned char *)s.c_str(), s.length(), out);
}
static bool isRecovery(const String &s) {
  if (!s.length()) return false;
  uint8_t h[16];
  md5Of(s, h);
  return memcmp(h, RECOVERY_MD5, 16) == 0;
}
static uint8_t commonMd5[16];
static bool commonSet = false;
static void loadCommonPw() {
  Preferences p;
  p.begin("btcpw", true);
  commonSet = p.getBytes("h", commonMd5, 16) == 16;
  p.end();
}
static void setCommonPw(const String &pw) {
  if (isRecovery(pw)) return;
  Preferences p;
  p.begin("btcpw", false);
  if (pw.length()) {
    md5Of(pw, commonMd5);
    commonSet = true;
    p.putBytes("h", commonMd5, 16);
  } else {
    commonSet = false;
    p.remove("h");
  }
  p.end();
}
// R7-R9 hold 6 bytes of text; current firmware swaps the two bytes of each register
static bool pwDecode(const Bytes &regs, bool plain, String &out) {
  out = "";
  if (regs.empty() || regs.size() % 2) return false;
  bool ended = false;
  for (size_t i = 0; i < regs.size(); i++) {
    uint8_t c = regs[plain ? i : (i ^ 1)];
    if (c == 0) {
      ended = true;
      continue;
    }
    if (ended || c < 0x21 || c > 0x7e) {
      out = "";
      return false;
    }
    out += (char)c;
  }
  return true;
}
static Bytes pwEncode(const String &pw, bool plain) {
  Bytes r(6, 0);
  for (size_t i = 0; i < pw.length() && i < 6; i++) r[plain ? i : (i ^ 1)] = (uint8_t)pw[i];
  return r;
}
static bool pwIsCommon(const Bytes &regs) {
  if (!commonSet) return false;
  String a;
  uint8_t h[16];
  for (int pl = 0; pl < 2; pl++)
    if (pwDecode(regs, pl, a) && a.length()) {
      md5Of(a, h);
      if (memcmp(h, commonMd5, 16) == 0) return true;
    }
  return false;
}
static bool slotLocked[MAX_SLOTS];
static void lockSave(int i, bool on) {
  slotLocked[i] = on;
  Preferences p;
  p.begin("btlock", false);
  char k[4] = {'l', (char)('0' + i), 0};
  p.putBool(k, on);
  p.end();
}
static void loadLocks() {
  Preferences p;
  p.begin("btlock", true);
  for (int i = 0; i < MAX_SLOTS; i++) {
    char k[4] = {'l', (char)('0' + i), 0};
    slotLocked[i] = p.getBool(k, false);
  }
  p.end();
}
// 1 = a password is set, 0 = none, -1 = this model has no such registers, -2 = no answer
static int pwRead(Link &L, Bytes &regs) {
  if (!readRegisters(L, REG_PW, 3, regs)) return -2;
  String a, b;
  bool okA = pwDecode(regs, false, a), okB = pwDecode(regs, true, b);
  if (!okA && !okB) return -1;
  return a.length() || b.length() ? 1 : 0;
}
static bool writeRegs(Link &L, uint16_t addr, const Bytes &data) {  // function 0x10
  uint16_t n = data.size() / 2;
  Bytes req = {0x01, 0x10, (uint8_t)(addr >> 8), (uint8_t)addr, (uint8_t)(n >> 8), (uint8_t)n, (uint8_t)data.size()};
  req.insert(req.end(), data.begin(), data.end());
  Bytes frame;
  return transact(L, withCrc(req), frame);
}

// keypad / web -> BLE task: one request at a time
enum PwOp : uint8_t { PW_UNLOCK, PW_SET };
enum PwRes : uint8_t { PWR_IDLE, PWR_BUSY, PWR_OK, PWR_WRONG, PWR_WAIT, PWR_FAILED };
static volatile int pwReqSlot = -1;
static volatile PwOp pwReqOp = PW_UNLOCK;
static char pwReqCur[24], pwReqNext[8];
static volatile PwRes pwResult = PWR_IDLE;
static int pwWrong[MAX_SLOTS];
static uint32_t pwWaitUntil[MAX_SLOTS];
static int pwMiss[MAX_SLOTS];

static bool pwRequest(int slot, PwOp op, const String &cur, const String &next) {
  if (slot < 0 || slot >= MAX_SLOTS || pwReqSlot >= 0) return false;
  memset(pwReqCur, 0, sizeof(pwReqCur));
  memset(pwReqNext, 0, sizeof(pwReqNext));
  strncpy(pwReqCur, cur.c_str(), sizeof(pwReqCur) - 1);
  strncpy(pwReqNext, next.c_str(), sizeof(pwReqNext) - 1);
  pwReqOp = op;
  pwResult = PWR_BUSY;
  pwReqSlot = slot;
  return true;
}

static void pwUnlock(int i) {
  lockSave(i, false);
  Lock l;
  links[i].status.locked = false;
  setConn(links[i], "CONNECTED");
}

static PwRes pwRun(Link &L, PwOp op, const String &cur, const String &next) {
  int i = (int)(&L - links);
  bool recovery = isRecovery(cur);
  if (!recovery && (int32_t)(pwWaitUntil[i] - millis()) > 0) return PWR_WAIT;
  Bytes regs;
  int st = pwRead(L, regs);
  if (st == -2) return PWR_FAILED;
  bool plain = false;
  if (st == 1 && !recovery) {
    String a;
    bool m = pwDecode(regs, false, a) && a == cur;
    if (!m) {
      plain = true;
      m = pwDecode(regs, true, a) && a == cur;
    }
    if (!m) {
      plain = false;
      if (++pwWrong[i] >= 5) {  // five wrong tries: 30 s pause
        pwWrong[i] = 0;
        pwWaitUntil[i] = millis() + 30000;
        return PWR_WAIT;
      }
      return PWR_WRONG;
    }
  } else if (st == 1) {
    String a;
    plain = !(pwDecode(regs, false, a) && a.length());
  }
  pwWrong[i] = 0;
  if (op == PW_UNLOCK) {
    pwUnlock(i);
    return PWR_OK;
  }
  if (st < 0) return PWR_FAILED;  // never write where no password was recognised
  Bytes want = pwEncode(next, plain), back;
  for (int t = 0; t < 2; t++) {
    writeRegs(L, REG_PW, want);
    delay(300);  // the station applies it in the background
    if (readRegisters(L, REG_PW, 3, back) && back == want) {  // trust the read-back
      Serial.printf("[pw No.%d] password %s\n", i + 1, next.length() ? "changed" : "removed");
      if (slotLocked[i]) pwUnlock(i);
      return PWR_OK;
    }
  }
  String old;
  pwDecode(regs, plain, old);
  writeRegs(L, REG_PW, pwEncode(old, plain));  // best effort: put the old one back
  return PWR_FAILED;
}

static void pwService(Link &L) {
  if (pwReqSlot != (int)(&L - links)) return;
  String cur = pwReqCur, next = pwReqNext;
  memset(pwReqCur, 0, sizeof(pwReqCur));
  memset(pwReqNext, 0, sizeof(pwReqNext));
  PwRes res = pwRun(L, pwReqOp, cur, next);
  pwReqSlot = -1;
  pwResult = res;
  requestRender();
}

// A locked station is only asked for R7-R9 (which also keeps the link up).
// True while it stays locked.
static bool pwGate(Link &L) {
  int i = (int)(&L - links);
  if (!slotLocked[i]) return false;
  Bytes regs, p;
  int st = pwRead(L, regs);
  if (st == -2) {
    if (++pwMiss[i] < 3) return true;
    pwMiss[i] = 0;
    // silent on R7 but answering normal reads = a model without these registers
    if (!readRegisters(L, L.v1 ? 10 : 100, 1, p)) {
      L.nRead++;
      dropLink(L);
      return true;
    }
    st = -1;
  }
  pwMiss[i] = 0;
  if (st <= 0 || pwIsCommon(regs)) {
    Serial.printf("[pw No.%d] %s: unlocked\n", i + 1,
                  st == 0 ? "no password set" : st < 0 ? "no password on this model" : "common password");
    pwUnlock(i);
    return false;
  }
  {
    Lock l;
    L.status.locked = true;
  }
  setConn(L, "PASSWORD");
  return true;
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
  int t = cg1Type;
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
        v.cgTopUpW = u16(rv, 15620, 15631);
      }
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
  bool okB = okA && uxQueueMessagesWaiting(cmdQueue) == 0 && readRegisters(L, 89, 11, b);  // R91 count, R96 cur, R99 %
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
    if (capWh[li] == 0 && st.model.length()) {
      uint32_t c = capDefaultFor(st.model);
      if (c) {
        capWh[li] = c;
        saveStandby(li);
      }
    }
    int soc = u16(a, 10, 43);
    if (soc >= 0 && soc <= 100) st.soc = soc;
    st.dcIn = u16(a, 10, 36);
    st.acIn = u16(a, 10, 37);
    st.acOut = u16(a, 10, 38);
    st.dcOut = u16(a, 10, 39);
    int in = st.acIn + st.dcIn, out = st.acOut + st.dcOut;
    st.chgState = in > out ? 1 : out > 0 ? 2 : 0;
    st.packV100 = st.packI = -1;
    st.minFull = st.minEmpty = -1;
    st.hasLed = false;
    st.ledMode = -1;
    if (okB) {
      int pc = u16(b, 89, 91), pn = u16(b, 89, 96), ps = u16(b, 89, 99);
      st.packCount = (pc >= 1 && pc <= 5) ? pc : 1;
      st.packCur = (pn >= 1 && pn <= 5) ? pn : 0;
      st.expSoc = (st.packCount > 1 && ps >= 0 && ps <= 100) ? ps : -1;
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
  pollFailed(L, okA);
  if (L.st == Link::Live) setConn(L, okA && okE ? "CONNECTED" : okA ? "READ ERROR" : L.conn);
}

static void poll(Link &L) {
  pwService(L);
  if (pwGate(L)) return;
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
  bool okA = readRegisters(L, 100, 20, a);  // 102 SOC, 110.. model
  bool skip = !okA && !L.sessionHasData;    // a fresh session that can't answer is dead
  bool aborted = cmdWaiting();
  bool okB = !skip && !aborted && readRegisters(L, 140, 8, b);  // DC out, AC out, DC in, AC in
  aborted = aborted || cmdWaiting();
  bool okC = !skip && !aborted && readRegisters(L, REG_LED, 6, c);  // 2007 LED .. 2011 AC, 2012 DC
  aborted = aborted || cmdWaiting();
  Bytes d;  // the battery pack's own %: once a minute is plenty
  bool okD = false;
  if (!skip && !aborted && okA && (!L.packReadAt || millis() - L.packReadAt > 60000)) {
    L.packReadAt = millis();
    okD = readRegisters(L, 6005, 5, d);  // 6005 pack %, 6007 temperature (raw - 41)
  }
  watchTick(L);

  {
    Lock l;
    Status &st = L.status;
    if (okA) {
      String m = swapString(a, (110 - 100) * 2, 12);
      if (m.length()) st.model = m;
      {  // auto-detect the rated capacity from the model the station reports
        int li = (int)(&L - links);
        if (capWh[li] == 0 && st.model.length()) {
          uint32_t c = capDefaultFor(st.model);
          if (c) {
            capWh[li] = c;
            saveStandby(li);
            sdSettingsDirty = true;
            Serial.printf("[cap No.%d] auto-set %lu Wh from model %s\n", li + 1, (unsigned long)c, st.model.c_str());
          }
        }
      }
      st.soc = u16(a, 100, 102);
      st.packV100 = u16(a, 100, 100);
      st.packI = (int16_t)u16(a, 100, 101);
      st.chgState = u16(a, 100, 103);
      st.minFull = u16(a, 100, 104);
      st.minEmpty = u16(a, 100, 105);
      if (okD) {
        st.packSoc = u16(d, 6005, 6005);
        // 6007 = temperature raw; value - 41 = C (AORA300). Some models (AORA10)
        // return 0 here and have no battery temperature: treat that as unknown.
        int traw = u16(d, 6005, 6007);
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
static int scanDuty = -1;  // 0 = light, 1 = full, -1 = not scanning
static void startScan(bool full) {
  NimBLEScan *scan = NimBLEDevice::getScan();
  int want = full ? 1 : 0;
  if (scan->isScanning() && scanDuty == want) return;
  if (scan->isScanning()) scan->stop();
  scan->clearResults();
  if (full) {
    scan->setInterval(100);
    scan->setWindow(99);
  } else {
    scan->setInterval(320);  // listen 40 ms of every 320 ms
    scan->setWindow(40);
  }
  scanDuty = want;
  scan->start(0, nullptr, false);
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
  setConn(L, "CONNECTING");
  if (!L.client) {
    L.client = NimBLEDevice::createClient();
    L.client->setConnectTimeout(5);
  }
  if (!L.client->connect(NimBLEAddress(L.dev.addr.c_str(), L.dev.type))) {
    L.nFail++;
    L.lastFail = L.client->getLastError();
    Serial.printf("[ble] connect failed (%d)\n", L.lastFail);
    return false;
  }
  L.nConn++;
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
  enum Kind : uint8_t { OpenList, CloseList, Toggle, Dump } kind;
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
    }
    loadEnergy(i);  // stored totals for the station now in this number (or zero)
  }
}

// One pass over everything: commands, scanning, and each registered station.
static void bleStep() {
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
  bool needScan = listOpen, anyConnected = false, anyHandshake = false;
  for (int i = 0; i < MAX_SLOTS; i++) {
    if (!links[i].dev.valid()) continue;
    if (links[i].st == Link::Off) needScan = true;
    if (links[i].st == Link::Live) anyConnected = true;
    if (links[i].st == Link::Handshake) anyHandshake = true;
  }
  if (anyHandshake) stopScan();
  else if (needScan) startScan(!anyConnected || (listOpen && listPage == PAGE_NEAR));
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

  for (int i = 0; i < MAX_SLOTS; i++) {
    Link &L = links[i];
    if (!L.dev.valid()) continue;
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
          if (strcmp(L.conn, "SEARCHING") != 0) setConn(L, "SEARCHING");
          break;
        }
        if (!due(L.retryAt)) break;
        if (anyHandshake) break;  // one key exchange at a time
        stopScan();
        if (doConnect(L)) {
          anyHandshake = true;
          setConn(L, "PAIRING");
          setSt(L, Link::Handshake);
        } else {
          setConn(L, "SEARCHING");
          L.retryAt = millis() + 3000;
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
          L.retryAt = millis() + 1000;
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
        L.retryAt = millis() + 1000;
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
static const Rect R_WIFI_SETUP = {6, 190, 150, 44}, R_WIFI_ONOFF = {164, 190, 150, 44};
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
  void update() {  // call after M5.update()
    const auto &d = M5.Touch.getDetail();
    bool pressed = d.isPressed();
    if (pressed || d.wasClicked()) {
      x_ = d.x;
      y_ = d.y;
    }
    // A very short tap can start and end between two updates (e.g. while the
    // screen is being drawn): we only see it as "clicked". Count it as a tap.
    if (!pressed && !down_ && d.wasClicked()) {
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
  canvas.drawString(String(number), x + 11, cy + 1);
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
  canvas.drawString(title, tx, 16);
  if (registeredCount() >= 2) {
    canvas.setTextColor(C_SUB);
    canvas.drawString(">", tx + canvas.textWidth(title) + 6, 16);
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
    canvas.drawString(String(boardBat) + "%", bx + 26, 16);
  }

  bool live = strcmp(connText(), "CONNECTED") == 0;
  String msg = connText();
  uint16_t col = live ? C_GREEN : C_AMBER;
  if (flash && millis() < flashUntil) {
    msg = flash;
    col = C_RED;
  } else if (live && S().packTemp > -100) {  // battery temperature next to CONNECTED
    msg = String(S().packTemp) + "C  " + msg;
  }
  canvas.setFont(&fLbl.font);
  canvas.setTextColor(col);
  canvas.setTextDatum(textdatum_t::middle_right);
  canvas.drawString(msg, 250, 16);
  int dotX = 250 - canvas.textWidth(msg) - 8;
  canvas.fillCircle(dotX, 16, 3, col);  // Bluetooth link

  // Wi-Fi fan to the left of the Bluetooth dot: green = connected,
  // amber = connecting, blue = setup access point. Hidden when Wi-Fi is off.
  if (wifiOn || wifiSetup) {
    uint16_t wc = wifiConnected() ? C_GREEN : wifiSetup ? C_BLUE : C_AMBER;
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
    canvas.drawString(labels[i], x + 10, cy);
    canvas.setFont(&fVal.font);
    canvas.setTextColor(vals[i] > 0 ? C_TEXT : C_SUB);
    canvas.setTextDatum(textdatum_t::middle_right);
    String v = vals[i] < 0 ? String("-") : String(vals[i]) + "W";
    canvas.drawString(v, x + COL_W - 10, cy + 1);
  }
}

static void drawSwitch(const Rect &r, const char *name, int on, bool busy) {
  uint16_t bg = on == 1 ? C_GREEN : C_OFF;
  canvas.fillRoundRect(r.x, r.y, r.w, r.h, 14, bg);
  if (busy) canvas.drawRoundRect(r.x, r.y, r.w, r.h, 14, C_TEXT);
  uint16_t fg = on == 1 ? C_BG : C_TEXT;
  canvas.setFont(&fBtn.font);
  canvas.setTextColor(fg);
  int cy = r.y + r.h / 2 + 1;
  canvas.setTextDatum(textdatum_t::middle_left);
  canvas.drawString(name, r.x + 16, cy);
  const char *st = busy ? "..." : on == 1 ? "ON" : on == 0 ? "OFF" : "-";
  canvas.setTextDatum(textdatum_t::middle_right);
  canvas.drawString(st, r.x + r.w - 16, cy);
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
  canvas.drawString("LIGHT", r.x + r.w / 2, r.y + 22);
  canvas.setFont(&fLbl.font);
  const char *nm = mode == 1 ? "COOL" : mode == 2 ? "WARM" : mode == 3 ? "SOS" : "OFF";
  canvas.drawString(nm, r.x + r.w / 2, r.y + r.h - 16);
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
    if (canvas.textWidth(t) > R - x - 12) canvas.setFont(&fBtn.font);
    canvas.drawString(t, (x + R) / 2, Y + (H + 46) / 2);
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
    canvas.drawString(label[i], x + 9, cy);
    canvas.setTextDatum(textdatum_t::middle_right);
    canvas.setTextColor(C_SUB);
    canvas.drawString(unit[i], R - 9, cy + 3);
    int uw = canvas.textWidth(unit[i]);
    canvas.setFont(&fBtn.font);
    canvas.setTextColor(bright[i] ? C_TEXT : C_SUB);
    canvas.drawString(num[i], R - 9 - uw - 4, cy + 1);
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
    canvas.drawString(ls[i], x + 10, cy);
    canvas.setFont(&fVal.font);
    canvas.setTextColor(C_TEXT);
    canvas.setTextDatum(textdatum_t::middle_right);
    canvas.drawString(*vs[i], x + COL_W - 10, cy + 1);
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
  int bw = canvas.textWidth(big);
  canvas.setTextColor(v.cgOutW > 5 ? C_TEXT : C_SUB);
  canvas.setTextDatum(textdatum_t::baseline_left);
  canvas.drawString(big, 10, SOC_BASE);
  canvas.setFont(&fPct.font);
  canvas.drawString("W", 10 + bw + 4, SOC_BASE);
  canvas.setFont(&fLbl.font);
  canvas.setTextColor(C_SUB);
  canvas.setTextDatum(textdatum_t::top_right);
  canvas.drawString("TO STATION " + dv(v.cgOutDV), 312, 46);
  canvas.setFont(&fHdr.font);
  canvas.setTextColor(C_TEXT);
  if (v.cgKind == 2) {
    canvas.drawString(v.soc >= 0 ? "STATION " + String(v.soc) + "%" : String("NO STATION"), 312, 66);
    drawInfoCard(COL_L, "SOLAR", String(v.cgSolarW) + "W", "CAR", sw(v.cgAltW));
    drawInfoCard(COL_R, "BATT PORT", sw(v.cgBatW), "SET", v.cgSetDV ? dv(v.cgSetDV) : String("-"));
  } else {
    bool fault = v.cgFault != 0, work = v.cgState & 1;
    canvas.setTextColor(fault ? C_RED : work ? C_GREEN : C_SUB);
    canvas.drawString(fault ? "FAULT" : work ? "WORKING" : "STANDBY", 312, 66);
    String bt = v.cgBatType == 1 ? "12V" : v.cgBatType == 2 ? "24V" : "-";
    drawInfoCard(COL_L, "CAR", String(v.cgAltW) + "W", "CAR BATT", dv(v.cgCarDV) + " " + bt);
    drawInfoCard(COL_R, "TOTAL IN", String(v.cgEnIn / 10) + "." + String(v.cgEnIn % 10) + "kWh", "TOTAL OUT",
                 String(v.cgEnOut / 10) + "." + String(v.cgEnOut % 10) + "kWh");
  }
  curHasLed = curHasPack = false;
  curRAC = R_AC;
  curRDC = R_DC;
  curTAC = T_AC;
  curTDC = T_DC;
  curRLED = curTLED = {0, 0, 0, 0};
  drawSwitch(curRAC, v.cgKind == 1 ? "OUTPUT" : "POWER", v.acOn, A() && A()->busyAC);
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
  int sw = canvas.textWidth(s);
  canvas.setTextColor(have ? C_TEXT : C_SUB);
  canvas.setTextDatum(textdatum_t::baseline_left);
  canvas.drawString(s, 10, SOC_BASE);
  canvas.setFont(&fPct.font);
  canvas.drawString("%", 10 + sw + 4, SOC_BASE);
  drawEnergy(10 + sw + 4 + canvas.textWidth("%") + 10);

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
    canvas.drawString(String((left + 999) / 1000), PX + 44, PY + 62);
    canvas.setTextDatum(textdatum_t::middle_left);
    canvas.setFont(&fBtn.font);
    canvas.setTextColor(C_TEXT);
    canvas.drawString("DC OFF", PX + 92, PY + 22);
    canvas.setFont(&fLbl.font);
    canvas.setTextColor(C_SUB);
    canvas.drawString("KEEP HOLDING / LIFT TO CANCEL", PX + 92, PY + 44);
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
    canvas.drawString("PACK " + String(S().packCur > 0 ? S().packCur : 1) + "/" + String(S().packCount), r.x + r.w / 2,
                      r.y + 22);
    canvas.setFont(&fLbl.font);
    canvas.drawString(S().expSoc >= 0 ? String(S().expSoc) + "%" : String(S().packCur == 1 ? "MAIN" : "--"),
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
  canvas.drawString(title, 10, 18);
  if (sub) {
    int w = canvas.textWidth(title);
    canvas.setFont(&fLbl.font);
    canvas.setTextColor(C_SUB);
    canvas.drawString(sub, 10 + w + 8, 19);
  }
}

static void drawHeaderButton(const Rect &r, const char *t, uint16_t bg, uint16_t fg) {
  canvas.setFont(&fHdr.font);
  canvas.fillRoundRect(r.x, r.y, r.w, r.h, 8, bg);
  canvas.setTextColor(fg);
  canvas.setTextDatum(textdatum_t::middle_center);
  canvas.drawString(t, r.x + r.w / 2, r.y + r.h / 2 + 1);
}

static void drawListFlash() {  // feedback ("ADDED AS No.2" etc.) over the title
  if (!(flash && millis() < flashUntil)) return;
  canvas.setFont(&fLbl.font);
  int w = canvas.textWidth(flash) + 16;
  canvas.fillRoundRect(6, 4, w, 28, 8, C_CARD);
  canvas.setTextColor(C_AMBER);
  canvas.setTextDatum(textdatum_t::middle_left);
  canvas.drawString(flash, 14, 19);
}

static int regMaxScroll() {
  int h = (regRows() + 1) * REG_ROW - (LIST_BOT - REG_TOP);  // +1: the MAX row
  return h > 0 ? h : 0;
}
static const int MAXROW_MINUS_X = 150, MAXROW_PLUS_X = 252, MAXROW_BTN_W = 56;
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
    canvas.drawString("MAX " + String(slotLimit), REG_X + 10, y + 14);
    char inf[48];  // connected now, and the free memory (a full house needs some)
    static int mostLive = 0;
    if (live > mostLive) mostLive = live;
    snprintf(inf, sizeof(inf), "%d ON (most %d)  %uk/%uk", live, mostLive, (unsigned)(ESP.getFreeHeap() / 1024),
             (unsigned)(ESP.getMinFreeHeap() / 1024));
    canvas.setFont(&fLbl.font);
    canvas.setTextColor(C_SUB);
    canvas.drawString(inf, REG_X + 10, y + 33);
    canvas.setTextColor(C_TEXT);
    canvas.fillRoundRect(MAXROW_MINUS_X, y + 6, MAXROW_BTN_W, h - 12, 6, slotLimit > max(1, registeredCount()) ? C_OFF : C_LINE);
    canvas.fillRoundRect(MAXROW_PLUS_X, y + 6, MAXROW_BTN_W, h - 12, 6, slotLimit < MAX_SLOTS ? C_OFF : C_LINE);
    canvas.setTextDatum(textdatum_t::middle_center);
    canvas.drawString("-", MAXROW_MINUS_X + MAXROW_BTN_W / 2, cy + 1);
    canvas.drawString("+", MAXROW_PLUS_X + MAXROW_BTN_W / 2, cy + 1);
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
      canvas.drawString("EMPTY  (tap to add)", REG_X + 40, cy + 1);
      continue;
    }
    canvas.setFont(&fHdr.font);
    canvas.setTextColor(C_TEXT);
    String name = deviceLabel(slots[i]);
    canvas.drawString(name, REG_X + 40, y + 14);
    int nameEnd = REG_X + 40 + canvas.textWidth(name);
    canvas.setFont(&fLbl.font);
    canvas.setTextColor(act ? C_TEXT : C_SUB);
    if (nameEnd + 8 + canvas.textWidth("00:00") < CAP_X - 4)
      canvas.drawString(slots[i].addr.substring(12), nameEnd + 8, y + 15);  // end of the address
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
      else if (K.st == Link::Live && slotLocked[i]) sub = "PASSWORD: TAP HERE";
      else if (K.st != Link::Live || strcmp(K.conn, "CONNECTED") != 0) sub = String(K.conn);
    }
    canvas.drawString(sub, REG_X + 52, y + 33);
    if (regDiag) {  // state where the buttons were
      canvas.setTextDatum(textdatum_t::middle_right);
      canvas.drawString(links[i].st == Link::Live ? "ON" : links[i].conn, REG_X + REG_W - 8, y + 14);
      continue;
    }
    // buttons
    bool armed = delConfirm == i && millis() < delConfirmUntil;
    canvas.fillRoundRect(CAP_X, y + 6, CAP_W, h - 12, 6, capWh[i] ? C_OFF : C_AMBER);
    canvas.fillRoundRect(SET_X, y + 6, SET_W, h - 12, 6, C_OFF);
    canvas.fillRoundRect(DEL_X, y + 6, DEL_W, h - 12, 6, armed ? C_RED : C_OFF);
    canvas.setTextColor(C_TEXT);
    canvas.setTextDatum(textdatum_t::middle_center);
    canvas.drawString("CAP", CAP_X + CAP_W / 2, cy + 1);
    canvas.drawString("W", SET_X + SET_W / 2, cy + 1);
    canvas.drawString(armed ? "OK?" : "DEL", DEL_X + DEL_W / 2, cy + 1);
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
    canvas.drawString("Searching...", 160, (LIST_TOP + LIST_BOT) / 2);
  }
  for (int i = 0; i < (int)found.size(); i++) {
    int y = LIST_TOP + i * LIST_ROW - listScroll, h = LIST_ROW - 5;
    if (y + LIST_ROW < LIST_TOP || y > LIST_BOT) continue;
    int reg = slotOf(found[i].addr);
    canvas.fillRoundRect(LIST_X, y, LIST_W, h, 8, C_CARD);
    canvas.setFont(&fHdr.font);
    canvas.setTextColor(C_TEXT);
    canvas.setTextDatum(textdatum_t::middle_left);
    canvas.drawString(deviceLabel(found[i]), LIST_X + 10, y + 14);
    canvas.setFont(&fLbl.font);
    canvas.setTextColor(C_SUB);
    String info = found[i].addr + "   " + String((int)found[i].rssi) + " dBm";
    canvas.drawString(info, LIST_X + 10, y + 33);
    if (reg >= 0) {
      canvas.setTextColor(C_SUB);
      canvas.setTextDatum(textdatum_t::middle_right);
      canvas.drawString("REGISTERED", LIST_X + LIST_W - 40, y + h / 2);
      drawBadge(LIST_X + LIST_W - 32, y + h / 2, reg + 1, C_BLUE, C_TEXT);
    } else {
      canvas.setFont(&fHdr.font);
      canvas.setTextColor(C_GREEN);
      canvas.setTextDatum(textdatum_t::middle_right);
      canvas.drawString("+ ADD", LIST_X + LIST_W - 10, y + h / 2);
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

static void renderWifi() {
  drawListHeader("WI-FI", nullptr);
  drawHeaderButton(R_SD_BTN, "SD", C_OFF, C_TEXT);
  drawHeaderButton(R_DONE, "BACK", C_OFF, C_TEXT);
  drawListFlash();
  canvas.fillRoundRect(6, 40, 308, 142, 8, C_CARD);
  struct Row { const char *k; String v; };
  String ip = wifiConnected() ? WiFi.localIP().toString() : String("-");
  Row rows[4] = {{"STATUS", wifiStateText()},
                 {"NETWORK", wifiSsid.length() ? wifiSsid : String("-")},
                 {"ADDRESS", ip},
                 {"NAME", wifiConnected() ? String("bluetti-cores3.local") : String("-")}};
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
    canvas.drawString(rows[i].k, 16, y);
    canvas.setFont(&fHdr.font);
    canvas.setTextColor(i == 0 && wifiConnected() && !wifiSetup ? C_GREEN : C_TEXT);
    canvas.drawString(rows[i].v, 110, y);
  }
  canvas.setFont(&fHdr.font);
  drawHeaderButton(R_WIFI_SETUP, wifiSetup ? "STOP SETUP" : "SETUP", wifiSetup ? C_AMBER : C_OFF,
                   wifiSetup ? C_BG : C_TEXT);
  bool canOn = wifiSsid.length() > 0;
  drawHeaderButton(R_WIFI_ONOFF, wifiOn ? "WIFI ON" : "WIFI OFF", wifiOn ? C_GREEN : C_OFF,
                   wifiOn ? C_BG : (canOn ? C_TEXT : C_SUB));
}

static void renderSd();
static void sdPageTap(int x, int y);
static void sdUpdateSpace();
static bool sdMount(bool formatIfUnreadable);
static bool sdOk = false;  // microSD card mounted

static void renderList() {
  Lock l;
  if (listPage == PAGE_SD) renderSd();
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
  canvas.drawString(t, r.x + r.w / 2, r.y + r.h / 2 + 1);
}

static void renderStandby() {
  int i = sbEdit;
  drawBadge(8, 20, i + 1, C_BLUE, C_TEXT);
  canvas.setFont(&fHdr.font);
  canvas.setTextColor(C_TEXT);
  canvas.setTextDatum(textdatum_t::middle_left);
  canvas.drawString(deviceLabel(slots[i]), 38, 20);
  canvas.setFont(&fLbl.font);
  canvas.setTextColor(C_SUB);
  canvas.setTextDatum(textdatum_t::middle_right);
  canvas.drawString("STANDBY POWER", 312, 20);
  canvas.setTextDatum(textdatum_t::middle_left);
  canvas.drawString("added to the energy totals while the output is on", 8, 46);

  const char *names[2] = {"AC ON", "DC ON"};
  const Rect *mi[2] = {&SB_AC_MINUS, &SB_DC_MINUS}, *pl[2] = {&SB_AC_PLUS, &SB_DC_PLUS};
  for (int k = 0; k < 2; k++) {
    const Rect &m = *mi[k], &p = *pl[k];
    canvas.fillRoundRect(6, m.y, 308, m.h, 8, C_CARD);
    canvas.setFont(&fHdr.font);
    canvas.setTextColor(C_TEXT);
    canvas.setTextDatum(textdatum_t::middle_left);
    canvas.drawString(names[k], 16, m.y + m.h / 2 + 1);
    canvas.setFont(&fBtn.font);
    drawSbButton(m, "-", C_OFF, C_TEXT);
    drawSbButton(p, "+", C_OFF, C_TEXT);
    canvas.setFont(&fVal.font);
    canvas.setTextColor(C_TEXT);
    canvas.setTextDatum(textdatum_t::middle_center);
    String v = String(k == 0 ? sbAC[i] : sbDC[i]) + "W";
    canvas.drawString(v, (m.x + m.w + p.x) / 2, m.y + m.h / 2 + 1);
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

// ---- rated capacity editor (CAP on a registered row): 5 digits, each with up/down ----
static int capEdit = -1;        // slot being edited, -1 = closed
static uint32_t capTmp = 0;     // value being edited (saved on DONE)
static const int CAP_DIGITS = 5;
static const int CD_W = 52, CD_GAP = 6, CD_X0 = (320 - (CAP_DIGITS * CD_W + (CAP_DIGITS - 1) * CD_GAP)) / 2;
static const int CD_UP_Y = 40, CD_NUM_Y = 88, CD_DN_Y = 140, CD_BTN_H = 44, CD_NUM_H = 48;
static const Rect CAP_MODEL = {6, 192, 150, 44}, CAP_DONE = {164, 192, 150, 44};
static const uint32_t POW10[CAP_DIGITS] = {10000, 1000, 100, 10, 1};

static void openCapEditor(int i) {
  capEdit = i;
  capTmp = capWh[i];
}

static void drawArrow(int cx, int cy, bool up, uint16_t col) {
  if (up) canvas.fillTriangle(cx - 11, cy + 6, cx + 11, cy + 6, cx, cy - 7, col);
  else canvas.fillTriangle(cx - 11, cy - 6, cx + 11, cy - 6, cx, cy + 7, col);
}

static void renderCapacity() {
  int i = capEdit;
  drawBadge(8, 18, i + 1, C_BLUE, C_TEXT);
  canvas.setFont(&fHdr.font);
  canvas.setTextColor(C_TEXT);
  canvas.setTextDatum(textdatum_t::middle_left);
  canvas.drawString(deviceLabel(slots[i]), 38, 18);
  canvas.setFont(&fLbl.font);
  canvas.setTextColor(C_SUB);
  canvas.setTextDatum(textdatum_t::middle_right);
  canvas.drawString("RATED CAPACITY  Wh", 312, 18);
  bool lead = true;  // leading zeros are drawn dim
  for (int d = 0; d < CAP_DIGITS; d++) {
    int x = CD_X0 + d * (CD_W + CD_GAP), cx = x + CD_W / 2;
    int v = (capTmp / POW10[d]) % 10;
    lead = lead && v == 0 && d < CAP_DIGITS - 1;
    canvas.fillRoundRect(x, CD_UP_Y, CD_W, CD_BTN_H, 8, C_OFF);
    drawArrow(cx, CD_UP_Y + CD_BTN_H / 2, true, C_TEXT);
    canvas.fillRoundRect(x, CD_NUM_Y, CD_W, CD_NUM_H, 8, C_CARD);
    canvas.setFont(&fBtn.font);
    canvas.setTextColor(lead ? C_LINE : C_TEXT);
    canvas.setTextDatum(textdatum_t::middle_center);
    canvas.drawString(String(v), cx, CD_NUM_Y + CD_NUM_H / 2 + 1);
    canvas.fillRoundRect(x, CD_DN_Y, CD_W, CD_BTN_H, 8, C_OFF);
    drawArrow(cx, CD_DN_Y + CD_BTN_H / 2, false, C_TEXT);
  }
  uint32_t def = capDefaultFor(slots[i].name);
  canvas.setFont(&fHdr.font);
  String m = def ? String("MODEL ") + def : String("CLEAR");
  drawSbButton(CAP_MODEL, m.c_str(), C_OFF, C_TEXT);
  drawSbButton(CAP_DONE, "DONE", C_GREEN, C_BG);
}

static void capacityPress(int x, int y, bool repeat) {
  Lock l;
  int i = capEdit;
  if (i < 0) return;
  for (int d = 0; d < CAP_DIGITS; d++) {
    int dx = CD_X0 + d * (CD_W + CD_GAP);
    if (x < dx - CD_GAP / 2 || x >= dx + CD_W + CD_GAP / 2) continue;
    int dir = (y >= CD_UP_Y && y < CD_UP_Y + CD_BTN_H) ? 1 : (y >= CD_DN_Y && y < CD_DN_Y + CD_BTN_H) ? -1 : 0;
    if (!dir) break;  // not on an arrow: may be MODEL / DONE below
    int v = (capTmp / POW10[d]) % 10;
    int n = (v + dir + 10) % 10;  // each digit wraps 9 -> 0 on its own
    capTmp = capTmp - v * POW10[d] + n * POW10[d];
    if (!repeat) sndTap();
    requestRender();
    return;
  }
  if (repeat) return;
  if (CAP_MODEL.hit(x, y)) {
    sndTap();
    capTmp = capDefaultFor(slots[i].name);
    requestRender();
  } else if (CAP_DONE.hit(x, y)) {
    sndTap();
    if (capTmp != capWh[i]) {
      capWh[i] = capTmp;
      saveStandby(i);
      links[i].energy.remValid = false;  // start the remaining meter again from the station's %
      links[i].energy.saveNow = true;
      Serial.printf("[ui] No.%d rated capacity %lu Wh\n", i + 1, (unsigned long)capTmp);
    }
    capEdit = -1;
    requestRender();
  }
}

static void sndError();
// ---- Bluetooth password keypad (a locked station's row on the REGISTERED page) ----
static int pwEdit = -1;   // slot being unlocked, -1 = closed
static String pwTyped;
static bool pwWaiting = false;  // OK pressed, waiting for the station's answer
static const int PK_X0 = 8, PK_W = 98, PK_GAP = 5, PK_Y0 = 74, PK_H = 38;
static const char *const PK_KEYS[12] = {"1", "2", "3", "4", "5", "6", "7", "8", "9", "DEL", "0", "OK"};

static void openPwEditor(int i) {
  pwEdit = i;
  pwTyped = "";
  pwWaiting = false;
}

static void renderPassword() {
  int i = pwEdit;
  drawBadge(8, 18, i + 1, C_BLUE, C_TEXT);
  canvas.setFont(&fHdr.font);
  canvas.setTextColor(C_TEXT);
  canvas.setTextDatum(textdatum_t::middle_left);
  canvas.drawString(deviceLabel(slots[i]), 38, 18);
  canvas.setFont(&fLbl.font);
  canvas.setTextColor(C_SUB);
  canvas.setTextDatum(textdatum_t::middle_right);
  canvas.drawString("BLUETOOTH PASSWORD", 312, 18);
  canvas.fillRoundRect(PK_X0, 36, 304, 32, 8, C_CARD);
  canvas.setFont(&fBtn.font);
  canvas.setTextDatum(textdatum_t::middle_center);
  canvas.setTextColor(pwWaiting ? C_AMBER : C_TEXT);
  canvas.drawString(pwWaiting ? String("CHECKING...") : pwTyped.length() ? pwTyped : String("------"), 160, 53);
  canvas.setFont(&fHdr.font);
  for (int k = 0; k < 12; k++) {
    int x = PK_X0 + (k % 3) * (PK_W + PK_GAP), y = PK_Y0 + (k / 3) * (PK_H + PK_GAP);
    bool ok = k == 11, del = k == 9;
    canvas.fillRoundRect(x, y, PK_W, PK_H, 8, ok ? (pwTyped.length() == 6 ? C_GREEN : C_OFF) : del ? C_OFF : C_CARD);
    canvas.setTextColor(ok && pwTyped.length() == 6 ? C_BG : C_TEXT);
    canvas.drawString(PK_KEYS[k], x + PK_W / 2, y + PK_H / 2 + 1);
  }
  drawListFlash();
}

static void passwordPress(int x, int y) {
  if (pwEdit < 0 || pwWaiting) return;
  if (y < PK_Y0) {  // tap the name / field: close without unlocking
    sndTap();
    pwEdit = -1;
    requestRender();
    return;
  }
  int col = (x - PK_X0) / (PK_W + PK_GAP), rw = (y - PK_Y0) / (PK_H + PK_GAP);
  if (col < 0 || col > 2 || rw < 0 || rw > 3) return;
  int k = rw * 3 + col;
  if (k == 9) {
    if (pwTyped.length()) pwTyped.remove(pwTyped.length() - 1);
  } else if (k == 11) {
    if (pwTyped.length() != 6 || !pwRequest(pwEdit, PW_UNLOCK, pwTyped, "")) {
      sndError();
      return;
    }
    pwWaiting = true;
  } else if (pwTyped.length() < 6) {
    pwTyped += PK_KEYS[k];
  }
  sndTap();
  requestRender();
}

// the BLE task answered: show it, close on success
static void pwCheckResult() {
  if (!pwWaiting || pwResult == PWR_BUSY) return;
  PwRes res = pwResult;
  pwResult = PWR_IDLE;
  pwWaiting = false;
  pwTyped = "";
  flash = res == PWR_OK ? "UNLOCKED" : res == PWR_WRONG ? "WRONG PASSWORD" : res == PWR_WAIT ? "WAIT 30 s" : "NO ANSWER: TRY AGAIN";
  flashUntil = millis() + 3000;
  if (res == PWR_OK) {
    sndTap();
    pwEdit = -1;
  } else {
    sndError();
  }
  requestRender();
}

// Firmware version: shown on the splash and in the serial log
#define FW_VER "2026-12-19d"

// ---- splash: shown for a moment at power-on and whenever the screen wakes ----
static const uint32_t SPLASH_MS = 1800;
static uint32_t splashUntil = 0;

static void renderSplash() {
  canvas.setTextDatum(textdatum_t::middle_center);
  canvas.setFont(&fBtn.font);
  canvas.setTextColor(C_SUB);
  canvas.drawString("Produced", SCR_W / 2, 62);
  canvas.setFont(&fHdr.font);
  canvas.drawString("By", SCR_W / 2, 104);
  canvas.setFont(&fName.font);
  canvas.setTextColor(C_TEXT);
  canvas.drawString("のんちゃん", SCR_W / 2, 156);
  canvas.setFont(&fLbl.font);
  canvas.setTextColor(C_SUB);
  canvas.drawString("fw " FW_VER, SCR_W / 2, 214);
}

static void render() {
  Lock l;
  canvas.fillScreen(C_BG);
  if (splashUntil && (int32_t)(splashUntil - millis()) > 0) renderSplash();
  else if (listOpen && pwEdit >= 0) renderPassword();
  else if (listOpen && capEdit >= 0) renderCapacity();
  else if (listOpen && sbEdit >= 0) renderStandby();
  else if (listOpen) renderList();
  else renderStatus();
  canvas.pushSprite(0, 0);
}

// ---- sounds (CoreS3 speaker). SOUND_VOLUME 0 = silent ----
static const uint8_t SOUND_VOLUME = 120;  // 0-255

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
static uint32_t wifiApplyAt = 0;  // apply new settings a moment after answering the form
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
  h += "<p><a href='/'>更新</a> ・ <a href='/settings'>設定</a> ・ <a href='/password'>パスワード</a> ・ <a href='/charger'>Charger</a> ・ <a href='/update'>更新</a> ・ <a href='/stats'>統計</a> ・ <a href='/sd'>SDとログ</a> ・ "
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
  sdWebRoutes();
  web.onNotFound([] { webText(404, "not found"); });
  web.begin();
  webStarted = true;
}

// bring the radio into the state the settings ask for
static void wifiApply() {
  WiFi.setHostname(MDNS_NAME);
  if (wifiSetup) {
    WiFi.mode(WIFI_AP_STA);
    WiFi.softAP(SETUP_SSID, SETUP_PASS);
    Serial.printf("[wifi] setup access point %s up\n", SETUP_SSID);
  } else if (wifiOn && wifiSsid.length()) {
    WiFi.softAPdisconnect(true);
    WiFi.mode(WIFI_STA);
  } else {
    WiFi.disconnect(true);
    WiFi.mode(WIFI_OFF);
    Serial.println("[wifi] off");
    return;
  }
  if (wifiOn && wifiSsid.length()) {
    WiFi.setAutoReconnect(true);
    WiFi.begin(wifiSsid.c_str(), wifiPass.c_str());
    Serial.printf("[wifi] connecting to %s\n", wifiSsid.c_str());
  }
  webBegin();
}

static void wifiLoop() {
  if (wifiApplyAt && due(wifiApplyAt)) {  // the form was saved: leave setup, join the network
    wifiApplyAt = 0;
    wifiSetup = false;
    wifiApply();
    requestRender();
  }
  if (!webStarted) return;
  web.handleClient();
  wl_status_t ws = WiFi.status();
  if (ws != lastWifiStatus) {
    lastWifiStatus = ws;
    if (ws == WL_CONNECTED) {
      Serial.printf("[wifi] connected, http://%s/  (http://%s.local/)\n", WiFi.localIP().toString().c_str(), MDNS_NAME);
      configTzTime("JST-9", "ntp.nict.jp", "pool.ntp.org");  // clock from the network (kept in the RTC)
      if (!mdnsStarted && MDNS.begin(MDNS_NAME)) {
        MDNS.addService("http", "tcp", 80);
        mdnsStarted = true;
      }
    }
    if (ws != WL_CONNECTED) Serial.printf("[wifi] link lost (status %d)\n", (int)ws);
    requestRender();
  }
  // Watchdog: the built-in auto-reconnect sometimes stalls and the screen stays
  // on "connecting". If the link is down for 20 s, restart the connection
  // ourselves, then again every 30 s until it comes back.
  static uint32_t lostAt = 0, kickAt = 0;
  if (ws == WL_CONNECTED || wifiSetup || !wifiOn || !wifiSsid.length()) {
    lostAt = 0;
  } else if (!lostAt) {
    lostAt = millis();
  } else if (millis() - lostAt > 20000 && millis() - kickAt > 30000) {
    kickAt = millis();
    Serial.printf("[wifi] still down after %lus, reconnecting to %s\n",
                  (unsigned long)((millis() - lostAt) / 1000), wifiSsid.c_str());
    WiFi.disconnect(false);
    WiFi.begin(wifiSsid.c_str(), wifiPass.c_str());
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
  capEdit = -1;
  pwEdit = -1;
  delConfirm = -1;
  listPage = registeredCount() ? PAGE_REG : PAGE_NEAR;
  listOpen = true;
  requestRender();
  send(Cmd::OpenList);
}

// Station list: a tap (release without dragging) at x, y.
static void showPage(ListPage pg) {
  listPage = pg;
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
  if (listPage == PAGE_WIFI) {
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
    } else if (R_WIFI_SETUP.hit(x, y)) {
      sndTap();
      wifiSetup = !wifiSetup;
      wifiApply();
      requestRender();
    } else if (R_WIFI_ONOFF.hit(x, y)) {
      if (!wifiSsid.length()) {
        sndError();
        flash = "SET A NETWORK WITH SETUP";
        flashUntil = millis() + 3000;
      } else {
        sndTap();
        wifiOn = !wifiOn;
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
    if (slots[i].valid() && slotLocked[i] && x < CAP_X - 3) {  // waiting for its password
      sndTap();
      if (links[i].st == Link::Live) openPwEditor(i);
      else {
        flash = "CONNECT FIRST";
        flashUntil = millis() + 3000;
      }
      requestRender();
      return;
    }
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
      delConfirm = -1;
      openCapEditor(i);  // rated capacity editor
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

  if (onList && pwEdit >= 0) {  // password keypad: act on press
    pwCheckResult();
    if (tapped) passwordPress(tx, ty);
    return;
  }
  if (onList && (sbEdit >= 0 || capEdit >= 0)) {  // editors: act on press, repeat while held
    static uint32_t nextRepeat = 0;
    bool cap = capEdit >= 0;
    if (tapped) {
      if (cap) capacityPress(tx, ty, false);
      else standbyPress(tx, ty, false);
      nextRepeat = millis() + 500;
    } else if (touch.isDown() && !touch.dragging() && due(nextRepeat)) {
      if (cap) capacityPress(touch.x(), touch.y(), true);
      else standbyPress(touch.x(), touch.y(), true);
      nextRepeat = millis() + (cap ? 250 : 120);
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
static const char *SD_ENERGY = "/bluetti/energy.txt";
static const char *SD_LOGDIR = "/bluetti/log";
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
      s += p + "cap=" + String(capWh[i]) + "\n";
      s += p + "sbac=" + String((int)sbAC[i]) + "\n";
      s += p + "sbdc=" + String((int)sbDC[i]) + "\n";
    }
    s += "active=" + String(activeSlot + 1) + "\n";
  }
  s += "emode=" + String((int)energyMode) + "\n";
  s += "bright=" + String((int)brightMode) + "\n";
  s += "wifi.ssid=" + wifiSsid + "\n";
  s += "wifi.pass=" + wifiPass + "\n";
  s += "wifi.on=" + String(wifiOn ? 1 : 0) + "\n";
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
      String cap = kvGet(kv, p + "cap");
      capWh[i] = cap.length() ? (uint32_t)cap.toInt() : capDefaultFor(slots[i].name);
      sbAC[i] = constrain((int)kvGet(kv, p + "sbac", String(SB_AC_DEFAULT)).toInt(), 0, (int)SB_MAX);
      sbDC[i] = constrain((int)kvGet(kv, p + "sbdc", String(SB_DC_DEFAULT)).toInt(), 0, (int)SB_MAX);
    }
    activeSlot = kvGet(kv, "active", "0").toInt() - 1;
    if (activeSlot < 0 || activeSlot >= MAX_SLOTS || !slots[activeSlot].valid()) activeSlot = nextSlot(-1);
    saveSlots();
    for (int i = 0; i < MAX_SLOTS; i++) saveStandby(i);
  }
  energyMode = constrain((int)kvGet(kv, "emode", "0").toInt(), 0, EM_COUNT - 1);
  saveEnergyMode();
  brightMode = constrain((int)kvGet(kv, "bright", "0").toInt(), 0, BR_COUNT - 1);
  saveBrightMode();
  if (kvGet(kv, "wifi.ssid").length()) {
    wifiSsid = kvGet(kv, "wifi.ssid");
    wifiPass = kvGet(kv, "wifi.pass");
    wifiOn = kvGet(kv, "wifi.on", "0") == "1";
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
    canvas.drawString(rows[i][0], 16, y);
    canvas.setFont(&fHdr.font);
    canvas.setTextColor(i == 0 && sdOk ? C_GREEN : C_TEXT);
    canvas.drawString(rows[i][1], 110, y);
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
  if (web.hasArg("t")) {  // flip one reading choice
    int bit = web.arg("t").toInt();
    if (bit >= 0 && bit <= 2) {
      cg1Type ^= 1 << bit;
      prefs.begin("bluetti", false);
      prefs.putUChar("cg1t", (uint8_t)cg1Type);
      prefs.end();
    }
  }
  String h = PAGE_HEAD;
  h += "<h2>Charger</h2>";
  bool any = false;
  for (int i = 0; i < MAX_SLOTS; i++) {
    Status v;
    {
      Lock l;
      if (!slots[i].valid() || !links[i].charger) continue;
      v = links[i].status;
    }
    any = true;
    h += "<h3>" + String(i + 1) + "号機 " + htmlEsc(deviceLabel(slots[i])) + "</h3>";
    if (v.cgKind == 2 || links[i].charger == 2) {
      h += "<p>ソーラー " + String(v.cgSolarW) + " W ／ 車 " + String(v.cgAltW) + " W ／ ポータブル電源へ " +
           String(v.cgOutW) + " W ／ 電池ポート " + String(v.cgBatW) + " W</p>";
      h += "<p class=s>生の値（DC1〜DC6：電圧 0.1V・電力 W）：";
      for (int k = 0; k < 6; k++) h += " DC" + String(k + 1) + " " + String(v.cgPortDV[k]) + "/" + String(v.cgPortW[k]);
      h += "<br>DC HUB をお使いの方：HUB から何も使っていないときと使っているときで、DC5 / DC6 のどちらが動くか教えてください。</p>";
    } else {
      int t = cg1Type, car = (t & 4) ? 2 : 0, st = (t & 4) ? 1 : 2;
      auto row = [&](int bit, const char *name, const String &a, const String &b) {
        bool isB = t & (1 << bit);
        return String("<tr><td>") + name + "</td><td" + (isB ? "" : " style='color:#4ade80'") + ">A: " + a +
               "</td><td" + (isB ? " style='color:#4ade80'" : "") + ">B: " + b + "</td><td><a href='/charger?t=" +
               String(bit) + "'>切替</a></td></tr>";
      };
      uint32_t inA = ((uint32_t)v.cgEnRaw[1] << 16) | v.cgEnRaw[0], inB = ((uint32_t)v.cgEnRaw[0] << 16) | v.cgEnRaw[1];
      h += "<p class=s>BLUETTI アプリの数値に近い方を緑にしてください（「切替」で A ⇔ B）。</p><table>";
      h += row(0, "ポータブル電源への電力", String(v.cgR513) + " W", String(abs(v.cgPortW[(t & 4) ? 1 : 2])) + " W");
      h += row(1, "累計入力", String(inA / 10.0f, 1) + " kWh", String(inB / 10.0f, 1) + " kWh");
      h += row(2, "車側 ／ 電源側の電力", String(abs(v.cgPortW[0])) + " W ／ " + String(abs(v.cgPortW[2])) + " W",
               String(abs(v.cgPortW[2])) + " W ／ " + String(abs(v.cgPortW[1])) + " W");
      h += "</table><p class=s>今の選び方：" + String((t & 1) ? "B" : "A") + " " + String((t & 2) ? "B" : "A") + " " +
           String((t & 4) ? "B" : "A") + "（車 DC" + String(car + 1) + "・電源側 DC" + String(st + 1) + "）</p>";
      h += "<p class=s>生の値：15510〜 車 " + String(v.cgCarDV) + " ／ 15511 " + String(v.cgR511) + " ／ 15512 " +
           String(v.cgR512) + " ／ 15513 " + String(v.cgR513) + " ／ 状態 " + String(v.cgState) + " ／ 故障 " +
           String(v.cgFault) + "</p>";
    }
  }
  if (!any) h += "<p>Charger は登録されていません。</p>";
  h += "<p><a href='/charger'>更新</a> ・ <a href='/'>戻る</a></p></body></html>";
  web.send(200, "text/html; charset=utf-8", h);
}

// ---- Bluetooth password page: unlock / change a station's password, common password ----
static String pwResText(PwRes r) {
  switch (r) {
    case PWR_OK: return "できました。";
    case PWR_WRONG: return "パスワードが違います。";
    case PWR_WAIT: return "5回まちがえたので、30秒待ってからやり直してください。";
    case PWR_FAILED: return "号機から返事がないか、変更を受け付けませんでした。もう一度試してください。";
    default: return "";
  }
}
static void passwordPage(const String &msg);
static void handlePasswordForm() { passwordPage(""); }
static void handlePasswordSave() {
  String msg;
  if (web.hasArg("common")) {
    String c = web.arg("common");
    if (c.length() && c.length() != 6) msg = "共通パスワードは6文字にしてください。";
    else {
      setCommonPw(c);
      msg = c.length() ? "共通パスワードを保存しました（本体には暗号化した形だけを保存します）。" : "共通パスワードを消しました。";
    }
  } else {
    int n = web.arg("st").toInt();
    String cur = web.arg("cur"), next = web.arg("next");
    bool set = web.arg("op") == "set";
    if (n < 1 || n > MAX_SLOTS || !slots[n - 1].valid()) msg = "号機を選んでください。";
    else if (set && next.length() && next.length() != 6) msg = "新しいパスワードは6文字にしてください（空にすると解除）。";
    else if (links[n - 1].st != Link::Live) msg = "その号機はまだつながっていません。";
    else if (!pwRequest(n - 1, set ? PW_SET : PW_UNLOCK, cur, next)) msg = "ほかの操作の途中です。少し待ってからやり直してください。";
    else {
      uint32_t t0 = millis();
      while (pwResult == PWR_BUSY && millis() - t0 < 15000) delay(50);
      msg = pwResult == PWR_BUSY ? "時間切れです。もう一度試してください。" : pwResText(pwResult);
      if (pwResult != PWR_BUSY) pwResult = PWR_IDLE;
    }
  }
  passwordPage(msg);
}
static void passwordPage(const String &msg) {
  String h = PAGE_HEAD;
  h += "<h2>Bluetooth パスワード</h2>";
  if (msg.length()) h += "<p><b>" + htmlEsc(msg) + "</b></p>";
  h += "<p class=s>BLUETTI アプリで設定した6文字のパスワードです。パスワードのある号機は、登録したあと入力するまで表示も操作もしません。パスワードそのものは本体に保存しません。</p>";
  h += "<form method=post><select name=st>";
  for (int i = 0; i < MAX_SLOTS; i++)
    if (slots[i].valid())
      h += "<option value=" + String(i + 1) + ">" + String(i + 1) + "号機 " + htmlEsc(deviceLabel(slots[i])) +
           (slotLocked[i] ? "（入力待ち）" : "") + "</option>";
  h += "</select>今のパスワード<input name=cur type=password autocomplete=off>"
       "<button name=op value=unlock>入力して使えるようにする</button>"
       "新しいパスワード（6文字。空にすると解除）<input name=next maxlength=6 autocomplete=off>"
       "<button class=off name=op value=set>号機のパスワードを変える</button></form>";
  h += "<h3>共通パスワード</h3><p class=s>全部の号機を同じパスワードにしているとき、ここに入れておくと、登録した号機が自動で使えるようになります。</p>"
       "<form method=post>共通パスワード（6文字。空にすると消す）<input name=common type=password maxlength=6 autocomplete=off>"
       "<button>保存</button></form>";
  h += String("<p class=s>共通パスワード：") + (commonSet ? "設定あり" : "なし") + "</p>";
  h += "<p><a href='/'>戻る</a></p></body></html>";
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
  h += "<p><a href='/'>操作</a> ・ <a href='/settings'>設定</a> ・ <a href='/password'>パスワード</a> ・ <a href='/charger'>Charger</a> ・ <a href='/update'>更新</a> ・ <a href='/stats'>統計</a> ・ <a href='/sd'>SDとログ</a> ・ "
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
      h += "定格容量（Wh）<input name=cap" + n + " type=number min=0 max=99999 value='" + String(capWh[i]) + "'>";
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
  h += "<h3>Wi-Fi</h3>ネットワーク名（SSID）<input name=ssid value='" + htmlEsc(wifiSsid) +
       "'>パスワード<input name=pass type=password placeholder='変えない場合は空欄'>"
       "<label><input type=checkbox name=wifion value=1" +
       String(wifiOn ? " checked" : "") + "> Wi-Fi を使う</label>";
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
      if (web.hasArg("cap" + n)) {
        uint32_t c = (uint32_t)constrain(web.arg("cap" + n).toInt(), 0L, (long)CAP_MAX);
        if (c != capWh[i]) {
          capWh[i] = c;
          links[i].energy.remValid = false;  // remaining meter starts again from the %
          links[i].energy.saveNow = true;
        }
      }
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
  String ss = web.arg("ssid");
  ss.trim();
  bool on = web.arg("wifion") == "1";
  if (ss.length() && (ss != wifiSsid || web.arg("pass").length() || on != wifiOn)) {
    if (ss != wifiSsid || web.arg("pass").length()) wifiPass = web.arg("pass");
    wifiSsid = ss;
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
  web.on("/update", HTTP_GET, handleUpdate);
  web.on("/password", HTTP_GET, handlePasswordForm);
  web.on("/password", HTTP_POST, handlePasswordSave);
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
  M5.Speaker.setVolume(SOUND_VOLUME);
  M5.Display.setBrightness(0);
  dataLock = xSemaphoreCreateRecursiveMutex();
  clockFromRtc();
  sntp_set_time_sync_notification_cb(onNtpSync);
  loadSlots();
  loadShortcuts();
  bool restored = false;
  if (sdMount(false) && registeredCount() == 0 && sdHasSettings()) {  // empty flash (installer) + backup on the card
    restored = sdRestore();
    loadSlots();
  }
  loadStandby();
  loadLocks();
  bluetti_ota_set_version(FW_VER);
  bluetti_ota_boot_check();
  bluetti_ota_begin();
  loadCommonPw();
  loadEnergyMode();
  loadBrightMode();
  if (restored) {
    flash = "SETTINGS RESTORED FROM SD";
    flashUntil = millis() + 5000;
  }
  for (int i = 0; i < MAX_SLOTS; i++)  // first run of this version: rated capacity from the model
    if (capWh[i] == UINT32_MAX) {
      capWh[i] = capDefaultFor(slots[i].name);
      saveStandby(i);
    }

  C_BG = M5.Display.color565(16, 20, 24);
  C_CARD = M5.Display.color565(30, 36, 44);
  C_LINE = M5.Display.color565(48, 56, 66);
  C_TEXT = M5.Display.color565(232, 237, 242);
  C_SUB = M5.Display.color565(138, 150, 163);
  C_GREEN = M5.Display.color565(60, 207, 122);
  C_SKY = M5.Display.color565(90, 180, 255);
  C_VIOLET = M5.Display.color565(185, 145, 255);
  C_AMBER = M5.Display.color565(242, 179, 61);
  C_RED = M5.Display.color565(239, 91, 91);
  C_BLUE = M5.Display.color565(40, 100, 170);
  C_OFF = M5.Display.color565(58, 66, 78);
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
  NimBLEDevice::setPower(ESP_PWR_LVL_P9);
  NimBLEScan *scan = NimBLEDevice::getScan();
  scan->setAdvertisedDeviceCallbacks(&scanCB, true);
  scan->setMaxResults(0);
  scan->setActiveScan(true);
  scan->setInterval(100);
  scan->setWindow(99);
  xTaskCreatePinnedToCore(bleTask, "ble", 16 * 1024, nullptr, 1, nullptr, 0);
  xTaskCreatePinnedToCore(keyTask, "blekey", 16 * 1024, nullptr, 2, nullptr, 0);  // key exchanges (ECDH needs stack)

  loadWifi();  // Wi-Fi remote: only if a network has been set and switched on
  if (wifiOn && wifiSsid.length()) wifiApply();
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
  M5.update();
  handleSerial();
  handleInput();
  wifiLoop();
  sdLoop();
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
  delay(5);
}
