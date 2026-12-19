#include "bluetti_ota.h"
// Ported from the Tab5 firmware (main/bluetti_ota.cpp): same channels, same checks.

#include <string.h>
#include <stdio.h>
#include <stdlib.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_log.h"
#include "esp_err.h"
#include "esp_ota_ops.h"
#include "esp_http_client.h"
#include "esp_https_ota.h"
#include "esp_crt_bundle.h"
#include "nvs.h"


// The channel comes from platformio.ini (-DFW_CHANNEL=\"release\" for a public
// build); test builds default to beta.
#ifndef FW_CHANNEL
#define FW_CHANNEL "beta"
#endif
// A release build carries the word "release" on its own, so a bin's channel can be checked.
const char *const bluetti_ota_channel_tag = FW_CHANNEL;

// Public GitHub path. The channel folder is appended at run time.
#define OTA_BASE "https://raw.githubusercontent.com/xcygnus764/bluetti-cores3/main/ota/"

static const char *T = "ota";
extern "C" void bluetti_ota_before_reboot(void);  // main.cpp
extern "C" bool bluetti_ota_wifi_ok(void);         // main.cpp: joined to the home Wi-Fi
static const int OTA_TRIES = 3;  // download attempts per UPDATE press

// The firmware version is FW_VER in main.cpp ("YYYY-MM-DD" + a letter), handed
// over at start-up. Publish ota/<channel>/latest.txt to match it exactly.
static const char *s_fw_version = "";
void bluetti_ota_set_version(const char *v) { s_fw_version = v ? v : ""; }
static const char *fw_version(void) { return s_fw_version; }

static volatile ota_state_t s_state = OTA_IDLE;
static volatile int s_progress = 0;
static char s_latest[32] = "";
static char s_error[64] = "";
static volatile bool s_busy = false;  // a check/apply task is running
static char s_apply_leaf[48] = "bluetti-cores3.bin";  // which bin apply_task pulls (latest, or builds/<ver>.bin)
static char s_vers[3][24];            // recent versions from versions.txt (beta downgrade picker)
static volatile int s_verstate = -2;  // -1 loading, -2 error/none, >=0 = number of versions ready

const char *bluetti_ota_version(void) { return fw_version(); }
const char *bluetti_ota_channel(void) { return FW_CHANNEL; }
ota_state_t bluetti_ota_state(void) { return s_state; }
int bluetti_ota_progress(void) { return s_progress; }
const char *bluetti_ota_latest(void) { return s_latest; }
const char *bluetti_ota_error(void) { return s_error; }

static void url_for(char *out, size_t n, const char *leaf) {
  // Append a unique query string. raw.githubusercontent.com caches via its CDN
  // for ~5 min, so right after a publish it can hand back a stale latest.txt or
  // an old .bin. GitHub ignores the query but keys its cache on the full URL, so
  // a fresh value each call defeats the stale cache.
  snprintf(out, n, OTA_BASE "%s/%s?cb=%u", FW_CHANNEL, leaf, (unsigned)esp_log_timestamp());
}

// ---- rollback detection ----
// Before rebooting into a new image its partition label is saved in NVS. If the
// next boot runs from another partition, the bootloader reverted the update.
// The entry is cleared only once the outcome is known, so a new image that
// crashes early leaves it for the old one to find.
static bool s_rolled_back = false;
static void target_save(const char *label) {
  nvs_handle_t h;
  if (nvs_open("btota", NVS_READWRITE, &h) != ESP_OK) return;
  if (label) nvs_set_str(h, "target", label);
  else nvs_erase_key(h, "target");
  nvs_commit(h);
  nvs_close(h);
}
void bluetti_ota_boot_check(void) {
  nvs_handle_t h;
  if (nvs_open("btota", NVS_READONLY, &h) != ESP_OK) return;  // no update has run yet
  char want[20] = "";
  size_t n = sizeof(want);
  if (nvs_get_str(h, "target", want, &n) != ESP_OK) want[0] = 0;
  nvs_close(h);
  const esp_partition_t *run = esp_ota_get_running_partition();
  if (want[0] && run && strcmp(want, run->label) != 0) {
    s_rolled_back = true;
    target_save(nullptr);
    ESP_LOGW(T, "update was rolled back (wanted %s, running %s)", want, run->label);
  }
}
bool bluetti_ota_rolled_back(void) { return s_rolled_back; }
const char *bluetti_ota_slot(void) {
  const esp_partition_t *run = esp_ota_get_running_partition();
  return run ? run->label : "?";
}

void bluetti_ota_begin(void) {
  // If this image booted as a pending OTA, confirm it so the bootloader keeps
  // it (otherwise rollback reverts on the next reset).
  const esp_partition_t *run = esp_ota_get_running_partition();
  esp_ota_img_states_t st;
  if (run && esp_ota_get_state_partition(run, &st) == ESP_OK && st == ESP_OTA_IMG_PENDING_VERIFY) {
    esp_ota_mark_app_valid_cancel_rollback();
    ESP_LOGI(T, "running image marked valid (%s, %s)", run->label, fw_version());
  }
  if (!s_rolled_back) target_save(nullptr);  // started fine: forget the pending target
}

// ---- version check ----
static void check_task(void *) {
  s_state = OTA_CHECKING;
  s_error[0] = 0;
  char url[200];
  url_for(url, sizeof(url), "latest.txt");

  esp_http_client_config_t cfg = {};
  cfg.url = url;
  cfg.crt_bundle_attach = esp_crt_bundle_attach;  // verify GitHub's TLS cert
  cfg.timeout_ms = 15000;
  esp_http_client_handle_t c = esp_http_client_init(&cfg);
  char body[48] = "";
  bool ok = false;
  if (c && esp_http_client_open(c, 0) == ESP_OK) {
    esp_http_client_fetch_headers(c);
    int st = esp_http_client_get_status_code(c);
    int n = esp_http_client_read_response(c, body, sizeof(body) - 1);
    if (st == 200 && n > 0) {
      body[n] = 0;
      // keep the first line, trim trailing whitespace
      for (char *p = body; *p; p++)
        if (*p == '\r' || *p == '\n') { *p = 0; break; }
      for (int i = (int)strlen(body) - 1; i >= 0 && (body[i] == ' ' || body[i] == '\t'); i--) body[i] = 0;
      ok = body[0] != 0;
    } else {
      snprintf(s_error, sizeof(s_error), "server %d", st);
    }
  } else {
    snprintf(s_error, sizeof(s_error), "no connection");
  }
  if (c) { esp_http_client_close(c); esp_http_client_cleanup(c); }

  if (ok) {
    snprintf(s_latest, sizeof(s_latest), "%s", body);
    // Offer an update only when the published version is NEWER, never the same
    // or older. Versions are "YYYY-MM-DD.N" (zero-padded date, single-digit
    // sequence), so a plain string compare orders them chronologically. This
    // stops a stale/older latest.txt from showing a phantom "downgrade".
    bool newer = strcmp(body, fw_version()) > 0;
    s_state = newer ? OTA_AVAILABLE : OTA_UPTODATE;
    ESP_LOGI(T, "latest=%s current=%s -> %s", body, fw_version(), newer ? "update" : "up-to-date");
  } else {
    if (!s_error[0]) snprintf(s_error, sizeof(s_error), "read failed");
    s_state = OTA_ERROR;
  }
  s_busy = false;
  vTaskDelete(nullptr);
}

// ---- download + write ----
static void apply_task(void *) {
  s_state = OTA_UPDATING;
  s_progress = 0;
  s_error[0] = 0;
  char url[200];
  url_for(url, sizeof(url), s_apply_leaf);

  esp_http_client_config_t http = {};
  http.url = url;
  http.crt_bundle_attach = esp_crt_bundle_attach;
  http.timeout_ms = 20000;
  http.keep_alive_enable = true;

  esp_https_ota_config_t ota = {};
  ota.http_config = &http;

  // Network trouble (begin / download) is retried from the start; a single
  // dropped packet used to end the update. A verify failure is not retried.
  for (int attempt = 1; attempt <= OTA_TRIES; attempt++) {
    if (attempt > 1) {
      ESP_LOGW(T, "%s - retry %d/%d", s_error, attempt, OTA_TRIES);
      vTaskDelay(pdMS_TO_TICKS(3000));
      s_progress = 0;
      url_for(url, sizeof(url), s_apply_leaf);
    }
    esp_https_ota_handle_t h = nullptr;
    esp_err_t err = esp_https_ota_begin(&ota, &h);
    if (err != ESP_OK || !h) {
      snprintf(s_error, sizeof(s_error), "begin: %s", esp_err_to_name(err));
      continue;
    }
    int total = esp_https_ota_get_image_size(h);  // -1 if unknown
    while (true) {
      err = esp_https_ota_perform(h);
      if (err != ESP_ERR_HTTPS_OTA_IN_PROGRESS) break;
      int done = esp_https_ota_get_image_len_read(h);
      if (total > 0) {
        int pct = (int)((int64_t)done * 100 / total);
        s_progress = pct < 0 ? 0 : pct > 99 ? 99 : pct;
      }
    }
    if (err != ESP_OK || !esp_https_ota_is_complete_data_received(h)) {
      esp_https_ota_abort(h);
      snprintf(s_error, sizeof(s_error), "download: %s", err == ESP_OK ? "incomplete" : esp_err_to_name(err));
      continue;
    }
    err = esp_https_ota_finish(h);  // verifies and sets the boot partition
    if (err != ESP_OK) {
      snprintf(s_error, sizeof(s_error), "verify: %s", esp_err_to_name(err));
      break;
    }
    const esp_partition_t *next = esp_ota_get_boot_partition();
    if (next) target_save(next->label);  // lets the next boot notice a rollback
    s_progress = 100;
    s_state = OTA_DONE;
    ESP_LOGI(T, "update written; rebooting");
    // main.cpp drops the BLE links before the restart (bluetti_ota_before_reboot),
    // so each unit ends its encrypted session instead of holding a stale one.
    bluetti_ota_before_reboot();
    vTaskDelay(pdMS_TO_TICKS(1500));  // let the UI show DONE and the terminates go out
    esp_restart();
  }
  s_state = OTA_ERROR;
  s_busy = false;
  vTaskDelete(nullptr);
}

// Not enough internal RAM for the task stack: report it instead of staying busy
// (and showing "Checking" / "Updating 0%") until the next restart.
static void start_failed(void) {
  snprintf(s_error, sizeof(s_error), "low memory - restart the CoreS3");
  s_state = OTA_ERROR;
  s_busy = false;
}

void bluetti_ota_check(void) {
  if (s_busy) return;
  if (!bluetti_ota_wifi_ok()) {
    snprintf(s_error, sizeof(s_error), "Wi-Fi not connected");
    s_state = OTA_ERROR;
    return;
  }
  s_busy = true;
  s_state = OTA_CHECKING;  // show immediately; the task refines it
  // TLS needs a generous stack; the handshake buffers go to PSRAM.
  if (xTaskCreate(check_task, "ota_check", 9216, nullptr, 4, nullptr) != pdPASS) start_failed();
}

static void apply_start(void) {
  if (s_busy) return;
  if (!bluetti_ota_wifi_ok()) {
    snprintf(s_error, sizeof(s_error), "Wi-Fi not connected");
    s_state = OTA_ERROR;
    return;
  }
  s_busy = true;
  s_state = OTA_UPDATING;
  s_progress = 0;
  if (xTaskCreate(apply_task, "ota_apply", 9216, nullptr, 4, nullptr) != pdPASS) start_failed();
}

void bluetti_ota_apply(void) {  // install the latest published image
  snprintf(s_apply_leaf, sizeof(s_apply_leaf), "bluetti-cores3.bin");
  apply_start();
}

// Install a specific recent version (beta downgrade picker). The user picked it
// explicitly, so there is no newer-only guard: builds/<ver>.bin may be older
// than the running version.
void bluetti_ota_apply_version(const char *ver) {
  if (!ver || !ver[0]) return;
  snprintf(s_apply_leaf, sizeof(s_apply_leaf), "builds/%s.bin", ver);
  apply_start();
}

// ---- recent version list (beta downgrade picker) ----
// Fetches ota/<channel>/versions.txt (newest first, up to 3 lines). Async so the
// UI never blocks on the network; the screen polls bluetti_ota_list_state().
static void list_task(void *) {
  s_verstate = -1;  // loading
  char url[200];
  url_for(url, sizeof(url), "versions.txt");
  esp_http_client_config_t cfg = {};
  cfg.url = url;
  cfg.crt_bundle_attach = esp_crt_bundle_attach;
  cfg.timeout_ms = 15000;
  esp_http_client_handle_t c = esp_http_client_init(&cfg);
  char body[200] = "";
  int cnt = -2;  // error until proven otherwise
  if (c && esp_http_client_open(c, 0) == ESP_OK) {
    esp_http_client_fetch_headers(c);
    int st = esp_http_client_get_status_code(c);
    int n = esp_http_client_read_response(c, body, sizeof(body) - 1);
    if (st == 200 && n > 0) {
      body[n] = 0;
      cnt = 0;
      char *p = body;
      while (*p && cnt < 3) {
        char *nl = p;
        while (*nl && *nl != '\n' && *nl != '\r') nl++;
        char end = *nl;
        *nl = 0;
        for (int i = (int)strlen(p) - 1; i >= 0 && (p[i] == ' ' || p[i] == '\t'); i--) p[i] = 0;
        if (p[0]) { snprintf(s_vers[cnt], sizeof(s_vers[cnt]), "%s", p); cnt++; }
        if (end == 0) break;
        p = nl + 1;
        while (*p == '\n' || *p == '\r') p++;
      }
    } else if (st == 404) {
      cnt = 0;  // no list published (e.g. release channel): empty, not an error
    }
  }
  if (c) { esp_http_client_close(c); esp_http_client_cleanup(c); }
  s_verstate = cnt;
  s_busy = false;
  vTaskDelete(nullptr);
}

void bluetti_ota_list_fetch(void) {
  if (s_busy) return;
  s_busy = true;
  s_verstate = -1;
  if (xTaskCreate(list_task, "ota_list", 9216, nullptr, 4, nullptr) != pdPASS) {
    s_verstate = -2;
    s_busy = false;
  }
}
int bluetti_ota_list_state(void) { return s_verstate; }  // -1 loading, -2 error, >=0 count
const char *bluetti_ota_list_item(int i) {
  return (i >= 0 && i < 3 && i < s_verstate) ? s_vers[i] : "";
}
