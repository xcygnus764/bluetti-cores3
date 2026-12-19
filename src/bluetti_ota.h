// Over-the-air (OTA) firmware update for the CoreS3 (ported from the Tab5 version).
//
// Two channels live under one public GitHub path:
//   .../ota/release/   general users
//   .../ota/beta/      test builds (initial flash is password-gated on the web)
// The channel is compiled into the firmware (FW_CHANNEL, platformio.ini), so
// a release unit only ever pulls release builds and never sees beta.
//
// Brick-safety: the new image is written to the INACTIVE OTA partition; the
// running firmware is untouched until the image is fully downloaded and
// verified. A failed/interrupted update simply reboots into the current
// firmware. Bootloader rollback (CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE) reverts
// automatically if a new image fails to boot. The USB web-flasher is always
// the ultimate recovery.
#pragma once
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
  OTA_IDLE = 0,   // nothing happening
  OTA_CHECKING,   // fetching the version file
  OTA_UPTODATE,   // checked: already newest
  OTA_AVAILABLE,  // checked: a different version is published
  OTA_UPDATING,   // downloading + writing the image
  OTA_DONE,       // written OK; about to reboot
  OTA_ERROR       // check or update failed (see bluetti_ota_error)
} ota_state_t;

// Detect an update that the bootloader rolled back. Call once after NVS init.
void bluetti_ota_boot_check(void);
bool bluetti_ota_rolled_back(void);     // true for this boot if the last update was reverted
const char *bluetti_ota_slot(void);     // running partition, "ota_0" / "ota_1"

// Mark the running image valid (cancels the rollback watchdog). Call once in
// setup() once the display and settings are up.
void bluetti_ota_begin(void);

void bluetti_ota_set_version(const char *v);  // this build's version (FW_VER)
const char *bluetti_ota_version(void);  // e.g. "2026-12-19c"
const char *bluetti_ota_channel(void);  // "release" or "beta"

void bluetti_ota_check(void);           // async: fetch latest version, set state
void bluetti_ota_apply(void);           // async: download the latest, write, reboot on success
void bluetti_ota_apply_version(const char *ver);  // async: install a specific recent build (beta downgrade)

// Recent-version list for the beta downgrade picker (ota/<channel>/versions.txt).
void bluetti_ota_list_fetch(void);      // async: fetch the recent version list
int bluetti_ota_list_state(void);       // -1 loading, -2 error, >=0 = number of versions
const char *bluetti_ota_list_item(int i);  // version string for row i (0..count-1)

ota_state_t bluetti_ota_state(void);
int bluetti_ota_progress(void);         // 0-100 while OTA_UPDATING
const char *bluetti_ota_latest(void);   // remote version string (valid when AVAILABLE)
const char *bluetti_ota_error(void);    // short error text (valid when OTA_ERROR)

#ifdef __cplusplus
}
#endif
