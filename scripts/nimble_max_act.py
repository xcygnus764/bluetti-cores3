# Lets the Bluetooth controller run more than 6 things at once.
#
# The ready-made Arduino core sets the ESP32-S3 Bluetooth controller to 6
# "activities" (5 station links + the scan). The controller takes this number
# from bt_cfg.ble_max_act when NimBLE starts it, so one added line in
# NimBLE-Arduino's NimBLEDevice.cpp sets it from NIMBLE_MAX_ACT (build_flags;
# 10 is the ESP32-S3 maximum = 9 links + the scan).
#
# The line is added to the downloaded library just before it is compiled
# (the file is only changed once; a second build finds the line already there).
Import("env")
import os

ANCHOR = "        bt_cfg.bluetooth_mode = ESP_BT_MODE_BLE;\n"
ADDED = ("#ifdef NIMBLE_MAX_ACT  // bluetti-cores3: controller activities (S3 max 10)\n"
         "        bt_cfg.ble_max_act = NIMBLE_MAX_ACT;\n"
         "#endif\n")


def patch(path):
    with open(path, encoding="utf-8") as f:
        text = f.read()
    if "NIMBLE_MAX_ACT" in text:
        return
    if text.count(ANCHOR) != 1:
        raise SystemExit("nimble_max_act: NimBLEDevice.cpp is not the expected 1.4.3 version: " + path)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text.replace(ANCHOR, ANCHOR + ADDED))
    print("nimble_max_act: patched " + path)


def middleware(env, node):
    path = node.srcnode().get_abspath()
    if os.path.basename(path) == "NimBLEDevice.cpp":
        patch(path)
    return node


env.AddBuildMiddleware(middleware, "*NimBLEDevice.cpp")

# also right away when the library is already downloaded
_lib = os.path.join(env.subst("$PROJECT_LIBDEPS_DIR"), env.subst("$PIOENV"), "NimBLE-Arduino", "src", "NimBLEDevice.cpp")
if os.path.isfile(_lib):
    patch(_lib)
