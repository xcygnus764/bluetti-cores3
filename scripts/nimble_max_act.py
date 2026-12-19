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


# NimBLEClient.cpp: keep the reason of a dropped link, so getLastError()
# after a disconnect tells why (e.g. 520 = link lost, 531 = the unit ended it)
ANCHOR2 = ("            client->m_connEstablished = false;\n"
           "            client->m_pClientCallbacks->onDisconnect(client);\n")
NEW2 = ("            client->m_connEstablished = false;\n"
        "            client->m_lastErr = rc;  // bluetti-cores3: disconnect reason\n"
        "            client->m_pClientCallbacks->onDisconnect(client);\n")


def patch_file(path, anchor, new, mark):
    with open(path, encoding="utf-8") as f:
        text = f.read()
    if mark in text:
        return
    if text.count(anchor) != 1:
        raise SystemExit("nimble_max_act: not the expected NimBLE-Arduino 1.4.3 file: " + path)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text.replace(anchor, new))
    print("nimble_max_act: patched " + path)


def patch(path):
    if os.path.basename(path) == "NimBLEDevice.cpp":
        patch_file(path, ANCHOR, ANCHOR + ADDED, "NIMBLE_MAX_ACT")
    else:
        patch_file(path, ANCHOR2, NEW2, "disconnect reason")


def middleware(env, node):
    path = node.srcnode().get_abspath()
    if os.path.basename(path) in ("NimBLEDevice.cpp", "NimBLEClient.cpp"):
        patch(path)
    return node


env.AddBuildMiddleware(middleware, "*NimBLEDevice.cpp")
env.AddBuildMiddleware(middleware, "*NimBLEClient.cpp")

# also right away when the library is already downloaded
for _f in ("NimBLEDevice.cpp", "NimBLEClient.cpp"):
    _lib = os.path.join(env.subst("$PROJECT_LIBDEPS_DIR"), env.subst("$PIOENV"), "NimBLE-Arduino", "src", _f)
    if os.path.isfile(_lib):
        patch(_lib)
