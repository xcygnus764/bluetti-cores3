# After every build, combine bootloader + partition table + app into one file
# that can be written at address 0x0 by M5Burner / EasyLoader Packer / esptool:
#   <project folder>/bluetti-cores3-merged.bin
#
# Hooked to "checkprogsize" (runs on EVERY build, even when nothing was
# recompiled) as well as the app .bin, so the merged file is always refreshed.
Import("env")
import os

board = env.BoardConfig()
APP_BIN = "$BUILD_DIR/${PROGNAME}.bin"
OUT = os.path.join(env.subst("$PROJECT_DIR"), "bluetti-cores3-merged.bin")


def merge_bin(source, target, env):
    app = env.subst(APP_BIN)
    if not os.path.isfile(app):
        print("merge_bin: app binary not found yet, skipping: " + app)
        return
    images = []
    for offset, path in env.get("FLASH_EXTRA_IMAGES", []):  # bootloader, partitions, boot_app0
        images += [offset, '"%s"' % env.subst(path)]
    images += [env.subst("$ESP32_APP_OFFSET") or "0x10000", '"%s"' % app]
    cmd = " ".join(['"$PYTHONEXE"', '"$OBJCOPY"', "--chip", board.get("build.mcu", "esp32s3"),
                    "merge_bin", "-o", '"%s"' % OUT,
                    "--flash_mode", "keep", "--flash_freq", "keep", "--flash_size", "keep"] + images)
    env.Execute(cmd)
    print("Merged firmware for M5Burner / EasyLoader (write at 0x0): " + OUT)


# runs when the app .bin is (re)built...
env.AddPostAction(APP_BIN, merge_bin)
# ...and again on every build, so an unchanged project still refreshes the file
env.AddPostAction("checkprogsize", merge_bin)
