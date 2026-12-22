#!/usr/bin/env python3
"""Publish an OTA build into the repo's ota/ tree.

beta channel  : keeps the most recent 3 builds under ota/beta/builds/<version>.bin
                plus ota/beta/versions.txt (newest first) for the downgrade list on
                the /update page. Also refreshes bluetti-cores3.bin + latest.txt.
release channel: single latest only (ota/release/bluetti-cores3.bin + latest.txt);
                no builds/ or versions.txt.
Both channels: ota/<channel>/bluetti-cores3-merged.bin for the web install page
(flash.html / flash-beta.html, written at address 0x0).

Usage:
  python3 scripts/ota_publish.py --channel beta    --version 2026-12-19d --bin .pio/build/cores3/firmware.bin --merged bluetti-cores3-merged.bin
  python3 scripts/ota_publish.py --channel release --version 2026-12-19d --bin .pio/build/cores3/firmware.bin --merged bluetti-cores3-merged.bin

The version must be the FW_VER of that build (main.cpp).

Run from the repo root. Does NOT git add/commit/push - review, secret-scan, then push by hand.
"""
import argparse, os, shutil, sys

KEEP = 3  # recent builds retained on beta

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--channel", required=True, choices=["beta", "release"])
    ap.add_argument("--version", required=True, help='e.g. 2026-12-19d (FW_VER)')
    ap.add_argument("--bin", required=True, help="the app image (.pio/build/cores3/firmware.bin)")
    ap.add_argument("--merged", required=True, help="the merged image for the web install page")
    a = ap.parse_args()

    for p in (a.bin, a.merged):
        if not os.path.isfile(p):
            sys.exit(f"bin not found: {p}")
    cdir = os.path.join("ota", a.channel)
    os.makedirs(cdir, exist_ok=True)

    # latest copy + latest.txt (both channels)
    shutil.copy2(a.bin, os.path.join(cdir, "bluetti-cores3.bin"))
    shutil.copy2(a.merged, os.path.join(cdir, "bluetti-cores3-merged.bin"))
    with open(os.path.join(cdir, "latest.txt"), "w") as f:
        f.write(a.version + "\n")
    # for the Tab5's CoreS3 writer: "<version> <size> <md5>" of the merged image
    import hashlib
    mb = open(a.merged, "rb").read()
    with open(os.path.join(cdir, "flash.txt"), "w") as f:
        f.write("%s %d %s\n" % (a.version, len(mb), hashlib.md5(mb).hexdigest()))

    if a.channel == "release":
        print(f"[release] published {a.version}  (latest-only)")
        return

    # --- beta: maintain builds/ + versions.txt, newest first, keep KEEP ---
    bdir = os.path.join(cdir, "builds")
    os.makedirs(bdir, exist_ok=True)
    shutil.copy2(a.bin, os.path.join(bdir, a.version + ".bin"))

    vfile = os.path.join(cdir, "versions.txt")
    vers = []
    if os.path.isfile(vfile):
        with open(vfile) as f:
            vers = [x.strip() for x in f if x.strip()]
    vers = [v for v in vers if v != a.version]
    vers.insert(0, a.version)          # newest first
    keep, drop = vers[:KEEP], vers[KEEP:]

    for v in drop:                     # prune bins beyond the recent KEEP
        p = os.path.join(bdir, v + ".bin")
        if os.path.isfile(p):
            os.remove(p)
            print(f"[beta] pruned {v}")

    with open(vfile, "w") as f:
        f.write("\n".join(keep) + "\n")

    print(f"[beta] published {a.version}")
    print(f"[beta] versions.txt now: {', '.join(keep)}")
    # warn about any stray bins not referenced by versions.txt
    refs = {v + ".bin" for v in keep}
    stray = [n for n in sorted(os.listdir(bdir)) if n.endswith(".bin") and n not in refs]
    if stray:
        print(f"[beta] NOTE stray bins (not in versions.txt): {', '.join(stray)}")

if __name__ == "__main__":
    main()
