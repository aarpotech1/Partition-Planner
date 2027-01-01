#!/usr/bin/env bash
set -euo pipefail

gcc -O2 -Wall -Wextra -o exec/runner exec/runner.c -lcrypto

WORKDIR="$(mktemp -d)"
IMG="$WORKDIR/disk.img"
LOOP=""

cleanup() {
    if [[ -n "$LOOP" ]]; then
        sudo losetup -d "$LOOP" || true
    fi
    rm -rf "$WORKDIR"
}
trap cleanup EXIT

truncate -s 256M "$IMG"
LOOP="$(sudo losetup --show -Pf "$IMG")"

python3 core/planner.py \
    --device "$LOOP" \
    --size-mib 256 \
    --add 1:64:boot:ext4 \
    --add 2:128:root:ext4 \
    --out "$WORKDIR/plan.json"

python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["sfdisk_script"], end="")' \
    "$WORKDIR/plan.json" > "$WORKDIR/plan.sfdisk"

sudo ./exec/runner --device "$LOOP" --script "$WORKDIR/plan.sfdisk"
sudo ./exec/runner --device "$LOOP" --script "$WORKDIR/plan.sfdisk" \
    --backup-dir "$WORKDIR/backup" --commit
sudo ./exec/runner --device "$LOOP" --backup-dir "$WORKDIR/backup" --restore

sudo udevadm settle
lsblk -o NAME,SIZE,PARTLABEL,FSTYPE "$LOOP"
