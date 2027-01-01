#!/usr/bin/env bash
set -euo pipefail

gcc -O2 -Wall -Wextra -o exec/runner exec/runner.c exec/plan.c exec/progress.c exec/usage.c exec/apps.c exec/find.c -lcrypto
python3 -m unittest discover -s tests -v

WORKDIR="$(mktemp -d)"
IMG="$WORKDIR/disk.img"
LOOP=""
LOOP2=""
LOOP3=""

cleanup() {
    for dev in "$LOOP" "$LOOP2" "$LOOP3"; do
        if [[ -n "$dev" ]]; then
            sudo losetup -d "$dev" 2>/dev/null || true
        fi
    done
    sudo rm -rf "$WORKDIR/backup" 2>/dev/null || true
    rm -rf "$WORKDIR"
}
trap cleanup EXIT

truncate -s 256M "$IMG"
LOOP="$(sudo losetup --show -Pf "$IMG")"

sudo ./exec/runner --device "$LOOP" --inspect > "$WORKDIR/inspect-before.txt"
grep -q "partitions: 0" "$WORKDIR/inspect-before.txt"

sudo ./exec/runner --device "$LOOP" --analyze > "$WORKDIR/analyze-before.txt"
grep -q "unreadable regions: 0 sector(s)" "$WORKDIR/analyze-before.txt"
grep -q "every sector was readable" "$WORKDIR/analyze-before.txt"

python3 core/planner.py \
    --device "$LOOP" \
    --size-mib 256 \
    --add 1:64:boot:ext4 \
    --add 2:128:root:ext4 \
    --resize 2:96 \
    --delete 1 \
    --out "$WORKDIR/plan.json"

BEFORE="$(sha256sum "$IMG" | cut -d ' ' -f 1)"
sudo ./exec/runner --device "$LOOP" --plan "$WORKDIR/plan.json" \
    --backup-dir "$WORKDIR/backup" > "$WORKDIR/dryrun.txt"
AFTER="$(sha256sum "$IMG" | cut -d ' ' -f 1)"
test "$BEFORE" = "$AFTER"
test ! -e "$WORKDIR/backup"
grep -q "Current layout of $LOOP" "$WORKDIR/dryrun.txt"
grep -q "+ create partition 2: start=" "$WORKDIR/dryrun.txt"
grep -q "Staged result (1 partition(s))" "$WORKDIR/dryrun.txt"

sudo ./exec/runner --device "$LOOP" --plan "$WORKDIR/plan.json" \
    --backup-dir "$WORKDIR/backup" --commit --mkfs
test -s "$WORKDIR/backup/gpt-backup.sha256"

sudo udevadm settle
PART_NUMBERS="$(lsblk -nr -o PARTN "$LOOP" | awk 'NF { print $1 }')"
test "$PART_NUMBERS" = "2"
PART_FSTYPE="$(lsblk -nr -o FSTYPE "${LOOP}p2")"
test "$PART_FSTYPE" = "ext4"
test "$(sudo dumpe2fs -h "${LOOP}p2" 2>/dev/null | awk -F'= ' '/volume name/ { print $2 }')" = "root"

# Filesystem check: refuses in dry-run, reports a clean forced check with --commit.
if sudo ./exec/runner --device "$LOOP" --plan "$WORKDIR/plan.json" --fsck 2; then
    echo "ERROR: fsck ran during dry-run" >&2
    exit 1
fi
sudo ./exec/runner --device "$LOOP" --plan "$WORKDIR/plan.json" --fsck 2 --commit \
    > "$WORKDIR/fsck.txt"
grep -q "FSCK OK" "$WORKDIR/fsck.txt"
grep -q "is clean" "$WORKDIR/fsck.txt"

# Defrag: measures a mounted ext4, and skips below the threshold without moving data.
mkdir -p "$WORKDIR/mnt"
sudo mount "${LOOP}p2" "$WORKDIR/mnt"
sudo ./exec/runner --device "$LOOP" --plan "$WORKDIR/plan.json" --defrag 2 \
    > "$WORKDIR/defrag.txt"
grep -q "fragmentation score before" "$WORKDIR/defrag.txt"
grep -q "not defragmenting" "$WORKDIR/defrag.txt"
sudo umount "${LOOP}p2"

# File search: read-only, matches by substring with filters on a mounted filesystem.
sudo mount "${LOOP}p2" "$WORKDIR/mnt"
sudo sh -c "echo hello > '$WORKDIR/mnt/hello.txt'"
sudo ./exec/runner --find-files --find-root "$WORKDIR/mnt" --name hello > "$WORKDIR/find.txt"
grep -q "hello.txt" "$WORKDIR/find.txt"
grep -q "inode=" "$WORKDIR/find.txt"
sudo ./exec/runner --find-files --find-root "$WORKDIR/mnt" --name '*.nomatch' \
    > "$WORKDIR/find-none.txt"
grep -q "0 match(es)" "$WORKDIR/find-none.txt"
sudo ./exec/runner --find-files --find-root "$WORKDIR/mnt" --name '*' --min-size 1G \
    > "$WORKDIR/find-big.txt"
grep -q "0 match(es)" "$WORKDIR/find-big.txt"
sudo ./exec/runner --find-files --find-root "$WORKDIR/mnt" --name hello --max-size 16 \
    > "$WORKDIR/find-size.txt"
grep -q "hello.txt" "$WORKDIR/find-size.txt"

# Duplicate finder: identical content is grouped and wasted space reported.
sudo sh -c "cp '$WORKDIR/mnt/hello.txt' '$WORKDIR/mnt/hello-copy.txt'"
sudo ./exec/runner --find-duplicates --find-root "$WORKDIR/mnt" > "$WORKDIR/dupes.txt"
grep -q "hello-copy.txt" "$WORKDIR/dupes.txt"
grep -q "2 identical file(s)" "$WORKDIR/dupes.txt"
grep -q "6 byte(s) wasted" "$WORKDIR/dupes.txt"

# Full disk report: JSON includes layout, health, and mounted filesystem usage.
sudo ./exec/runner --device "$LOOP" --report > "$WORKDIR/report-stdout.json"
sudo ./exec/runner --device "$LOOP" --report --report-file "$WORKDIR/report-file.json"
cmp "$WORKDIR/report-stdout.json" "$WORKDIR/report-file.json"
python3 -c 'import json,sys; r=json.load(open(sys.argv[1])); assert r["report_version"] == 1; p=next(p for p in r["partitions"] if p["number"] == 2); assert r["health"]["unreadable_sectors"] == 0; assert p["size_bytes"] > 0; f=p["filesystems"][0]; assert f["type"] == "ext4" and f["label"] == "root"; assert f["mountpoint"] == sys.argv[2]; assert f["size_bytes"] > 0 and f["used_bytes"] >= 0 and f["available_bytes"] >= 0' \
    "$WORKDIR/report-stdout.json" "$WORKDIR/mnt"
if sudo ./exec/runner --device "$LOOP" --report --report-file "$WORKDIR/mnt/report.json" \
        > "$WORKDIR/report-guard.txt" 2>&1; then
    echo "ERROR: report was written to the reported disk" >&2
    exit 1
fi
grep -q "Refusing to write the report onto the device" "$WORKDIR/report-guard.txt"
test ! -e "$WORKDIR/mnt/report.json"

sudo umount "${LOOP}p2"

# LUKS: refuses dry-run, initializes with a key file, opens, and closes.
if command -v cryptsetup >/dev/null 2>&1; then
    echo "drift-luks-passphrase" > "$WORKDIR/lukskey"
    if sudo ./exec/runner --device "$LOOP" --plan "$WORKDIR/plan.json" \
            --encrypt-partition 2; then
        echo "ERROR: encrypt-partition ran during dry-run" >&2
        exit 1
    fi
    sudo ./exec/runner --device "$LOOP" --plan "$WORKDIR/plan.json" \
        --encrypt-partition 2 --commit --key-file "$WORKDIR/lukskey" > "$WORKDIR/luks.txt"
    grep -q "LUKS OK" "$WORKDIR/luks.txt"
    sudo cryptsetup isLuks "${LOOP}p2"
    if sudo ./exec/runner --device "$LOOP" --plan "$WORKDIR/plan.json" \
            --encrypt-partition 2 --commit --key-file "$WORKDIR/lukskey" 2>/dev/null; then
        echo "ERROR: re-initializing an existing LUKS was allowed" >&2
        exit 1
    fi
    sudo ./exec/runner --device "$LOOP" --plan "$WORKDIR/plan.json" \
        --open-encrypted 2 --key-file "$WORKDIR/lukskey" --mapper-name drift-test \
        > "$WORKDIR/open.txt"
    grep -q "mapped at /dev/mapper/drift-test" "$WORKDIR/open.txt"
    test -e /dev/mapper/drift-test
    sudo ./exec/runner --close-encrypted drift-test > "$WORKDIR/close.txt"
    grep -q "unmapped" "$WORKDIR/close.txt"
    test ! -e /dev/mapper/drift-test
fi

# Table cloning: dry-run diff, commit to a same-size target, and scaled clone.
truncate -s 256M "$WORKDIR/target.img"
LOOP2="$(sudo losetup --show -Pf "$WORKDIR/target.img")"
sudo ./exec/runner --device "$LOOP2" --source-device "$LOOP" --clone-table \
    > "$WORKDIR/clone-dry.txt"
grep -q "create partition 2: start=" "$WORKDIR/clone-dry.txt"
grep -q "label=\"root\"" "$WORKDIR/clone-dry.txt"
sudo ./exec/runner --device "$LOOP2" --source-device "$LOOP" --clone-table --commit \
    > "$WORKDIR/clone.txt"
grep -q "COMMIT OK" "$WORKDIR/clone.txt"
sudo udevadm settle
test "$(lsblk -nr -o PARTN "$LOOP2" | awk 'NF { print $1 }')" = "2"

truncate -s 64M "$WORKDIR/small.img"
LOOP3="$(sudo losetup --show -Pf "$WORKDIR/small.img")"
sudo ./exec/runner --device "$LOOP3" --source-device "$LOOP" --clone-table --scale --commit \
    > "$WORKDIR/clone-scaled.txt"
grep -q "COMMIT OK" "$WORKDIR/clone-scaled.txt"
sudo udevadm settle
test "$(lsblk -nr -o PARTN "$LOOP3" | awk 'NF { print $1 }')" = "2"

# Named plans: save from the planner, list, and reuse via --use-plan.
PLANS_HOME="$WORKDIR/home"
mkdir -p "$PLANS_HOME"
HOME="$PLANS_HOME" python3 core/planner.py --device "$LOOP" --size-mib 256 \
    --add 1:64:boot:ext4 --save-plan example > "$WORKDIR/save.txt"
grep -q "Saved plan 'example'" "$WORKDIR/save.txt"
test -s "$PLANS_HOME/.drift/plans/example.json"
sudo env HOME="$PLANS_HOME" ./exec/runner --list-plans > "$WORKDIR/plans.txt"
grep -q "example  device=$LOOP" "$WORKDIR/plans.txt"
grep -q "operations=1" "$WORKDIR/plans.txt"
sudo env HOME="$PLANS_HOME" ./exec/runner --device "$LOOP" --use-plan example \
    > "$WORKDIR/useplan.txt"
grep -q "DRY-RUN OK" "$WORKDIR/useplan.txt"
if sudo env HOME="$PLANS_HOME" ./exec/runner --device "$LOOP" --use-plan nope \
        > /dev/null 2>&1; then
    echo "ERROR: --use-plan accepted an unknown name" >&2
    exit 1
fi

# Boot-sector cleanup: refuses in dry-run, wipes with --commit, keeps the table.
if sudo ./exec/runner --device "$LOOP" --boot-clean --backup-dir "$WORKDIR/backup"; then
    echo "ERROR: boot-clean ran without --commit" >&2
    exit 1
fi
sudo ./exec/runner --device "$LOOP" --boot-clean --backup-dir "$WORKDIR/backup" --commit
test -s "$WORKDIR/backup/mbr-boot-sector.bin"
test -s "$WORKDIR/backup/boot-clean.sha256"
PART_NUMBERS="$(lsblk -nr -o PARTN "$LOOP" | awk 'NF { print $1 }')"
test "$PART_NUMBERS" = "2"

# Backup encryption: encrypt with a passphrase, manifest covers ciphertext,
# a wrong passphrase is refused, and decryption restores plaintext.
echo "drift-test-passphrase" | sudo ./exec/runner --encrypt-backups \
    --backup-dir "$WORKDIR/backup" > "$WORKDIR/enc.txt"
grep -q "ENCRYPT OK" "$WORKDIR/enc.txt"
test -e "$WORKDIR/backup/gpt-head-1m.bin.enc"
test ! -e "$WORKDIR/backup/gpt-head-1m.bin"
grep -q "gpt-head-1m.bin.enc" "$WORKDIR/backup/gpt-backup.sha256"
grep -q "mbr-boot-sector.bin.enc" "$WORKDIR/backup/boot-clean.sha256"
if echo "wrong-passphrase" | sudo ./exec/runner --decrypt-backups \
        --backup-dir "$WORKDIR/backup" > /dev/null 2>&1; then
    echo "ERROR: decryption accepted a wrong passphrase" >&2
    exit 1
fi
echo "drift-test-passphrase" | sudo ./exec/runner --decrypt-backups \
    --backup-dir "$WORKDIR/backup" > "$WORKDIR/dec.txt"
grep -q "DECRYPT OK" "$WORKDIR/dec.txt"
test -s "$WORKDIR/backup/gpt-head-1m.bin"
test -s "$WORKDIR/backup/mbr-boot-sector.bin"

sudo ./exec/runner --device "$LOOP" --inspect > "$WORKDIR/inspect-after.txt"
grep -q "size: 256 MiB" "$WORKDIR/inspect-after.txt"
grep -q "partitions: 1" "$WORKDIR/inspect-after.txt"
grep -q 'label="root"' "$WORKDIR/inspect-after.txt"

# A mounted partition must block any write; the guard names the partition.
mkdir -p "$WORKDIR/mnt"
sudo mkfs.ext4 -q "${LOOP}p2"
sudo mount "${LOOP}p2" "$WORKDIR/mnt"
if sudo ./exec/runner --device "$LOOP" --backup-dir "$WORKDIR/backup" --restore \
        > "$WORKDIR/guard.txt" 2>&1; then
    echo "ERROR: restore succeeded while a partition was mounted" >&2
    sudo umount "${LOOP}p2"
    exit 1
fi
grep -q "Refusing to write" "$WORKDIR/guard.txt"
grep -q "mounted at" "$WORKDIR/guard.txt"
if sudo ./exec/runner --device "$LOOP" --plan "$WORKDIR/plan.json" \
        --wipe-partition 2 --commit --backup-dir "$WORKDIR/backup" \
        > "$WORKDIR/wipe-mounted.txt" 2>&1; then
    echo "ERROR: partition wipe succeeded while the partition was mounted" >&2
    sudo umount "${LOOP}p2"
    exit 1
fi
grep -q "Refusing to write" "$WORKDIR/wipe-mounted.txt"
grep -q "mounted at" "$WORKDIR/wipe-mounted.txt"
sudo umount "${LOOP}p2"

# Secure wipe: require --commit, verify edge backups, zero pass, then optional random pass.
if sudo ./exec/runner --device "$LOOP" --plan "$WORKDIR/plan.json" \
        --wipe-partition 2 --backup-dir "$WORKDIR/backup" > "$WORKDIR/wipe-dry.txt" 2>&1; then
    echo "ERROR: partition wipe succeeded without --commit" >&2
    exit 1
fi
grep -q "requires --commit" "$WORKDIR/wipe-dry.txt"
sudo ./exec/runner --device "$LOOP" --plan "$WORKDIR/plan.json" \
    --wipe-partition 2 --commit --backup-dir "$WORKDIR/backup" > "$WORKDIR/wipe-zero.txt"
grep -q "WIPE PASS 1 OK: zero overwrite wrote 100663296 bytes" "$WORKDIR/wipe-zero.txt"
sudo dd if="${LOOP}p2" bs=1M count=1 status=none | cmp -n 1048576 - /dev/zero
test -s "$WORKDIR/backup/partition-2-head-1m.bin"
test -s "$WORKDIR/backup/partition-2-tail-1m.bin"
WIPE_MANIFEST="$WORKDIR/backup/partition-2-wipe.sha256"
sudo grep -q "$(sudo sha256sum "$WORKDIR/backup/partition-2-head-1m.bin" | awk '{print $1}')  partition-2-head-1m.bin" "$WIPE_MANIFEST"
sudo grep -q "$(sudo sha256sum "$WORKDIR/backup/partition-2-tail-1m.bin" | awk '{print $1}')  partition-2-tail-1m.bin" "$WIPE_MANIFEST"
sudo ./exec/runner --device "$LOOP" --plan "$WORKDIR/plan.json" \
    --wipe-partition 2 --commit --random-pass --backup-dir "$WORKDIR/backup" \
    > "$WORKDIR/wipe-random.txt"
grep -q "WIPE PASS 1 OK: zero overwrite wrote 100663296 bytes" "$WORKDIR/wipe-random.txt"
grep -q "WIPE PASS 2 OK: random overwrite wrote 100663296 bytes" "$WORKDIR/wipe-random.txt"
if sudo dd if="${LOOP}p2" bs=1M count=1 status=none | cmp -n 1048576 - /dev/zero; then
    echo "ERROR: random pass left the first MiB entirely zero" >&2
    exit 1
fi

# Guided app uninstall: refuses in dry-run, and removes nothing without a selection.
if sudo ./exec/runner --app-uninstall; then
    echo "ERROR: app-uninstall ran without --commit" >&2
    exit 1
fi
echo "" | sudo ./exec/runner --app-uninstall --commit > "$WORKDIR/apps.txt"
grep -qE "nothing was removed|no installed applications" "$WORKDIR/apps.txt"

sudo ./exec/runner --device "$LOOP" --backup-dir "$WORKDIR/backup" --restore
sudo udevadm settle
PART_NUMBERS="$(lsblk -nr -o PARTN "$LOOP" | awk 'NF { print $1 }')"
test -z "$PART_NUMBERS"
