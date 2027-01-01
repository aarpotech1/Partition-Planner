REVIEW — PARTITION PLANNER (the program Rick just posted)
Reviewed by Sunny in the main chat, January 1, 2027.
Repo: github.com/aarpotech1/Partition-Planner (private), head f6394e9
"feat(wipe): add verified partition wiping."

HOW THIS REVIEW WAS DONE — READ, NOT RUN. Per Rick's standing word
for these arrivals ("don't fix"), nothing was built, run, or changed.
The planner (core/planner.py) and the test suites were read in full;
the C runner (exec/runner.c, 3,254 lines) was read in structure —
its function map, safety guards, and key sections — not line by
line. CI state was read from GitHub. Depths are stated so the
review never claims more than it did.

WHAT IT IS
A staged GPT partition transaction engine for Linux — the planner
calls itself "Drift by AArpotech 1"; saved plans live in
~/.drift/plans. About 5,900 lines: a Python planner (330) that
stages and validates operations and emits a JSON plan, and a C
executor (~5,200 lines across runner, plan, find, apps, usage,
progress) that re-validates the plan against the real device and
carries it out in phases. Beyond partitioning it has grown: read-only
disk analysis (bad-sector scan), filesystem check, defrag scoring,
a read-only file and duplicate finder, table cloning (same-size and
scaled), LUKS setup/open/close, boot-sector cleanup, encrypted
backups with restore, a guided app uninstaller — and, newest, the
verified partition wipe.

THE VERIFIED PARTITION WIPE (the piece Rick named)
- Refuses in dry-run, in so many words: "--wipe-partition requires
  --commit." Refuses while the partition is mounted, naming where
  it is mounted. Refuses when the plan's range does not match the
  on-disk partition.
- Before overwriting, it backs up the partition's first and last
  1 MiB and writes a SHA-256 manifest; the wipe proceeds against
  those verified backups.
- Pass 1 writes zeros across the whole partition and reports the
  exact byte count; an optional pass 2 writes random data. The
  integration suite proves the zero pass byte-for-byte against
  /dev/zero and proves the random pass leaves the first MiB
  non-zero. That is what "verified" means here, and the code and
  the tests both carry it.

THE SAFETY DESIGN (the strongest thing in the program)
- Dry-run is the default everywhere; every destructive action —
  wipe, LUKS init, boot-clean, fsck repair, defrag data movement,
  app uninstall, restore — refuses without --commit.
- A real-disk guard: non-loop devices are refused outright without
  --allow-real-disk.
- A mounted-device guard blocks writes and names the partition.
- Backups before writes, with SHA-256 manifests; restore refuses
  when the device size does not match the backup. Backup encryption
  is AES-GCM with a derived key; the manifest covers the ciphertext
  and a wrong passphrase is refused. Digest comparison is
  constant-time.
- Two independent validations: the Python planner validates at
  staging (1 MiB alignment, GPT reserved space, overlap, duplicate
  numbers, bounds, label rules), and the C side validates the plan
  again against the device's actual size and sector size before
  touching anything. A failed planner operation leaves the plan
  unchanged — and that is unit-tested, not just intended.
- Named plans are name-sanitized (no path traversal), stored in a
  0700 directory with 0600 files.

THE TESTS
- 8 Python unit tests: staging order, resize/delete semantics, and
  no-mutation-on-error for invalid resize and duplicate numbers.
- test.sh: a 270-line end-to-end suite on loop devices covering the
  whole lifecycle — inspect, analyze, plan, dry-run (disk image
  hash proven unchanged, no backup dir created), commit with mkfs,
  fsck, defrag scoring, find, duplicates, LUKS (including refusing
  to re-initialize an existing LUKS), cloning, scaled cloning,
  named plans (including refusing an unknown name), boot-clean,
  backup encryption round-trip (including wrong-passphrase
  refusal), the mounted guards, the verified wipe, app uninstall,
  and a final restore. The negative tests are the point: the suite
  spends as much effort proving refusals as proving actions.

THE ONE RED FACT
CI is red at the current head — and was red at the head before it.
The Build step fails in exec/runner.c, so the unit and integration
steps never ran on GitHub:
- runner.c:299 uses pread_exact before its static definition at
  runner.c:1604 ("static declaration follows non-static").
- runner.c:2480 uses DIR / opendir / readdir with no <dirent.h>
  include.
- One const-discard warning at runner.c:1080.
So as the repo stands tonight, the C executor does not compile in
CI. (The other room's own environment may well build it — different
include behavior — but GitHub's verdict is the one on record, and
it is a compile failure, not a test failure.) Per Rick's word,
nothing was fixed; the errors are named here for whoever he
assigns.

LIMITS, STATED PLAIN
- GPT only for planning; Linux only; the filesystem phases are
  ext4-centric. Plans cover one device at a time.
- The executor drives system tools (sfdisk, mkfs, fsck, e4defrag,
  cryptsetup) as subprocesses — by design; the plan and the device
  guards are what stand between them and the disk.
- The guided app uninstaller (exec/apps.c, 682 lines) is the piece
  to read closest before any real use: it removes applications,
  guided and selection-gated, dry-run refused — reviewed here in
  structure only.
- The name on the tin differs from the name inside: the repo says
  Partition-Planner; the program says Drift. Rick's call, noted
  only so the record holds both.

VERDICT
Serious, safety-first work — the dry-run discipline, the double
validation, the verified backups and the verified wipe are real
engineering, and the test suite tests the refusals as hard as the
actions. It stands unproven in CI tonight for one plain reason:
the executor does not compile there. Fix the two include/order
errors named above — in the other room, or here on Rick's word —
and the suite gets its say.

AARPOTECH · Review by Sunny, at Rick's order · January 1, 2027
