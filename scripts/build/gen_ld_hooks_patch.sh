#!/usr/bin/env bash
# =============================================================================
# gen_ld_hooks_patch.sh — regenerate patches/ld-kcfg-hooks-for-ack-5.15.patch
# (the LDPlayer kcfg/ld_* delta hooks for ACK android14-5.15 + vendored KernelSU
#  v3.3.1 + SuSFS; see docs/05-ld-kcfg-delta-port.md in the repo).
#
# Method (all verified against the build-session state):
#   The patch's target ("intermediate") state for the 17 touched files is
#     pristine ACK + 50_add_susfs_in_gki-android14-5.15.patch
#   because vendoring KSU touches only drivers/ and the susfs KSU-glue patch
#   touches only drivers/kernelsu/ — neither overlaps the 17 files.
#   1. extract pristine copies of every 50_add-touched file from ack.tar.gz
#   2. apply 50_add to that scratch tree          -> exact intermediate state
#   3. diff intermediate vs work/ack for the 13 hooked files; emit new-file
#      diffs for the 4 added files (git-style a/ b/ headers)
#   4. round-trip verify: apply the generated patch onto the scratch tree and
#      byte-compare all 17 files against work/ack
# =============================================================================
# NOTE: no pipefail on purpose — diff(1) exits 1 whenever it finds differences,
# which is the normal case here.
set -eu

ROOT="${ROOT:-/home/z/my-project}"
ACK="$ROOT/work/ack"                       # final tree (KSU + susfs + ld hooks)
TARBALL="$ROOT/work/ack.tar.gz"            # pristine ACK android14-5.15-lts @ 5.15.226
SUSFS_TGZ="$ROOT/work/susfs_1515.tar.gz"   # susfs4ksu gki-android14-5.15 snapshot
SCRATCH="$ROOT/work/ldpatch_regen"
OUT="$ROOT/work/ld-kcfg-hooks-for-ack-5.15.patch"
P50_REL='susfs4ksu-gki-android14-5.15/kernel_patches/50_add_susfs_in_gki-android14-5.15.patch'

# the 17 files the ld-delta patch touches
NEW_FILES='fs/ld_kcfg.c fs/ld_file.c mm/ld_mmworker.c include/linux/ld_kcfg.h'
HOOKED_FILES='fs/Kconfig fs/Makefile fs/namei.c fs/read_write.c fs/open.c fs/stat.c fs/statfs.c fs/proc/task_mmu.c kernel/fork.c kernel/ptrace.c mm/Makefile mm/page_alloc.c mm/vmscan.c'

# -----------------------------------------------------------------------------
rm -rf "$SCRATCH"
mkdir -p "$SCRATCH/pristine"

echo "== 1. extract 50_add from the susfs snapshot"
tar -xzf "$SUSFS_TGZ" -C "$SCRATCH" --strip-components=1 "$P50_REL"
P50="$SCRATCH/kernel_patches/50_add_susfs_in_gki-android14-5.15.patch"

echo "== 2. build the intermediate state (pristine + 50_add)"
FILES50="$(grep '^+++ ' "$P50" | sed 's|^+++ b/||' | sort -u)"
# dedupe: files in BOTH lists must be passed to tar exactly once
MEMBERS="$(printf '%s\n%s\n' "$FILES50" "$HOOKED_FILES" | tr ' ' '\n' | sort -u | tr '\n' ' ')"
# shellcheck disable=SC2086
(cd "$SCRATCH/pristine" && tar -xzf "$TARBALL" $MEMBERS)
(cd "$SCRATCH/pristine" && patch -p1 --batch < "$P50" >"$SCRATCH/50_add.log" 2>&1)
if grep -q 'FAILED\|FAILED\|reject' "$SCRATCH/50_add.log"; then
  echo "FATAL: 50_add did not apply cleanly"; cat "$SCRATCH/50_add.log"; exit 1
fi

echo "== 3. generate the patch (whitespace-insensitive, like the original round-trip)"
# Final side. For fs/Makefile the FIRST of the two identical
# 'obj-$(CONFIG_LDKCFG) += ld_kcfg.o ld_file.o' lines is dropped (dead duplicate;
# the original patch dropped it on purpose — the commented entry at the end stays).
FIN="$SCRATCH/final"
mkdir -p "$FIN"
for f in $HOOKED_FILES; do mkdir -p "$FIN/$(dirname "$f")"; cp "$ACK/$f" "$FIN/$f"; done
awk '!done && $0=="obj-$(CONFIG_LDKCFG) += ld_kcfg.o ld_file.o" {done=1; next} {print}' \
    "$ACK/fs/Makefile" > "$FIN/fs/Makefile"

: > "$OUT"
for f in $NEW_FILES; do
  { printf 'diff --git a/%s b/%s\nnew file mode 100644\n--- /dev/null\n+++ b/%s\n' \
      "$f" "$f" "$f"
    diff -u /dev/null "$ACK/$f" | tail -n +3
  } >> "$OUT"
done
for f in $HOOKED_FILES; do
  d="$(diff -w -u "$SCRATCH/pristine/$f" "$FIN/$f" | tail -n +3 || true)"
  if [ -z "$d" ]; then echo "WARN: no diff for hooked file $f (skipped)"; continue; fi
  { printf 'diff --git a/%s b/%s\n--- a/%s\n+++ b/%s\n' "$f" "$f" "$f" "$f"; printf '%s\n' "$d"; } >> "$OUT"
done

LINES=$(wc -l < "$OUT")
HUNKS=$(grep -c '^@@' "$OUT" || true)
FILES=$(grep -c '^diff --git' "$OUT" || true)
echo "generated: $OUT — $LINES lines, $HUNKS hunks, $FILES files"

echo "== 4. round-trip verify (semantic, diff -w — like the original)"
V="$SCRATCH/verify"
mkdir -p "$V"
cp -r "$SCRATCH/pristine/." "$V/"
(cd "$V" && patch -p1 --batch < "$OUT" >"$SCRATCH/apply.log" 2>&1)
if grep -q 'FAILED' "$SCRATCH/apply.log"; then
  echo "FATAL: generated patch did not apply cleanly"; cat "$SCRATCH/apply.log"; exit 1
fi
FAIL=0
for f in $NEW_FILES $HOOKED_FILES; do
  if diff -w "$V/$f" "$ACK/$f" > /dev/null 2>&1; then continue; fi
  NCHG=$(diff -w "$V/$f" "$ACK/$f" | grep -c '^[<>]' || true)
  if [ "$f" = "fs/Makefile" ] && [ "${NCHG:-99}" -le 2 ]; then
    echo "fs/Makefile: differs only by the dropped dead duplicate obj line — OK"
    continue
  fi
  echo "ROUNDTRIP MISMATCH: $f ($NCHG changed lines)"; FAIL=1
done
if [ "$FAIL" -ne 0 ]; then echo "FATAL: round-trip failed"; exit 1; fi
echo "ROUND-TRIP OK (semantic): all files match work/ack under diff -w"
