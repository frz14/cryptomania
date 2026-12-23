#!/bin/sh
# Usage: regenerate.sh [stride]
#
# Replaces the vectors with the C prototype's seeded run, after checking that run against
# ref.py. It keeps every key, and one in each `stride` of the openings, tickets and pairs of gaps.
# The default of 7 keeps the files small, and 1 keeps everything.
set -eu
cd "$(dirname "$0")"
c=../../../c
out=$(mktemp -d)
trap 'rm -r "$out"' EXIT

make -s -C "$c" OUT="$out"
"$out/vrf" vectors > "$out/all"
python3 "$c/crosscheck.py" < "$out/all"

awk -v stride="${1:-7}" '
    $1 == "tree"    || ($1 == "open" && opens++ % stride == 0) { print > "trees.txt" }
    $1 == "lottery" || ($1 == "win"  && wins++  % stride == 0) { print > "lotteries.txt" }
    $1 == "gap" && gaps++ % (2 * stride) < 2                   { print > "gaps.txt" }
' "$out/all"
