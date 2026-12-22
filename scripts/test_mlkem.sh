#!/usr/bin/env bash
# Exercise the candidate seeds as separate modules, without the monorepo's //crates labels.
set -euo pipefail
unset CDPATH
cd "$(dirname "$0")/.."
root=$PWD
work=$(mktemp -d "$root/build/mlkem.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
(cd "$work" && bash "$root/examples/mlkem/fixtures.sh")
python3 scripts/test_seed.py mlkem --fixtures "$work"
