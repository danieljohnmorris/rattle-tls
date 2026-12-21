#!/usr/bin/env bash
# NIST ACVP, FIPS 203 sample group 2, case 26 in each suite. Run in a disposable directory.
set -euo pipefail
base=https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files
for suite in keyGen encapDecap; do
  curl --retry 3 -fsSL "$base/ML-KEM-$suite-FIPS203/internalProjection.json" -o "$suite.json"
  case "$suite" in
    keyGen) fields='d z ek dk'
      sha=1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713 ;;
    encapDecap) fields='ek dk m c k'
      sha=42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055 ;;
  esac
  echo "$sha  $suite.json" | shasum -a 256 -c -
  for field in $fields; do
    jq -er --arg field "$field" '.testGroups[] | select(.tgId == 2 and .parameterSet == "ML-KEM-768") | .tests[] | select(.tcId == 26) | .[$field]' \
      "$suite.json" | xxd -r -p > "$suite.$field"
  done
done
