#!/usr/bin/env bash
# Exercise the candidate seeds as separate modules, without the monorepo's //crates labels.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
work=$(mktemp -d "$root/build/mlkem.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir "$work/app"
cd "$work/app"
bash "$root/examples/mlkem/fixtures.sh"
cp -R "$root/examples/mlkem/src" .
cat > MODULE.bazel <<EOF
bazel_dep(name = "rattle")
local_path_override(module_name = "rattle", path = "$root/.rattle/rattle")
EOF
for seed in crypto mlkem; do
    cp -R "$root/crates/$seed" "$work/$seed"
    cat > "$work/$seed/MODULE.bazel" <<EOF
module(name = "rattle_tls_$seed")
bazel_dep(name = "rattle")
EOF
    cat >> MODULE.bazel <<EOF
bazel_dep(name = "rattle_tls_$seed")
local_path_override(module_name = "rattle_tls_$seed", path = "$work/$seed")
EOF
done
echo 'bazel_dep(name = "rattle_tls_crypto")' >> "$work/mlkem/MODULE.bazel"
cat > BUILD.bazel <<'EOF'
load("@rattle//bazel:rules.bzl", "rattle_binary")
rattle_binary(
    name = "kem_demo",
    deps = ["@rattle//library/std", "@rattle_tls_mlkem//:rattle_tls_mlkem"],
    proved = False,  # Runtime interoperability check only.
)
EOF
"$root/build/downloads/bazel" --batch --ignore_all_rc_files --output_base="$work/output" build --jobs=4 //:kem_demo
./bazel-bin/kem_demo
