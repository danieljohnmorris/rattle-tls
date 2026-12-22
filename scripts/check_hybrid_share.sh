#!/usr/bin/env bash
# Exercise unpacked candidate seeds as separate Bazel modules, not monorepo paths.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
rattle=${RATTLE_DIR:-"$root/.rattle/rattle"}
bazel=${BAZEL:-"$root/build/downloads/bazel"}
PYTHONPATH="$root/scripts" python3 -c '
import sys
from pathlib import Path
from prove_crypto import check_pin
check_pin(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
' "$rattle" "$bazel"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
mkdir app
cp -R "$root/examples/hybrid_share/src" app/
cp "$root/scripts/proof_policy.bzl" app/
cat > app/MODULE.bazel <<EOF
bazel_dep(name = "rattle")
local_path_override(module_name = "rattle", path = "$rattle")
EOF
for seed in crypto mlkem; do
    mkdir "$seed"
    tar -C "$root/crates/$seed" --sort=name --mtime=@0 --owner=0 --group=0 -czf "$seed.tar.gz" .
    sha256sum "$seed.tar.gz"
    tar -C "$seed" -xzf "$seed.tar.gz"
    # Mirror the module boundary generated from the installed seed's manifest.
    python3 - "$seed" <<'PY'
import sys
import tomllib
from pathlib import Path

seed = Path(sys.argv[1])
manifest = tomllib.loads((seed / "Seed.toml").read_text())
deps = ["rattle", *manifest["dependencies"]]
(seed / "MODULE.bazel").write_text(
    f'module(name = "{manifest["seed"]["name"]}")\n'
    + "".join(f'bazel_dep(name = "{dep}")\n' for dep in deps)
)
PY
    cat >> app/MODULE.bazel <<EOF
bazel_dep(name = "rattle_tls_$seed")
local_path_override(module_name = "rattle_tls_$seed", path = "$work/$seed")
EOF
done
cd app
cat > BUILD.bazel <<'EOF'
load("@rattle//bazel:rules.bzl", "rattle_binary")
rattle_binary(
    name = "hybrid_share",
    deps = ["@rattle//library/std", "@rattle_tls_mlkem//:rattle_tls_mlkem"],
    proved = False,  # Runtime API check, not a proof or a Maraca policy verdict.
)
EOF
build=("$bazel" --batch --ignore_all_rc_files --output_base="$work/output" build
       --jobs=4 --define=checked=off --color=no --noshow_progress)
"${build[@]}" --aspects=//:proof_policy.bzl%require_full_proof \
    @rattle_tls_mlkem//:rattle_tls_mlkem @rattle_tls_crypto//:rattle_tls_crypto
for seed in crypto mlkem; do
    for step in theorem typing; do
        artifact=(bazel-bin/external/rattle_tls_"$seed"+*/rattle_tls_"$seed"."$step")
        [[ ${#artifact[@]} == 1 && -s ${artifact[0]} ]] || {
            echo "Missing or ambiguous $seed $step output" >&2
            exit 1
        }
        sha256sum "${artifact[0]}"
    done
done
"${build[@]}" //:hybrid_share
./bazel-bin/hybrid_share
