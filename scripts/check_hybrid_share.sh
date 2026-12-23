#!/usr/bin/env bash
# Exercise unpacked candidate seeds as separate Bazel modules, not monorepo paths.
set -euo pipefail
unset CDPATH
root=$(cd "$(dirname "$0")/.." && pwd)
rattle=$(realpath "${RATTLE_DIR:-"$root/.rattle/rattle"}")
bazel=$(realpath "${BAZEL:-"$root/build/downloads/bazel"}")
PYTHONPATH="$root/scripts" python3 -c '
import sys
from pathlib import Path
from prove_crypto import check_pin
check_pin(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
' "$rattle" "$bazel"
tmp=$(realpath "${TMPDIR:-/tmp}")
work=$(mktemp -d -p "$tmp")
cleanup() {
    # Bazel seals tree artifacts, including the theorem and typing caches.
    # Only change directories we own; never follow external repository links.
    find -P "$work" -type d ! -perm -u+w -exec chmod u+w {} +
    rm -rf "$work"
}
trap cleanup EXIT
export TMPDIR="$work"
cd "$work"
mkdir app
cp -R "$root/examples/hybrid_share/src" app/
cp "$root/scripts/proof_policy.bzl" app/
python3 - "$rattle" > app/MODULE.bazel <<'PY'
import json
import sys

print('bazel_dep(name = "rattle")')
print(f'local_path_override(module_name = "rattle", path = {json.dumps(sys.argv[1])})')
PY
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
local_path_override(module_name = "rattle_tls_$seed", path = "../$seed")
EOF
done

# The library proof alone would not notice a removed postcondition. Audit an
# actual caller of the unpacked seed with the published crypto dependency.
(
    export HOME="$work/home" MARACA_RATTLE_DIR="$rattle"
    unset MARACA_HOME MARACA_TOKEN
    mkdir "$HOME"
    curl -fsSL --retry 3 https://github.com/apenugon/maraca/releases/download/v0.1.3/maraca-x86_64-linux -o maraca
    echo 'bb183c424e71abe965bb3f9aec5c9445ce75634806489e6baaf16ed70a379e91  maraca' | sha256sum -c -
    chmod +x maraca
    # Audit the seed's own calls separately. Keep the application and Bazel
    # manifests unchanged, including the published dependency requirement.
    cp -R mlkem provider
    (
        cd provider
        sed -i 's|^rattle_tls_crypto = .*|rattle_tls_crypto = { path = "../crypto" }|' Seed.toml
        grep -Fx 'rattle_tls_crypto = { path = "../crypto" }' Seed.toml
        ../maraca lock
        ../maraca audit --frozen --json > audit.json || { cat audit.json; exit 1; }
        PYTHONPATH="$root/scripts" python3 - <<'PY'
import json
from pathlib import Path
from test_seed import check_provider

check_provider(json.loads(Path("audit.json").read_text())["policy_audit"], Path("../crypto"))
print("Maraca used_functional: four verified X25519 provider calls")
PY
    )
    ./maraca new consumer
    cd consumer
    cp ../app/src/main.rt src/
    echo 'rattle_tls_mlkem = { path = "../mlkem" }' >> maraca.toml
    ../maraca lock
    ../maraca audit --frozen --json > audit.json || { cat audit.json; exit 1; }
    python3 - <<'PY'
import json
from pathlib import Path

audit = json.loads(Path("audit.json").read_text())["policy_audit"]
kem, = (dep for dep in audit["dependencies"] if dep["name"] == "rattle_tls_mlkem")
called = {call["fn_name"] for call in kem["called_fns"] if call["functionally_verified"]}
expected = {"x25519mlkem768_client_keygen", "x25519mlkem768_server_encaps", "x25519mlkem768_client_decaps"}
if audit["policy_level"] != "used_functional" or not audit["passed"] or audit["violations"] or called != expected:
    raise SystemExit(f"Expected used_functional coverage of all three hybrid functions: {audit}")
print("Maraca used_functional:", *sorted(called))
PY
)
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
