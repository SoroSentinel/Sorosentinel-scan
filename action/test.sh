#!/usr/bin/env bash
# Tests for the composite action in action/. No network: the release download
# is exercised against a file:// mirror, and `gh` is replaced on PATH.
#
# Covers the required empty and error states:
#   happy path -> SARIF                     (T2)
#   no WASM matched -> fail with a hint     (T3)
#   checksum mismatch -> fail               (T4)
#   attestation failure -> fail             (T5)
#   oversized WASM -> unanalyzable SARIF    (T6)
#   scan error + hostile facts -> SARIF     (T7)
#   rejected inputs (tag/path injection)    (T8)
# Plus: bash syntax, node syntax, action.yml parses, every `uses:` pinned.
#
# Usage: bash action/test.sh   (or `make action-test`)
set -euo pipefail

ACTION_DIR="$(cd "$(dirname "$0")" && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/scan-action-test.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

PASS=0
ok() { PASS=$((PASS + 1)); printf 'ok %02d - %s\n' "$PASS" "$*"; }
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }

# ---------------------------------------------------------------- fixtures
mkdir -p "$TMP/bin" "$TMP/runner"
FAKE_SCAN="$TMP/bin/scan"
cat > "$FAKE_SCAN" <<'FAKE'
#!/usr/bin/env bash
set -euo pipefail
file=""
skip=0
for arg in "$@"; do
  if [ "$skip" = 1 ]; then skip=0; continue; fi
  case "$arg" in
    --known-bad-hashes) skip=1 ;;
    *) file="$arg" ;;
  esac
done
[ -n "$file" ] || { echo '{"error":"unreadable_input"}' >&2; exit 1; }
sha="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
case "${FAKE_SCAN_MODE:-ok}" in
  ok)
    printf '%s' "{\"wasm_sha256\":\"$sha\",\"ruleset_version\":\"2026.10.3\",\"indicators\":[{\"code\":\"S-UPGRADEABLE\",\"informational\":true},{\"code\":\"S-OLD-SDK\",\"informational\":true,\"facts\":{\"claimed_protocol_version\":\"20\",\"claimed_pre_release\":\"0\"}}],\"not_checked\":[\"NC-RUNTIME-BEHAVIOR\",\"NC-SOURCE-CODE\"],\"claimed_meta\":{\"spec_present\":false}}"
    ;;
  error)
    printf '%s\n' '{"error":"invalid_wasm"}' >&2
    exit 1
    ;;
  hostile)
    # Facts from a module's own spec section: a bidi override and a bell. The
    # JSON escapes are literal here, so node decodes them into real characters.
    printf '%s' "{\"wasm_sha256\":\"$sha\",\"ruleset_version\":\"2026.10.3\",\"indicators\":[{\"code\":\"S-SEP41-DEVIATION\",\"informational\":false,\"facts\":{\"deviating_functions\":\"a\\u202eb\\u0007c\"}}],\"not_checked\":[\"NC-RUNTIME-BEHAVIOR\"],\"claimed_meta\":{}}"
    ;;
  *)
    printf '%s\n' '{"error":"scan_failed"}' >&2
    exit 1
    ;;
esac
FAKE
chmod +x "$FAKE_SCAN"

FAKE_GH="$TMP/bin/gh"
cat > "$FAKE_GH" <<'FAKE'
#!/usr/bin/env bash
printf 'fake gh: provenance lookup refused\n' >&2
exit 1
FAKE
chmod +x "$FAKE_GH"

# One release mirror per test: <dir>/<asset> and <dir>/SHA256SUMS.
make_mirror() { # <dir> <version> <target> <digest-mode(real|wrong)>
  local dir="$1" version="$2" target="$3" digest="$4"
  local asset="sorosentinel-scan_${version}_${target}.tar.gz"
  local inner="sorosentinel-scan_${version}_${target}"
  mkdir -p "$dir/build/$inner"
  cp "$FAKE_SCAN" "$dir/build/$inner/sorosentinel-scan"
  chmod +x "$dir/build/$inner/sorosentinel-scan"
  tar -czf "$dir/$asset" -C "$dir/build" "$inner"
  if [ "$digest" = "real" ]; then
    printf '%s  %s\n' "$(shasum -a 256 "$dir/$asset" | cut -d' ' -f1)" "$asset" > "$dir/SHA256SUMS"
  else
    printf '%064d  %s\n' 0 "$asset" > "$dir/SHA256SUMS"
  fi
}

# run_action <workspace> <sarif> <patterns> <version> <target> <mode> [base-url]
run_action() {
  local ws="$1" sarif="$2" patterns="$3" version="$4" target="$5" mode="$6" base="${7:-}"
  env -i \
    PATH="$TMP/bin:$PATH" \
    HOME="${HOME:-/tmp}" TMPDIR="${TMPDIR:-/tmp}" \
    GITHUB_WORKSPACE="$ws" RUNNER_TEMP="$TMP/runner" GITHUB_OUTPUT="$TMP/outputs.txt" \
    GH_TOKEN="test-token" \
    INPUT_VERSION="$version" INPUT_PATHS="$patterns" INPUT_SARIF_FILE="$sarif" \
    INPUT_TARGET="$target" INPUT_KNOWN_BAD_HASHES="" \
    INPUT_SCAN_REPOSITORY="SoroSentinel/Sorosentinel-scan" \
    SOROSENTINEL_SCAN_BIN="${TEST_SCAN_BIN:-}" \
    SOROSENTINEL_RELEASE_BASE_URL="$base" \
    FAKE_SCAN_MODE="$mode" \
    bash "$ACTION_DIR/run.sh"
}

new_workspace() { # <name>
  local ws="$TMP/ws-$1"
  mkdir -p "$ws"
  printf '%s' "$ws"
}

# ------------------------------------------------------- structural checks
for script in "$ACTION_DIR/run.sh" "$ACTION_DIR/test.sh"; do
  bash -n "$script" || fail "bash -n: $script"
done
ok "bash -n action/run.sh action/test.sh"

for module in "$ACTION_DIR/glob.mjs" "$ACTION_DIR/sarif.mjs"; do
  node --check "$module" || fail "node --check: $module"
done
ok "node --check action/*.mjs"

if command -v python3 >/dev/null 2>&1 && python3 -c 'import yaml' >/dev/null 2>&1; then
  python3 - "$ACTION_DIR/action.yml" <<'PY' || fail "action.yml failed Python/PyYAML validation"
import re, sys, yaml
path = sys.argv[1]
text = open(path, encoding="utf-8").read()
doc = yaml.safe_load(text)
assert doc["runs"]["using"] == "composite", "runs.using must be composite"
assert set(doc["inputs"]) >= {"version", "paths", "sarif-file", "upload-sarif"}, "missing inputs"
for step in doc["runs"]["steps"]:
    if "uses" not in step:
        continue
    ref = step["uses"]
    assert "@" in ref, f"unpinned action: {ref}"
    sha = ref.rsplit("@", 1)[1]
    assert re.fullmatch(r"[0-9a-f]{40}", sha), f"not a full commit SHA: {ref}"
    line = next(l for l in text.splitlines() if ref in l)
    assert re.search(r"# v[0-9]", line), f"pin comment missing: {ref}"
for step in doc["runs"]["steps"]:
    if "uses" in step:
        continue
    assert "shell" in step and "run" in step, "run step without a shell"
    assert not re.search(r"\$\{\{\s*inputs", step["run"]), "run must pass inputs via env:, not interpolate them"
PY
  ok "action.yml parses with PyYAML; every uses: pinned by SHA with a tag comment"
  ok "action.yml run steps pass inputs via env:, never interpolate expressions"
elif command -v ruby >/dev/null 2>&1; then
  ruby -ryaml -e '
    doc = YAML.load_file(ARGV[0])
    raise "runs.using" unless doc["runs"]["using"] == "composite"
    doc["runs"]["steps"].each do |step|
      next unless step["uses"]
      sha = step["uses"].split("@").last.to_s
      raise "unpinned action: #{step["uses"]}" unless sha =~ /\A[0-9a-f]{40}\z/
    end
    doc["runs"]["steps"].each do |step|
      next unless step["run"]
      raise "run interpolates inputs: #{step["run"]}" if step["run"] =~ /\$\{\{\s*inputs/
    end
  ' "$ACTION_DIR/action.yml" || fail "action.yml failed Ruby/YAML validation"
  ok "action.yml parses with Ruby YAML; every uses: pinned by SHA"
  ok "action.yml run steps pass inputs via env:, never interpolate expressions"
else
  fail "no YAML parser available (install python3+PyYAML or ruby) to validate action.yml"
fi

# --------------------------------------------------------------- T2 happy
WS="$(new_workspace happy)"
mkdir -p "$WS/target/wasm32v1-none/release" "$WS/target/wasm32-unknown-unknown/release"
printf 'module one' > "$WS/target/wasm32v1-none/release/token.wasm"
printf 'module two' > "$WS/target/wasm32-unknown-unknown/release/reward.wasm"
printf 'not matched' > "$WS/target/wasm32v1-none/release/nested.wasm.txt"
TEST_SCAN_BIN="$FAKE_SCAN" run_action "$WS" "out.sarif" "" "v0.1.0" "" "ok" > "$TMP/t2.out" 2> "$TMP/t2.err" \
  || fail "T2 happy path exited non-zero: $(cat "$TMP/t2.err")"
[ -f "$WS/out.sarif" ] || fail "T2 wrote no SARIF"
grep -Fq "files-scanned=2" "$TMP/outputs.txt" || fail "T2 outputs lack files-scanned=2"
grep -Fq "unanalyzable=0" "$TMP/outputs.txt" || fail "T2 outputs lack unanalyzable=0"

cat > "$TMP/check.mjs" <<'JS'
import fs from 'node:fs';
const [mode, file] = process.argv.slice(2);
const log = JSON.parse(fs.readFileSync(file, 'utf8'));
const run = log.runs[0];
const results = run.results;
const texts = results.map((r) => r.message.text);
const blocked = /(\bsafe\b|scam|scammer|fraud|fraudulent|\bfake\b|stolen|theft|thief|hack|hacker|criminal|illegal|malicious|rug ?pull|ponzi|designed to|tries to)/i;
const forbid = (cond, message) => { if (!cond) { console.error(`check ${mode}: ${message}`); process.exit(1); } };

forbid(log.version === '2.1.0', 'version');
forbid(String(log.$schema).includes('errata01'), '$schema');
forbid(run.tool.driver.name === 'sorosentinel-scan', 'driver.name');
forbid(results.length > 0, 'results');
forbid(results.every((r) => r.level === 'none'), 'every level must be none');
forbid(results.every((r) => r.kind === 'informational' || r.kind === 'review'), 'kind values');
forbid(results.every((r) => typeof r.message.text === 'string' && r.message.text.length > 0), 'message text');
forbid(texts.every((t) => !blocked.test(t)), 'blocked term in a message');
forbid(texts.every((t) => !/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/.test(t)), 'control or bidi character in a message');
forbid(run.artifacts.every((a) => !a.location.uri.startsWith('/') && !a.location.uri.includes('../')), 'artifact uri');
const ids = run.tool.driver.rules.map((r) => r.id);
forbid(new Set(ids).size === ids.length, 'duplicate rule ids');
forbid(ids.join() === [...ids].sort().join(), 'rules not sorted');
forbid(run.tool.driver.rules.every((r) => Object.keys(r).length === 1), 'rule carries more than its id');

if (mode === 'happy') {
  forbid(results.length === 8, `expected 8 results, got ${results.length}`);
  forbid(run.artifacts.length === 2, `expected 2 artifacts, got ${run.artifacts.length}`);
  forbid(ids.includes('S-UPGRADEABLE') && ids.includes('NC-SOURCE-CODE'), 'rules');
  forbid(run.tool.driver.version === '2026.10.3', 'driver.version');
  const up = results.find((r) => r.ruleId === 'S-UPGRADEABLE');
  const nc = results.find((r) => r.ruleId === 'NC-SOURCE-CODE');
  forbid(up && up.kind === 'informational', 'informational kind');
  forbid(nc && nc.kind === 'review', 'not_checked kind');
  forbid(results.some((r) => r.message.text === 'S-OLD-SDK claimed_pre_release=0 claimed_protocol_version=20'), 'facts in message');
  forbid(run.artifacts.every((a) => /^[0-9a-f]{64}$/.test(a.hashes['sha-256']) && a.roles[0] === 'analysisTarget'), 'artifact hash and role');
}
if (mode === 'oversized') {
  const r = results.find((x) => x.ruleId === 'SCAN-UNANALYZABLE');
  forbid(r !== undefined, 'SCAN-UNANALYZABLE result');
  forbid(r && r.message.text === 'unanalyzable error=too_large size_bytes=1048577 cap_bytes=1048576', `oversized message: ${r && r.message.text}`);
  forbid(run.artifacts.every((a) => a.hashes === undefined), 'errored artifact must carry no hash');
}
if (mode === 'error') {
  forbid(results[0] && results[0].message.text === 'unanalyzable error=invalid_wasm', 'error message');
}
if (mode === 'hostile') {
  forbid(results[0].message.text.startsWith('S-SEP41-DEVIATION deviating_functions=a b c'), `sanitized facts: ${results[0].message.text}`);
}
JS

node "$TMP/check.mjs" happy "$WS/out.sarif" || fail "T2 SARIF assertions"
ok "T2 happy path: one SARIF run, 2 artifacts, 8 results, informational/review kinds, level none, no blocked terms"

# ------------------------------------------------------------ T3 no WASM
WS="$(new_workspace nowasm)"
TEST_SCAN_BIN="$FAKE_SCAN" run_action "$WS" "out.sarif" "target/wasm32*/release/*.wasm" "v0.1.0" "" "ok" \
  > "$TMP/t3.out" 2> "$TMP/t3.err" && fail "T3 no-WASM run must fail"
grep -Fq "no WASM files matched" "$TMP/t3.err" || fail "T3 lacks the no-match explanation"
grep -Fq "target/wasm32*/release/*.wasm" "$TMP/t3.err" || fail "T3 lacks the path hint with the pattern"
grep -Fq "hint:" "$TMP/t3.err" || fail "T3 lacks a hint"
[ ! -f "$WS/out.sarif" ] || fail "T3 wrote a SARIF log for zero modules"
ok "T3 no WASM matched: fails with the pattern and a build hint, no SARIF"

# ----------------------------------------------------- T4 checksum mismatch
MIRROR="$TMP/mirror-wrong"
make_mirror "$MIRROR" "v0.1.0" "x86_64-unknown-linux-gnu" "wrong"
WS="$(new_workspace checksum)"
mkdir -p "$WS/target/wasm32v1-none/release"
printf 'module' > "$WS/target/wasm32v1-none/release/a.wasm"
run_action "$WS" "out.sarif" "" "v0.1.0" "x86_64-unknown-linux-gnu" "ok" "file://$MIRROR" \
  > "$TMP/t4.out" 2> "$TMP/t4.err" && fail "T4 checksum mismatch must fail"
grep -Fq "checksum mismatch" "$TMP/t4.err" || fail "T4 lacks the checksum failure: $(cat "$TMP/t4.err")"
[ ! -f "$WS/out.sarif" ] || fail "T4 scanned despite a bad checksum"
ok "T4 checksum mismatch: fails before scanning, no SARIF"

# ------------------------------------------------ T5 attestation mismatch
MIRROR="$TMP/mirror-good"
make_mirror "$MIRROR" "v0.1.0" "x86_64-unknown-linux-gnu" "real"
WS="$(new_workspace attestation)"
mkdir -p "$WS/target/wasm32v1-none/release"
printf 'module' > "$WS/target/wasm32v1-none/release/a.wasm"
run_action "$WS" "out.sarif" "" "v0.1.0" "x86_64-unknown-linux-gnu" "ok" "file://$MIRROR" \
  > "$TMP/t5.out" 2> "$TMP/t5.err" && fail "T5 attestation failure must fail"
grep -Fq "attestation verification failed" "$TMP/t5.err" || fail "T5 lacks the attestation failure: $(cat "$TMP/t5.err")"
[ ! -f "$WS/out.sarif" ] || fail "T5 scanned despite a failed attestation"
ok "T5 attestation failure: fails after the checksum passes, no SARIF"

# ------------------------------------------------------- T6 oversized WASM
WS="$(new_workspace oversized)"
mkdir -p "$WS/target/wasm32v1-none/release"
node -e 'require("node:fs").writeFileSync(process.argv[1], Buffer.alloc(1048577))' \
  "$WS/target/wasm32v1-none/release/huge.wasm"
TEST_SCAN_BIN="$FAKE_SCAN" run_action "$WS" "out.sarif" "" "v0.1.0" "" "ok" \
  > "$TMP/t6.out" 2> "$TMP/t6.err" || fail "T6 oversized run must not fail the step: $(cat "$TMP/t6.err")"
grep -Fq "unanalyzable=1" "$TMP/outputs.txt" || fail "T6 outputs lack unanalyzable=1"
node "$TMP/check.mjs" oversized "$WS/out.sarif" || fail "T6 SARIF assertions"
ok "T6 oversized WASM: unanalyzable SARIF result (too_large, cap_bytes=1048576), step succeeds"

# --------------------------------------------- T7 scan error + hostile facts
WS="$(new_workspace scanerror)"
mkdir -p "$WS/target/wasm32v1-none/release"
printf 'module' > "$WS/target/wasm32v1-none/release/a.wasm"
TEST_SCAN_BIN="$FAKE_SCAN" run_action "$WS" "out.sarif" "" "v0.1.0" "" "error" \
  > "$TMP/t7.out" 2> "$TMP/t7.err" || fail "T7 scan error must be reported, not raised"
node "$TMP/check.mjs" error "$WS/out.sarif" || fail "T7 SARIF assertions"
ok "T7 scan error: invalid_wasm becomes an unanalyzable SARIF result"

WS="$(new_workspace hostile)"
mkdir -p "$WS/target/wasm32v1-none/release"
printf 'module' > "$WS/target/wasm32v1-none/release/a.wasm"
TEST_SCAN_BIN="$FAKE_SCAN" run_action "$WS" "out.sarif" "" "v0.1.0" "" "hostile" \
  > "$TMP/t7b.out" 2> "$TMP/t7b.err" || fail "T7 hostile-facts run must not fail"
node "$TMP/check.mjs" hostile "$WS/out.sarif" || fail "T7 hostile-facts assertions"
ok "T7 hostile facts: bidi and control characters stripped from the SARIF message"

# ------------------------------------------------------- T8 input rejection
WS="$(new_workspace inputs)"
TEST_SCAN_BIN="$FAKE_SCAN" run_action "$WS" "out.sarif" "" "v0.1.0/../../evil" "" "ok" \
  > "$TMP/t8.out" 2> "$TMP/t8.err" && fail "T8 must reject a tag containing a path"
grep -Fq "version must be a release tag" "$TMP/t8.err" || fail "T8 lacks the version rejection"
TEST_SCAN_BIN="$FAKE_SCAN" run_action "$WS" "../escape.sarif" "" "v0.1.0" "" "ok" \
  > "$TMP/t8b.out" 2> "$TMP/t8b.err" && fail "T8 must reject a sarif-file outside the workspace"
grep -Fq "sarif-file" "$TMP/t8b.err" || fail "T8 lacks the sarif-file rejection"
ok "T8 input rejection: tag with path segments and a ../ sarif-file are refused"

printf '\nall %d action checks passed\n' "$PASS"
