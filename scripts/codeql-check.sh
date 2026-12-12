#!/usr/bin/env bash
# codeql-check.sh - Local CodeQL pre-push gate for 3rd Party Tracer
#
# Installs (once, checksum-verified) the CodeQL CLI + JavaScript query pack,
# builds a fresh JavaScript database over the repo, runs the
# security-and-quality suite, and summarizes findings split into:
#   - LIVE files   : everything tracked by git (what GitHub's CodeQL sees)
#   - IGNORED paths: untracked/ignored archives (old-code/, old/, mdfiles/, ...)
#
# Default behavior is a GATE: exit 1 when any finding touches a live file,
# so "run it before pushing" is one command. Use --no-gate for a report.
#
# Usage:
#   scripts/codeql-check.sh              # gate mode (default)
#   scripts/codeql-check.sh --no-gate    # report only, always exit 0
#   scripts/codeql-check.sh --help
#
# Environment overrides:
#   CODEQL_VERSION   CLI version to install (default: 2.27.6)
#   CODEQL_HOME      CLI install dir (default: ~/.codeql-cli)
#   CODEQL_WORK      Working dir for DB + SARIF (default: $TMPDIR/3ptracer-codeql)
#   CODEQL_RAM       Analyzer RAM in MB (default: 6000 - CodeQL OOMs at 2048)
#   CODEQL_THREADS   Analyzer threads (default: 4)
#
# Requirements: curl, unzip, sha256sum, python3, git (for the live-file set).
set -euo pipefail

GATE=1
for arg in "$@"; do
    case "$arg" in
        --no-gate) GATE=0 ;;
        -h|--help)
            sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *)
            echo "Unknown argument: $arg (try --help)" >&2
            exit 64
            ;;
    esac
done

CODEQL_VERSION="${CODEQL_VERSION:-2.27.6}"
CODEQL_HOME="${CODEQL_HOME:-$HOME/.codeql-cli}"
CODEQL_WORK="${CODEQL_WORK:-${TMPDIR:-/tmp}/3ptracer-codeql}"
CODEQL_RAM="${CODEQL_RAM:-6000}"
CODEQL_THREADS="${CODEQL_THREADS:-4}"
# The suite runs the security queries GitHub's default Code Scanning setup
# uses PLUS the Code Quality queries - the superset of both repo workflows.
QUERY_SUITE="codeql/javascript-queries:codeql-suites/javascript-security-and-quality.qls"

REPO_ROOT="$(cd "$(dirname "$0")" && git rev-parse --show-toplevel 2>/dev/null)" \
    || REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CODEQL_BIN="$CODEQL_HOME/codeql/codeql"

log() { printf '\n[codeql-check] %s\n' "$*"; }
die() { printf '[codeql-check] ERROR: %s\n' "$*" >&2; exit 1; }

for tool in curl unzip sha256sum python3; do
    command -v "$tool" >/dev/null 2>&1 || die "'$tool' is required but not installed."
done

# ---------------------------------------------
# 1. CLI install (idempotent, checksum-verified)
# ---------------------------------------------
case "$(uname -m)" in
    x86_64)  ASSET="codeql-linux64.zip" ;;
    aarch64|arm64) ASSET="codeql-linux-arm64.zip" ;;
    *) die "Unsupported architecture: $(uname -m) (no prebuilt CodeQL CLI)" ;;
esac

if [[ ! -x "$CODEQL_BIN" ]]; then
    log "Installing CodeQL CLI $CODEQL_VERSION ($ASSET) into $CODEQL_HOME ..."
    mkdir -p "$CODEQL_HOME"
    BASE_URL="https://github.com/github/codeql-cli-binaries/releases/download/v${CODEQL_VERSION}"
    ZIP="$CODEQL_WORK/$ASSET"
    mkdir -p "$CODEQL_WORK"
    curl -fsSL -o "$ZIP" "$BASE_URL/$ASSET"
    curl -fsSL -o "$ZIP.checksum.txt" "$BASE_URL/$ASSET.checksum.txt"
    (cd "$CODEQL_WORK" && sha256sum -c "$ASSET.checksum.txt") \
        || die "Checksum verification failed for $ASSET - refusing to install."
    unzip -qo "$ZIP" -d "$CODEQL_HOME"
else
    log "CodeQL CLI already installed: $CODEQL_BIN"
fi
CODEQL_BIN="$CODEQL_HOME/codeql/codeql"

# ---------------------------------------------
# 2. JavaScript query pack (idempotent)
# ---------------------------------------------
if ! "$CODEQL_BIN" resolve queries "$QUERY_SUITE" >/dev/null 2>&1; then
    log "Downloading JavaScript query pack ..."
    "$CODEQL_BIN" pack download codeql/javascript-queries
fi

# ---------------------------------------------
# 3. Fresh database + analysis
# ---------------------------------------------
DB="$CODEQL_WORK/db"
SARIF="$CODEQL_WORK/codeql-results.sarif"
mkdir -p "$CODEQL_WORK"

log "Building JavaScript database (this takes a couple of minutes) ..."
"$CODEQL_BIN" database create "$DB" \
    --language=javascript \
    --source-root="$REPO_ROOT" \
    --overwrite \
    --ram=2048 >/dev/null

log "Running $QUERY_SUITE ..."
"$CODEQL_BIN" database analyze "$DB" "$QUERY_SUITE" \
    --format=sarif-latest \
    --output="$SARIF" \
    --ram="$CODEQL_RAM" \
    --threads="$CODEQL_THREADS" >/dev/null

# ---------------------------------------------
# 4. Summarize: live (git-tracked) vs ignored paths
# ---------------------------------------------
log "Summarizing $SARIF"

# Live set = git-tracked JS/HTML sources (exactly what GitHub's CodeQL sees,
# since ignored archives like old-code/ are never pushed). Fallback for
# non-git checkouts: everything except the known archive prefixes.
LIVE_LIST="$CODEQL_WORK/live-files.txt"
if git -C "$REPO_ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    git -C "$REPO_ROOT" ls-files '*.js' '*.mjs' '*.cjs' '*.html' > "$LIVE_LIST"
else
    printf '%s\n' '' > "$LIVE_LIST"
    while IFS= read -r f; do
        printf '%s\n' "${f#"$REPO_ROOT"/}" >> "$LIVE_LIST"
    done < <(find "$REPO_ROOT" \( -name '*.js' -o -name '*.mjs' -o -name '*.cjs' -o -name '*.html' \) \
        -not -path '*/old-code/*' -not -path '*/old/*' -not -path '*/mdfiles/*' \
        -not -path '*/sample/*' -not -path '*/node_modules/*' 2>/dev/null)
fi

SUMMARY="$(python3 - "$SARIF" "$LIVE_LIST" <<'PYEOF'
import json, sys, collections

sarif_path, live_list_path = sys.argv[1], sys.argv[2]
with open(live_list_path) as fh:
    live = {line.strip() for line in fh if line.strip()}

findings = []
for run in json.load(open(sarif_path))['runs']:
    for res in run.get('results', []):
        loc = res['locations'][0]['physicalLocation']
        findings.append((res['ruleId'],
                         loc['artifactLocation']['uri'],
                         loc.get('region', {}).get('startLine', 0)))

live_hits = [f for f in findings if f[1] in live]
ignored_hits = [f for f in findings if f[1] not in live]

print(f"TOTAL findings: {len(findings)}")
print(f"LIVE (git-tracked, gate applies): {len(live_hits)}")
print(f"IGNORED (untracked archives):     {len(ignored_hits)}")
if live_hits:
    print("\n-- LIVE findings (fix before pushing) --")
    by_file = collections.defaultdict(list)
    for rule, f, line in live_hits:
        by_file[f].append((line, rule))
    for f in sorted(by_file):
        for line, rule in sorted(by_file[f]):
            print(f"  {f}:{line}  {rule}")
if ignored_hits:
    print("\n-- IGNORED paths (accepted as-is) --")
    for f, n in sorted(collections.Counter(f for _, f, _ in ignored_hits).items(),
                       key=lambda kv: -kv[1]):
        print(f"  {n:3}  {f}")
print(f"\nLIVE_FINDINGS={len(live_hits)}")
PYEOF
)"

printf '%s\n' "$SUMMARY"
LIVE_COUNT="$(sed -n 's/^LIVE_FINDINGS=//p' <<<"$SUMMARY")"
LIVE_COUNT="${LIVE_COUNT:-0}"

echo
echo "SARIF report: $SARIF"
if [[ "$GATE" -eq 1 ]]; then
    if [[ "$LIVE_COUNT" -gt 0 ]]; then
        echo "GATE: FAIL - $LIVE_COUNT finding(s) in git-tracked files. Fix before pushing."
        exit 1
    fi
    echo "GATE: PASS - no CodeQL findings in git-tracked files."
else
    echo "GATE: disabled (--no-gate) - report only."
fi
