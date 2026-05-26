#!/usr/bin/env bash
# 02_bandit.sh | SAST Python via Bandit
# Couvre: scan AST récursif, sortie JSON + SARIF + texte lisible.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TAG="bandit"
source "$SCRIPT_DIR/utils/print.sh"

REPORT_DIR="security/reports/bandit"
TARGET="${BANDIT_TARGET:-.}"
EXCLUDE="${BANDIT_EXCLUDE:-./.venv,./venv,./security,./tests,./node_modules,./.git}"

mkdir -p "$REPORT_DIR"

require bandit

section "Bandit SAST scan"
info "target: $TARGET"
info "exclude: $EXCLUDE"
info "reports → $REPORT_DIR"

# 1. Scan JSON | parsable agrégateur
step 1 4 "scan JSON"
bandit -r "$TARGET" -x "$EXCLUDE" \
  -f json -o "$REPORT_DIR/bandit.json" || true

# 2. Scan SARIF | upload GitHub Security tab
step 2 4 "scan SARIF"
bandit -r "$TARGET" -x "$EXCLUDE" \
  -f sarif -o "$REPORT_DIR/bandit.sarif" || true

# 3. Scan TXT | lisible humain
step 3 4 "scan TXT"
bandit -r "$TARGET" -x "$EXCLUDE" \
  -f txt -o "$REPORT_DIR/bandit.txt" || true

# 4. Récap console
step 4 4 "summary"
hr
if [ -f "$REPORT_DIR/bandit.json" ]; then
  python - <<PYEOF
import json, sys
try:
    data = json.load(open("$REPORT_DIR/bandit.json"))
except Exception as e:
    print(f"parse error: {e}"); sys.exit(0)
results = data.get("results", [])
by_sev = {}
for r in results:
    by_sev[r.get("issue_severity", "?")] = by_sev.get(r.get("issue_severity", "?"), 0) + 1
print(f"Total findings: {len(results)}")
for sev in ["HIGH", "MEDIUM", "LOW"]:
    if sev in by_sev:
        print(f"  {sev}: {by_sev[sev]}")
PYEOF
fi
hr

if [ -s "$REPORT_DIR/bandit.json" ] && grep -q '"results": \[\]' "$REPORT_DIR/bandit.json"; then
  ok "aucun finding"
else
  warning "findings détectés → voir $REPORT_DIR/bandit.txt"
fi
ok "reports in $REPORT_DIR/*"
ok "done"
