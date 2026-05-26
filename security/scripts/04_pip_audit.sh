#!/usr/bin/env bash
# 04_pip_audit.sh | scan CVE deps Python via pip-audit (DB PyPA + OSV)
# Couvre: audit requirements files + env installé, JSON + texte lisible.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TAG="pip-audit"
source "$SCRIPT_DIR/utils/print.sh"

REPORT_DIR="security/reports/pip_audit"

mkdir -p "$REPORT_DIR"

require pip-audit

section "pip-audit | CVE scan deps Python"
info "DBs: PyPA Advisory + OSV"
info "reports → $REPORT_DIR"

# # 1. Scan requirements.txt (prod)
# step 1 4 "audit requirements.txt"
# pip-audit -r requirements.txt \
#   --format json \
#   --output "$REPORT_DIR/requirements.json" \
#   --progress-spinner off || true

# pip-audit -r requirements.txt \
#   --format columns \
#   --output "$REPORT_DIR/requirements.txt" \
#   --progress-spinner off || true

# 2. Scan requirements.dev.txt (dev)
step 2 4 "audit requirements.dev.txt"
pip-audit -r requirements.dev.txt \
  --format json \
  --output "$REPORT_DIR/requirements_dev.json" \
  --progress-spinner off || true

pip-audit -r requirements.dev.txt \
  --format columns \
  --output "$REPORT_DIR/requirements_dev.txt" \
  --progress-spinner off || true

# 4. Scan env installé (résolution transitive réelle)
step 3 4 "audit env installé (transitive)"
pip-audit \
  --format json \
  --output "$REPORT_DIR/env_installed.json" \
  --progress-spinner off || true

# 4. Rapport HTML agrégé
step 4 4 "rapport HTML"
python "$SCRIPT_DIR/utils/report_html.py" \
  "$REPORT_DIR/requirements.json" \
  "$REPORT_DIR/requirements_dev.json" \
  "$REPORT_DIR/env_installed.json" \
  -o "$REPORT_DIR/report.html" || warning "génération HTML KO"

hr
ok "reports in $REPORT_DIR/*"
ok "HTML: $REPORT_DIR/report.html"
ok "done"
