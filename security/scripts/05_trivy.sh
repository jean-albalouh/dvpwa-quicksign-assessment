#!/usr/bin/env bash
# 05_trivy.sh | scan filesystem via Trivy (CVE deps + secrets + misconfig)
# Couvre: vuln scan, SBOM CycloneDX, rapport HTML.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TAG="trivy"
source "$SCRIPT_DIR/utils/print.sh"

REPORT_DIR="security/reports/trivy"
TEMPLATE_DIR="security/templates"
HTML_TPL="$TEMPLATE_DIR/html.tpl"
TARGET="${TRIVY_TARGET:-.}"

mkdir -p "$REPORT_DIR" "$TEMPLATE_DIR"

require trivy

section "Trivy | filesystem scan"
info "target: $TARGET"
info "reports → $REPORT_DIR"

# 0. Template HTML | download si absent
if [ ! -f "$HTML_TPL" ]; then
  info "download html template..."
  curl -fsSL -o "$HTML_TPL" \
    https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/html.tpl \
    || warning "download template KO — rapport HTML désactivé"
fi

# 1. Scan vuln + secret + misconfig | JSON
step 1 5 "scan JSON (vuln/secret/misconfig)"
trivy fs "$TARGET" \
  --scanners vuln,secret,misconfig \
  --format json \
  --output "$REPORT_DIR/trivy.json" \
  --skip-dirs .venv,venv,node_modules,security/reports || true

# 2. Scan SARIF | upload GitHub Security
step 2 5 "scan SARIF"
trivy fs "$TARGET" \
  --scanners vuln,secret,misconfig \
  --format sarif \
  --output "$REPORT_DIR/trivy.sarif" \
  --skip-dirs .venv,venv,node_modules,security/reports || true

# 3. Rapport HTML via template
step 3 5 "rapport HTML"
if [ -f "$HTML_TPL" ]; then
  trivy fs "$TARGET" \
    --scanners vuln,secret,misconfig \
    --format template --template "@$HTML_TPL" \
    --output "$REPORT_DIR/trivy.html" \
    --skip-dirs .venv,venv,node_modules,security/reports || true
else
  warning "template absent — HTML skip"
fi

# 4. SBOM CycloneDX
step 4 5 "SBOM CycloneDX"
trivy fs "$TARGET" \
  --format cyclonedx \
  --output "$REPORT_DIR/sbom.cdx.json" \
  --skip-dirs .venv,venv,node_modules,security/reports || true

# 5. Récap console
step 5 5 "summary"
hr
if [ -f "$REPORT_DIR/trivy.json" ]; then
  python - <<'PYEOF'
import json
data = json.load(open("security/reports/trivy/trivy.json"))
results = data.get("Results", [])
total_vuln = 0
total_secret = 0
total_misconf = 0
sev_count = {}
for r in results:
    for v in r.get("Vulnerabilities", []) or []:
        total_vuln += 1
        s = v.get("Severity", "UNKNOWN")
        sev_count[s] = sev_count.get(s, 0) + 1
    total_secret += len(r.get("Secrets", []) or [])
    total_misconf += len(r.get("Misconfigurations", []) or [])
print(f"Vulnerabilities: {total_vuln}")
for s in ["CRITICAL","HIGH","MEDIUM","LOW","UNKNOWN"]:
    if s in sev_count:
        print(f"  {s}: {sev_count[s]}")
print(f"Secrets: {total_secret}")
print(f"Misconfigurations: {total_misconf}")
PYEOF
fi
hr
ok "reports in $REPORT_DIR/*"
ok "HTML: $REPORT_DIR/trivy.html"
ok "done"
