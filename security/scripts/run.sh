#!/usr/bin/env bash
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
export REPORT_DIR="security/reports"
mkdir -p "$REPORT_DIR"

SCRIPTS=(
    01_django_check.sh
    02_bandit.sh
    03_gitleaks.sh
    04_pip_audit.sh
    05_trivy.sh
    06_osv_scanner.sh
    07_semgrep.sh
    08_reachability.sh
    09_sbom.sh
)

FAILED=()

for s in "${SCRIPTS[@]}"; do
    echo "==> $s"
    if ! bash "$SCRIPT_DIR/$s"; then
        FAILED+=("$s")
    fi
done

if [ ${#FAILED[@]} -ne 0 ]; then
    echo "Failed: ${FAILED[*]}"
    exit 1
fi

echo "All scans OK. Reports in $REPORT_DIR"
