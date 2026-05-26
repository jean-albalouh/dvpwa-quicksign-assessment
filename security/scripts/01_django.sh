#!/usr/bin/env bash
# 01_django.sh | checks sécurité builtin Django (zero dep externe)
# Couvre: system checks, deploy checks, migrations, settings audit.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TAG="django"
source "$SCRIPT_DIR/utils/print.sh"

REPORT_DIR="security/reports/django"

DJANGO_SETTINGS_MODULE="${DJANGO_SETTINGS_MODULE:-pygoat.settings}"
PY="${PYTHON:-python}"

export DJANGO_SETTINGS_MODULE

mkdir -p "$REPORT_DIR"

section "Django builtin security checks"
info "DJANGO_SETTINGS_MODULE=$DJANGO_SETTINGS_MODULE"
info "reports → $REPORT_DIR"

# 1. System check framework | all tags, full verbosity
step 1 6 "system check (all tags)"
$PY manage.py check --verbosity 2 \
  > "$REPORT_DIR/check_all.log" 2>&1 || true

# 2. Deploy checks | production readiness
step 2 6 "deploy check"
$PY manage.py check --deploy --verbosity 2 --fail-level WARNING \
  > "$REPORT_DIR/check_deploy.log" 2>&1 || true

# 3. Security tag isolé (lisibilité rapport)
step 3 6 "security tag"
$PY manage.py check --tag security --deploy --verbosity 2 \
  > "$REPORT_DIR/check_security_tag.log" 2>&1 || true

# 4. Migrations | drift et migrations non appliquées
step 4 6 "migrations drift + status"
$PY manage.py makemigrations --dry-run --check --verbosity 2 \
  > "$REPORT_DIR/migrations_drift.log" 2>&1 || true
$PY manage.py showmigrations --plan \
  > "$REPORT_DIR/migrations_plan.log" 2>&1 || true

# 5. Diffsettings | settings overridés vs défauts Django
step 5 6 "diffsettings"
$PY manage.py diffsettings --output hash \
  > "$REPORT_DIR/diffsettings.log" 2>&1 || true

# 6. Récap console
step 6 6 "summary"
hr
if grep -qE "^(WARNING|ERROR|CRITICAL)" "$REPORT_DIR/check_deploy.log" 2>/dev/null; then
  grep -E "^(WARNING|ERROR|CRITICAL)" "$REPORT_DIR/check_deploy.log" | head -50
  warning "findings détectés dans check_deploy.log"
else
  ok "aucun WARNING/ERROR dans check_deploy.log"
fi
hr
ok "reports in $REPORT_DIR/*"
ok "done"
