# Pygoat — Analyse Statique Sécurité

## Outils

### SAST
- `python manage.py check --deploy` — checks Django natifs (DEBUG, SECRET_KEY, SECURE_*)
- `bandit` — scan AST Python
- `semgrep` — règles Django (`p/django`, `p/python`, `p/owasp-top-ten`)

### Secret Scanner
- `gitleaks` — historique git
- `detect-secrets` — baseline pre-commit

### Supply Chain Management
- `trivy` — multi-DB CVE + SBOM
- `pip-audit` — DB PyPA/OSV
- `osv-scanner` — DB osv.dev
- (optionnel) `safety` — 3e source DB

### SAST on SCM
- `pipdeptree` — graphe transitif
- `cyclonedx-py` — SBOM format CycloneDX
- `pip-licenses` — conformité licences
- audit hash-pin `requirements.txt` (`--hash=sha256:`)

### Container / IaC (si Dockerfile présent)
- `hadolint` — lint Dockerfile
- `checkov` — misconfig IaC
- `trivy image` — CVE image

## Méthode d'exécution

### Phase 1 — Manuel (démo entretien)
Run chaque outil, capture JSON + SARIF, table findings, SBOM, fix démo 1-2 cas.

### Phase 2 — CI/CD (posture continue)
GitHub Actions, fail build sur HIGH+, upload SARIF → onglet Security.

### Stratification

| Étape | Outils | Raison |
|-------|--------|--------|
| pre-commit | detect-secrets, bandit | feedback dev <5s |
| PR (CI) | SAST + secrets + deps complets | bloque merge |
| nightly | rescan deps, diff SBOM | nouveaux CVE quotidiens |
| release | publish SBOM, sign artifacts | provenance supply chain |

## Livrables
- Table findings (outil / sévérité / CVE / fichier:ligne / reachable)
- SBOM CycloneDX JSON
- Rapport corrélation deps × code (reachability)
- Workflow CI/CD `.github/workflows/security.yml`


Ordre recommandé (rapide → profond):

python manage.py check --deploy — 30 sec, gains immédiats. Premier finding pour ton rapport.
Bandit — bandit -r . -f json -o bandit.json. Quick wins Django (SQL injection, mark_safe, etc.).
Gitleaks — gitleaks detect --source . -v. Historique entier. Secrets exposés = bullet point fort.
pip-audit — pip-audit -r requirements.txt -f json. Première liste CVE deps.
Trivy — trivy fs --format cyclonedx -o sbom.json . + trivy fs --scanners vuln,secret,misconfig .. SBOM livrable.
OSV-Scanner — osv-scanner --lockfile=requirements.txt. Croise avec pip-audit, montre delta DB.
Semgrep — semgrep --config p/django --config p/python --config p/owasp-top-ten. Plus lent mais plus profond.
Reachability — pour chaque CVE deps, grep fonction vulnérable dans code app. Sépare bruit vs exploitable.
CycloneDX-py + pip-licenses + pipdeptree — finition SBOM + licences + graphe.
CI/CD workflow — package le tout dans .github/workflows/security.yml.