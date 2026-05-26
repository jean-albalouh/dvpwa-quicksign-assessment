#!/usr/bin/env python3
"""
report_html.py | génère rapport HTML depuis JSON pip-audit.

Usage:
  python report_html.py <input.json> [<input2.json> ...] -o <output.html>
  python report_html.py security/reports/pip_audit/*.json -o report.html

Sortie: HTML autonome (CSS inline, aucune dep externe).
"""
import argparse
import glob
import html
import json
import os
import sys
from datetime import datetime


CSS = """
* { box-sizing: border-box; }
body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
       margin: 0; padding: 2em; background: #f5f5f5; color: #222; }
h1 { color: #1a1a1a; margin-top: 0; }
h2 { color: #444; border-bottom: 2px solid #ddd; padding-bottom: 0.3em; margin-top: 2em; }
.meta { color: #666; font-size: 0.9em; margin-bottom: 1em; }
.summary { display: flex; gap: 1em; flex-wrap: wrap; margin: 1em 0 2em; }
.card { background: #fff; padding: 1em 1.5em; border-radius: 6px;
        box-shadow: 0 1px 3px rgba(0,0,0,0.1); flex: 1; min-width: 150px; }
.card .num { font-size: 2em; font-weight: bold; }
.card.total .num { color: #2a6fdb; }
.card.vuln .num { color: #c0392b; }
.card.deps .num { color: #27ae60; }
table { width: 100%; border-collapse: collapse; background: #fff;
        box-shadow: 0 1px 3px rgba(0,0,0,0.1); border-radius: 6px; overflow: hidden; }
th { background: #2c3e50; color: #fff; text-align: left; padding: 0.75em 1em;
     font-weight: 600; font-size: 0.9em; text-transform: uppercase; letter-spacing: 0.05em; }
td { padding: 0.75em 1em; border-bottom: 1px solid #eee; vertical-align: top; font-size: 0.9em; }
tr:last-child td { border-bottom: none; }
tr:hover { background: #f9f9f9; }
.pkg { font-family: "Consolas", "Monaco", monospace; font-weight: 600; color: #2c3e50; }
.ver { font-family: "Consolas", "Monaco", monospace; color: #888; }
.cve { font-family: "Consolas", "Monaco", monospace; }
.cve a { color: #2a6fdb; text-decoration: none; }
.cve a:hover { text-decoration: underline; }
.fix { font-family: "Consolas", "Monaco", monospace; color: #27ae60; font-weight: 600; }
.fix.none { color: #c0392b; }
.desc { color: #555; max-width: 500px; }
.sev { display: inline-block; padding: 2px 8px; border-radius: 3px; font-size: 0.75em;
       font-weight: 700; text-transform: uppercase; }
.sev-high { background: #fde2e2; color: #c0392b; }
.sev-medium { background: #fef5d3; color: #b7770e; }
.sev-low { background: #d4edda; color: #1e7e34; }
.sev-unknown { background: #e0e0e0; color: #555; }
.empty { padding: 2em; text-align: center; color: #888; background: #fff; border-radius: 6px; }
footer { margin-top: 3em; color: #999; font-size: 0.85em; text-align: center; }
"""


def guess_severity(vuln: dict) -> str:
    """pip-audit n'expose pas toujours severity. Heuristique sur aliases/description."""
    aliases = " ".join(vuln.get("aliases", []))
    desc = (vuln.get("description") or "").lower()
    if any(k in desc for k in ["critical", "rce", "remote code execution"]):
        return "high"
    if "cve-" in aliases.lower():
        return "high"
    return "medium"


def osv_link(vuln_id: str) -> str:
    return f"https://osv.dev/vulnerability/{html.escape(vuln_id)}"


def render_section(source: str, data: dict) -> tuple[str, dict]:
    deps = data.get("dependencies", [])
    rows_html = []
    stats = {"total_deps": len(deps), "vuln_pkgs": 0, "total_cve": 0}

    for d in deps:
        vulns = d.get("vulns", [])
        if not vulns:
            continue
        stats["vuln_pkgs"] += 1
        for v in vulns:
            stats["total_cve"] += 1
            sev = guess_severity(v)
            fix_vers = v.get("fix_versions", [])
            fix_html = (
                f'<span class="fix">{html.escape(", ".join(fix_vers))}</span>'
                if fix_vers
                else '<span class="fix none">aucun fix</span>'
            )
            desc = html.escape((v.get("description") or "")[:300])
            rows_html.append(
                f"<tr>"
                f'<td class="pkg">{html.escape(d.get("name", "?"))}</td>'
                f'<td class="ver">{html.escape(d.get("version", "?"))}</td>'
                f'<td class="cve"><a href="{osv_link(v["id"])}" target="_blank">{html.escape(v["id"])}</a></td>'
                f'<td><span class="sev sev-{sev}">{sev}</span></td>'
                f"<td>{fix_html}</td>"
                f'<td class="desc">{desc}</td>'
                f"</tr>"
            )

    if not rows_html:
        body = '<div class="empty">Aucune vulnérabilité détectée.</div>'
    else:
        body = (
            "<table><thead><tr>"
            "<th>Package</th><th>Version</th><th>CVE</th>"
            "<th>Sévérité</th><th>Fix</th><th>Description</th>"
            "</tr></thead><tbody>" + "".join(rows_html) + "</tbody></table>"
        )

    section_html = (
        f"<h2>{html.escape(os.path.basename(source))}</h2>"
        f'<div class="meta">{stats["total_deps"]} deps analysées | '
        f'{stats["vuln_pkgs"]} packages vulnérables | '
        f'{stats["total_cve"]} CVE</div>'
        f"{body}"
    )
    return section_html, stats


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("inputs", nargs="+", help="JSON pip-audit (globs OK)")
    parser.add_argument("-o", "--output", required=True)
    args = parser.parse_args()

    files = []
    for pat in args.inputs:
        matched = sorted(glob.glob(pat))
        files.extend(matched if matched else [pat])

    sections = []
    totals = {"total_deps": 0, "vuln_pkgs": 0, "total_cve": 0}
    for f in files:
        if not os.path.isfile(f):
            print(f"skip (introuvable): {f}", file=sys.stderr)
            continue
        try:
            data = json.load(open(f, encoding="utf-8"))
        except Exception as e:
            print(f"skip ({e}): {f}", file=sys.stderr)
            continue
        section, stats = render_section(f, data)
        sections.append(section)
        for k in totals:
            totals[k] += stats[k]

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    summary_cards = (
        f'<div class="card total"><div class="num">{totals["total_deps"]}</div>'
        f"<div>Deps analysées</div></div>"
        f'<div class="card vuln"><div class="num">{totals["total_cve"]}</div>'
        f"<div>CVE total</div></div>"
        f'<div class="card deps"><div class="num">{totals["vuln_pkgs"]}</div>'
        f"<div>Packages vulnérables</div></div>"
    )

    output = (
        f"<!DOCTYPE html><html lang='fr'><head><meta charset='utf-8'>"
        f"<title>Rapport CVE | pip-audit</title><style>{CSS}</style></head><body>"
        f"<h1>Rapport CVE — pip-audit</h1>"
        f'<div class="meta">Généré: {now} | Sources: {len(sections)}</div>'
        f'<div class="summary">{summary_cards}</div>'
        + "".join(sections)
        + f"<footer>pip-audit | OSV.dev + PyPA Advisory DB</footer>"
        + "</body></html>"
    )

    os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)
    with open(args.output, "w", encoding="utf-8") as fh:
        fh.write(output)
    print(f"HTML écrit: {args.output}")


if __name__ == "__main__":
    main()
