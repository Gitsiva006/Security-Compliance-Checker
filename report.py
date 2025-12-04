# report.py

import os
from datetime import datetime
from typing import List
from jinja2 import Template
from checks.base import CheckResult


REPORTS_DIR = "reports"

# New HTML layout: header bar, summary cards, severity legend, cleaner table
HTML_TEMPLATE = """
<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
    <title>Security Compliance Report - {{ target_name }}</title>
    <style>
        :root {
            font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
            color-scheme: light dark;
        }
        body {
            margin: 0;
            padding: 0;
            background: #f5f7fb;
            color: #222;
        }
        .page {
            max-width: 1100px;
            margin: 24px auto 40px auto;
            background: #ffffff;
            box-shadow: 0 10px 30px rgba(0,0,0,0.05);
            border-radius: 12px;
            overflow: hidden;
        }
        .header {
            padding: 20px 28px;
            background: linear-gradient(135deg, #111827, #1f2937);
            color: #f9fafb;
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 12px;
        }
        .header-left h1 {
            margin: 0 0 6px 0;
            font-size: 1.6rem;
        }
        .header-left p {
            margin: 0;
            font-size: 0.9rem;
            opacity: 0.9;
        }
        .header-right {
            text-align: right;
            font-size: 0.85rem;
            opacity: 0.95;
        }
        .header-tag {
            display: inline-block;
            padding: 2px 8px;
            border-radius: 999px;
            border: 1px solid rgba(249,250,251,0.25);
            font-size: 0.75rem;
            margin-bottom: 4px;
        }
        .content {
            padding: 18px 24px 26px 24px;
        }
        .section-title {
            font-size: 1.05rem;
            margin: 8px 0 12px 0;
            color: #111827;
        }
        .summary-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
            gap: 12px;
            margin-bottom: 18px;
        }
        .card {
            background: #f9fafb;
            border-radius: 10px;
            padding: 10px 12px;
            border: 1px solid #e5e7eb;
        }
        .card-label {
            font-size: 0.75rem;
            text-transform: uppercase;
            letter-spacing: 0.04em;
            color: #6b7280;
            margin-bottom: 4px;
        }
        .card-value {
            font-size: 1.2rem;
            font-weight: 600;
            color: #111827;
        }
        .card-sub {
            font-size: 0.8rem;
            color: #6b7280;
            margin-top: 2px;
        }

        /* Score bar */
        .score-bar-wrapper {
            margin-top: 6px;
        }
        .score-bar {
            position: relative;
            height: 10px;
            border-radius: 999px;
            background: #e5e7eb;
            overflow: hidden;
        }
        .score-bar-fill {
            height: 100%;
            width: {{ score }}%;
            border-radius: inherit;
            background: linear-gradient(90deg, #22c55e, #16a34a);
        }
        .score-text {
            font-size: 0.78rem;
            margin-top: 3px;
            color: #4b5563;
        }

        /* Legend + filters */
        .legend {
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            gap: 10px;
            font-size: 0.8rem;
            margin-bottom: 10px;
            padding: 8px 10px;
            border-radius: 8px;
            background: #f9fafb;
            border: 1px solid #e5e7eb;
        }
        .legend-item {
            display: inline-flex;
            align-items: center;
            gap: 4px;
        }
        .legend-dot {
            width: 10px;
            height: 10px;
            border-radius: 999px;
        }
        .legend-pass { background: #22c55e; }
        .legend-warn { background: #f97316; }
        .legend-fail { background: #ef4444; }
        .legend-sev {
            font-weight: 600;
            margin-right: 4px;
        }

        /* Table */
        .table-wrapper {
            margin-top: 8px;
            border-radius: 10px;
            border: 1px solid #e5e7eb;
            overflow: hidden;
        }
        table {
            border-collapse: collapse;
            width: 100%;
            font-size: 0.85rem;
        }
        thead {
            background: #f3f4f6;
        }
        th, td {
            padding: 8px 10px;
            border-bottom: 1px solid #e5e7eb;
            vertical-align: top;
        }
        th {
            text-align: left;
            font-weight: 600;
            color: #4b5563;
            font-size: 0.8rem;
        }
        tbody tr:last-child td {
            border-bottom: none;
        }
        tr.row-PASS {
            background: #f0fdf4;
        }
        tr.row-FAIL {
            background: #fef2f2;
        }
        tr.row-WARN {
            background: #fffbeb;
        }

        .badge {
            display: inline-flex;
            align-items: center;
            padding: 2px 8px;
            border-radius: 999px;
            font-size: 0.75rem;
            font-weight: 500;
            color: #fff;
        }
        .badge.PASS { background-color: #16a34a; }
        .badge.FAIL { background-color: #dc2626; }
        .badge.WARN { background-color: #f97316; }

        .severity-tag {
            display: inline-block;
            padding: 2px 6px;
            border-radius: 999px;
            font-size: 0.72rem;
            font-weight: 500;
        }
        .severity-LOW { background: #ecfdf3; color: #166534; }
        .severity-MEDIUM { background: #fefce8; color: #854d0e; }
        .severity-HIGH { background: #fef2f2; color: #b91c1c; }

        pre {
            white-space: pre-wrap;
            word-wrap: break-word;
            margin: 0;
            font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace;
            font-size: 0.8rem;
            color: #4b5563;
        }

        @media (max-width: 768px) {
            .header {
                flex-direction: column;
                align-items: flex-start;
            }
            .header-right {
                text-align: left;
            }
        }
    </style>
</head>
<body>
<div class="page">
    <div class="header">
        <div class="header-left">
            <div class="header-tag">Automated Security Compliance Checker</div>
            <h1>Security Compliance Report</h1>
            <p>Overview of security baseline checks executed remotely on the target system.</p>
        </div>
        <div class="header-right">
            <div><strong>Target:</strong> {{ target_name }}</div>
            <div><strong>Generated:</strong> {{ generated_at }}</div>
        </div>
    </div>

    <div class="content">
        <h2 class="section-title">Summary</h2>
        <div class="summary-grid">
            <div class="card">
                <div class="card-label">Compliance Score</div>
                <div class="card-value">{{ score }} / 100</div>
                <div class="score-bar-wrapper">
                    <div class="score-bar">
                        <div class="score-bar-fill"></div>
                    </div>
                    <div class="score-text">
                        Score is based on PASS/WARN/FAIL across all checks.
                    </div>
                </div>
            </div>
            <div class="card">
                <div class="card-label">Checks Overview</div>
                <div class="card-value">{{ total_checks }}</div>
                <div class="card-sub">
                    <span>{{ passed }} passed</span> ·
                    <span>{{ warned }} warning{{ '' if warned == 1 else 's' }}</span> ·
                    <span>{{ failed }} failed</span>
                </div>
            </div>
            <div class="card">
                <div class="card-label">Risk Snapshot</div>
                {% if failed > 0 %}
                    <div class="card-value" style="color:#dc2626;">High Attention Needed</div>
                    <div class="card-sub">Investigate failed checks with HIGH severity first.</div>
                {% elif warned > 0 %}
                    <div class="card-value" style="color:#f97316;">Moderate Risk</div>
                    <div class="card-sub">No critical failures, but some hardening is recommended.</div>
                {% else %}
                    <div class="card-value" style="color:#16a34a;">Healthy</div>
                    <div class="card-sub">All configured checks passed. Continue periodic reviews.</div>
                {% endif %}
            </div>
        </div>

        <h2 class="section-title">Checks Detail</h2>

        <div class="legend">
            <span class="legend-item">
                <span class="legend-dot legend-pass"></span> PASS
            </span>
            <span class="legend-item">
                <span class="legend-dot legend-warn"></span> WARN
            </span>
            <span class="legend-item">
                <span class="legend-dot legend-fail"></span> FAIL
            </span>
            <span class="legend-item">
                <span class="legend-sev">Severity:</span>
                <span>LOW / MEDIUM / HIGH indicate potential impact.</span>
            </span>
        </div>

        <div class="table-wrapper">
            <table>
                <thead>
                    <tr>
                        <th style="width: 10%;">ID</th>
                        <th style="width: 20%;">Check</th>
                        <th style="width: 10%;">Status</th>
                        <th style="width: 10%;">Severity</th>
                        <th style="width: 24%;">Details</th>
                        <th style="width: 26%;">Remediation</th>
                    </tr>
                </thead>
                <tbody>
                {% for r in results %}
                    <tr class="row-{{ r.status }}">
                        <td>{{ r.check_id }}</td>
                        <td>{{ r.name }}</td>
                        <td><span class="badge {{ r.status }}">{{ r.status }}</span></td>
                        <td><span class="severity-tag severity-{{ r.severity }}">{{ r.severity }}</span></td>
                        <td><pre>{{ r.details }}</pre></td>
                        <td><pre>{{ r.remediation }}</pre></td>
                    </tr>
                {% endfor %}
                </tbody>
            </table>
        </div>
    </div>
</div>
</body>
</html>
"""


def calculate_score(results: List[CheckResult]) -> int:
    """
    Simple scoring:
      PASS = 1, WARN = 0.5, FAIL = 0
    Score normalized to 0–100.
    """
    if not results:
        return 0

    total = len(results)
    points = 0.0
    for r in results:
        if r.status == "PASS":
            points += 1.0
        elif r.status == "WARN":
            points += 0.5
        # FAIL = 0

    score = int((points / total) * 100)
    return score


def generate_html_report(target_name: str, results: List[CheckResult]) -> str:
    if not os.path.exists(REPORTS_DIR):
        os.makedirs(REPORTS_DIR, exist_ok=True)

    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    total_checks = len(results)
    passed = sum(1 for r in results if r.status == "PASS")
    failed = sum(1 for r in results if r.status == "FAIL")
    warned = sum(1 for r in results if r.status == "WARN")
    score = calculate_score(results)

    template = Template(HTML_TEMPLATE)
    html = template.render(
        target_name=target_name,
        generated_at=generated_at,
        total_checks=total_checks,
        passed=passed,
        failed=failed,
        warned=warned,
        score=score,
        results=results,
    )
    safe_target = target_name.replace(" ", "_").replace(":", "_").replace("@", "_at_")
    filename = f"report_{safe_target}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
    filepath = os.path.join(REPORTS_DIR, filename)

    with open(filepath, "w", encoding="utf-8") as f:
        f.write(html)

    return filepath
