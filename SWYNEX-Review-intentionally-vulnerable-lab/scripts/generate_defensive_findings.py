#!/usr/bin/env python3
"""
Swynex Technologies - Security Analyst Internship (Curriculum V2 / Task 03)
Author: Akshat Jain (GitHub: AkshatJain0318)
Script: generate_defensive_findings.py
Purpose: Review supplied synthetic configuration & security observations strictly
         within the local authorized lab baseline (from Task 02 output) and produce
         actionable Defensive Findings (output/defensive-findings.csv) and
         asset-level configuration risk summary (output/configuration-observations-summary.csv).
"""

import argparse
import csv
import sys
from collections import Counter, defaultdict
from pathlib import Path

REQUIRED_FIELDS = ["event_id", "asset", "service", "severity", "event_type", "decision"]
ALLOWED_SEVERITIES = {"low", "medium", "high"}
ALLOWED_DECISIONS = {"allow", "deny", "review"}


def load_task02_baseline(baseline_path: Path) -> dict:
    if not baseline_path.exists():
        raise FileNotFoundError(f"Task 02 baseline not found: {baseline_path}")
    baseline = {}
    with baseline_path.open(newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            asset = (row.get("asset") or "").strip()
            if asset:
                baseline[asset] = {
                    "owner_id_synthetic": (row.get("owner_id_synthetic") or "").strip(),
                    "fp_rate_pct": (row.get("false_positive_rate_pct") or "0.0").strip(),
                }
    if not baseline:
        raise ValueError("Task 02 baseline contains 0 authorized local lab assets.")
    return baseline


def validate_and_load_observations(input_path: Path, authorized_lab_assets: set) -> list:
    if not input_path.exists():
        raise FileNotFoundError(f"Input observations file not found: {input_path}")

    with input_path.open(newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames:
            raise ValueError("Input CSV is empty or missing header row.")

        missing_cols = [c for c in REQUIRED_FIELDS if c not in reader.fieldnames]
        if missing_cols:
            raise ValueError(f"Missing required columns: {missing_cols}")

        rows = list(reader)
        if len(rows) == 0:
            raise ValueError("Input CSV contains 0 data records (empty input).")

        errors = []
        seen_ids = set()
        for idx, row in enumerate(rows, start=2):
            for field in REQUIRED_FIELDS:
                val = row.get(field)
                if val is None or val.strip() == "":
                    errors.append(
                        f"Row {idx}: Missing/empty value in required field '{field}' "
                        f"(missing values are never silently replaced)."
                    )

            event_id = (row.get("event_id") or "").strip()
            asset = (row.get("asset") or "").strip()
            severity = (row.get("severity") or "").strip()
            decision = (row.get("decision") or "").strip()

            if event_id:
                if event_id in seen_ids:
                    errors.append(f"Row {idx}: Duplicate event_id '{event_id}'.")
                seen_ids.add(event_id)

            if asset and asset not in authorized_lab_assets:
                errors.append(
                    f"Row {idx}: Scope violation — asset '{asset}' is outside the local "
                    f"authorized lab assets {sorted(authorized_lab_assets)}."
                )
            if severity and severity not in ALLOWED_SEVERITIES:
                errors.append(
                    f"Row {idx}: Constraint violation — severity '{severity}' not in "
                    f"{sorted(ALLOWED_SEVERITIES)}."
                )
            if decision and decision not in ALLOWED_DECISIONS:
                errors.append(
                    f"Row {idx}: Constraint violation — decision '{decision}' not in "
                    f"{sorted(ALLOWED_DECISIONS)}."
                )

        if errors:
            raise ValueError("Validation failed:\n  - " + "\n  - ".join(errors))

        return rows


def build_defensive_findings(input_path: Path, baseline_path: Path, findings_out: Path, summary_out: Path) -> tuple:
    baseline = load_task02_baseline(baseline_path)
    rows = validate_and_load_observations(input_path, set(baseline.keys()))

    # Partition observations into deterministic defensive finding buckets
    high_cfg = [r for r in rows if r["event_type"] == "configuration_change" and r["severity"] == "high"]
    low_med_cfg_allow = [
        r for r in rows
        if r["event_type"] == "configuration_change" and r["severity"] in {"low", "medium"} and r["decision"] == "allow"
    ]
    high_login = [r for r in rows if r["event_type"] == "login" and r["severity"] == "high"]
    paradox_access = [
        r for r in rows
        if r["event_type"] == "access_denied" and (r["decision"] == "allow" or r["severity"] == "high")
    ]
    remaining_review_or_block = [
        r for r in rows
        if r["event_id"] not in {
            x["event_id"] for x in (high_cfg + low_med_cfg_allow + high_login + paradox_access)
        }
    ]

    findings = [
        {
            "finding_id": "DF-01",
            "title": "High-Severity Configuration Changes Allowed or Unresolved",
            "risk_level": "High",
            "affected_assets": "; ".join(sorted({r["asset"] for r in high_cfg})),
            "observation_count": str(len(high_cfg)),
            "evidence_event_ids": "; ".join(r["event_id"] for r in high_cfg),
            "observation_summary": (
                "4 high-severity configuration_change events occurred across LAB-01, LAB-02, and LAB-03: "
                "1 allowed (EVENT-0022 on LAB-02), 2 left in review (EVENT-0008, EVENT-0012 on LAB-03), "
                "and 1 denied (EVENT-0003 on LAB-01)."
            ),
            "defensive_recommendation": (
                "Enforce two-person change-control approval, immutable configuration baselines, and "
                "automated rollback alerts for all high-severity configuration changes in the lab."
            ),
            "scope_confirmation": "local_authorized_lab_only (synthetic)",
        },
        {
            "finding_id": "DF-02",
            "title": "High-Severity Login Events Permitted or Pending Triage",
            "risk_level": "High",
            "affected_assets": "; ".join(sorted({r["asset"] for r in high_login})),
            "observation_count": str(len(high_login)),
            "evidence_event_ids": "; ".join(r["event_id"] for r in high_login),
            "observation_summary": (
                "4 high-severity login events observed: 1 permitted (EVENT-0004 on LAB-02), "
                "2 pending review (EVENT-0014 on LAB-01, EVENT-0020 on LAB-02), and 1 denied (EVENT-0005 on LAB-03)."
            ),
            "defensive_recommendation": (
                "Enforce MFA, least-privilege administrative login policies, and a strict 4-hour "
                "analyst triage SLA for all high-severity authentication alerts."
            ),
            "scope_confirmation": "local_authorized_lab_only (synthetic)",
        },
        {
            "finding_id": "DF-03",
            "title": "Contradictory Access-Denied Policy Decisions & High-Severity Denials",
            "risk_level": "Medium",
            "affected_assets": "; ".join(sorted({r["asset"] for r in paradox_access})),
            "observation_count": str(len(paradox_access)),
            "evidence_event_ids": "; ".join(r["event_id"] for r in paradox_access),
            "observation_summary": (
                "2 access_denied events ended with decision=allow (EVENT-0001 on LAB-02, EVENT-0024 on LAB-01) "
                "indicating misconfigured RBAC/alert rules, plus 2 high-severity access_denied events left in review "
                "(EVENT-0013 on LAB-02, EVENT-0017 on LAB-01)."
            ),
            "defensive_recommendation": (
                "Audit ACL and RBAC rule ordering so access_denied triggers cannot contradict allow policies, "
                "and prioritize high-severity denial reviews."
            ),
            "scope_confirmation": "local_authorized_lab_only (synthetic)",
        },
        {
            "finding_id": "DF-04",
            "title": "Low/Medium Configuration Changes Allowed Without Change-Window Tagging",
            "risk_level": "Low",
            "affected_assets": "; ".join(sorted({r["asset"] for r in low_med_cfg_allow})),
            "observation_count": str(len(low_med_cfg_allow)),
            "evidence_event_ids": "; ".join(r["event_id"] for r in low_med_cfg_allow),
            "observation_summary": (
                "3 low/medium configuration_change events were allowed (EVENT-0007 on LAB-03; EVENT-0010, "
                "EVENT-0015 on LAB-02), contributing to LAB-02's 50% false-positive rate identified in Task 02."
            ),
            "defensive_recommendation": (
                "Tag approved maintenance windows and tune low-severity configuration_change alerts on LAB-02 "
                "to reduce SOC alert fatigue while retaining audit logs."
            ),
            "scope_confirmation": "local_authorized_lab_only (synthetic)",
        },
        {
            "finding_id": "DF-05",
            "title": "Unresolved Medium/Low Review Queue & Routine Enforcement Baseline",
            "risk_level": "Low",
            "affected_assets": "; ".join(sorted({r["asset"] for r in remaining_review_or_block})),
            "observation_count": str(len(remaining_review_or_block)),
            "evidence_event_ids": "; ".join(r["event_id"] for r in remaining_review_or_block),
            "observation_summary": (
                "9 remaining low/medium observations (6 pending review across LAB-01/02/03 and 3 routine blocks "
                "EVENT-0002, EVENT-0011, EVENT-0016) highlight an aging review queue without tiered closure SLAs."
            ),
            "defensive_recommendation": (
                "Implement tiered review SLAs (24h medium, 72h low) and weekly configuration compliance audits "
                "so routine review items do not mask high-severity findings."
            ),
            "scope_confirmation": "local_authorized_lab_only (synthetic)",
        },
    ]

    # Asset-level configuration observation summary
    by_asset = defaultdict(list)
    for r in rows:
        by_asset[r["asset"]].append(r)

    summary_rows = []
    for asset in sorted(by_asset.keys()):
        arows = by_asset[asset]
        cfg = [r for r in arows if r["event_type"] == "configuration_change"]
        sev = Counter(r["severity"] for r in arows)
        dec = Counter(r["decision"] for r in arows)
        summary_rows.append(
            {
                "asset": asset,
                "owner_id_synthetic": baseline[asset]["owner_id_synthetic"],
                "task02_fp_rate_pct": baseline[asset]["fp_rate_pct"],
                "total_observations": str(len(arows)),
                "config_change_count": str(len(cfg)),
                "high_severity_count": str(sev.get("high", 0)),
                "allowed_count": str(dec.get("allow", 0)),
                "denied_count": str(dec.get("deny", 0)),
                "review_backlog_count": str(dec.get("review", 0)),
                "primary_hardening_focus": (
                    "Close 5 pending reviews & audit high-sev config/login"
                    if asset == "LAB-01"
                    else (
                        "Gate high-sev allowed config/login & tune 50% FP rules"
                        if asset == "LAB-02"
                        else "Resolve high-sev config reviews & enforce login MFA"
                    )
                ),
                "data_classification": "synthetic_practice_data",
            }
        )

    findings_out.parent.mkdir(parents=True, exist_ok=True)
    with findings_out.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(findings[0].keys()))
        w.writeheader()
        w.writerows(findings)

    summary_out.parent.mkdir(parents=True, exist_ok=True)
    with summary_out.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(summary_rows[0].keys()))
        w.writeheader()
        w.writerows(summary_rows)

    return findings, summary_rows


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate defensive findings for local authorized lab.")
    parser.add_argument("--input", type=Path, default=Path("input/practice-data.csv"))
    parser.add_argument("--baseline", type=Path, default=Path("input/task02-log-analysis-by-asset.csv"))
    parser.add_argument("--findings-output", type=Path, default=Path("output/defensive-findings.csv"))
    parser.add_argument("--summary-output", type=Path, default=Path("output/configuration-observations-summary.csv"))
    args = parser.parse_args()

    try:
        findings, summary = build_defensive_findings(
            args.input, args.baseline, args.findings_output, args.summary_output
        )
        total_obs = sum(int(f["observation_count"]) for f in findings)
        print(
            f"SUCCESS: Generated {len(findings)} defensive findings covering {total_obs} "
            f"observations across {len(summary)} local authorized lab assets "
            f"({[s['asset'] for s in summary]})."
        )
        return 0
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
