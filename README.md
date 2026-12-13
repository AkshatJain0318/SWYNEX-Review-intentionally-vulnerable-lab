# SWYNEX-Review-intentionally-vulnerable-lab

**Task 03: Review Intentionally Vulnerable Lab — Security Analyst Internship (Curriculum V2)**  
**Intern / Author:** Akshat Jain (`AkshatJain0318`)  
**Project:** Authorized Practice Lab Audit (Simulated)  
**Organization:** Swynex Technologies  

> **Notice:** This project is a simulated authorized practice lab audit performed strictly on **supplied synthetic configuration observations in a local authorized lab only**. No exploitation, real accounts, production systems, passwords, API keys, or personal identifiable information (PII) are involved.

## 1. Objective & Scope

Review the supplied synthetic configuration and security observations (`input/practice-data.csv`, 24 records) anchored to the preceding **Task 02 Log Analysis baseline** (`input/task02-log-analysis-by-asset.csv`), produce structured **Defensive Findings** (`output/defensive-findings.csv`) with concrete hardening recommendations, and validate scope and data-integrity constraints with automated test evidence.

## 2. Project Structure (Original-to-Output Workflow)

```text
SWYNEX-Review-intentionally-vulnerable-lab/
├── README.md                                     # Documentation: scope, decisions, defensive findings & limitations
├── input/
│   ├── practice-data.csv                         # Original unmodified Task 03 supplied observations (24 synthetic rows)
│   ├── data-dictionary.csv                       # Original unmodified dataset guide (6 fields)
│   ├── validation-template.csv                   # Original unmodified validation template
│   └── task02-log-analysis-by-asset.csv          # Preceding Task 02 asset baseline & false-positive rates
├── scripts/
│   ├── generate_defensive_findings.py            # Validation & defensive findings generator (Python 3 stdlib only)
│   └── run_validation_tests.py                   # Automated validation runner (T01-T04)
├── tests/
│   ├── test-empty-input.csv                      # Synthetic test input: empty file (0 data rows)
│   ├── test-missing-field.csv                    # Synthetic test input: blank event_type (no silent fill)
│   └── test-constraint-violation.csv             # Synthetic test input: external asset EXT-PROD-01 & severity 'critical'
├── output/
│   ├── defensive-findings.csv                    # Final deliverable: 5 prioritized defensive findings (24/24 events)
│   ├── configuration-observations-summary.csv    # Asset-level hardening summary linked to Task 02 FP rates
│   └── validation-results.csv                    # Completed validation cases (T01-T04) with expected, observed & evidence
└── evidence/
    └── validation-test-log.txt                   # Raw captured CLI execution log proving all validation runs
```

## 3. Tools & Reproducibility

* **Runtime:** Python 3.8+ (standard library only: `csv`, `argparse`, `collections`, `pathlib`, `subprocess`). Zero external packages required.
* **Environment:** Local sandbox only; no external networks, live targets, or production systems touched.

```bash
# Step 1: Generate defensive findings & asset hardening summary from Task 02 baseline
python3 scripts/generate_defensive_findings.py

# Step 2: Execute validation suite (T01-T04) and regenerate CLI evidence logs
python3 scripts/run_validation_tests.py
```

## 4. Key Decisions & Assumptions

1. **Local Authorized Lab Scope Enforcement:** The script loads authorized lab assets directly from `input/task02-log-analysis-by-asset.csv` (`LAB-01`, `LAB-02`, `LAB-03`) and halts immediately if any external or production asset (such as `EXT-PROD-01`) appears in the input.
2. **Strictly Defensive Posture:** All findings focus exclusively on configuration hardening, change-control gating, RBAC reconciliation, MFA enforcement, and alert-tuning — zero offensive exploitation steps.
3. **Complete 24/24 Reconciliation:** Every record in `practice-data.csv` (`EVENT-0001` through `EVENT-0024`) maps to exactly one prioritized defensive finding (`DF-01` through `DF-05`), with original field names and string `event_id` values preserved verbatim and zero silent replacement of missing fields.

## 5. Defensive Findings Summary (`output/defensive-findings.csv`)

| ID | Finding | Risk | Assets | Events | Defensive Hardening Control |
| :--- | :--- | :---: | :--- | :---: | :--- |
| `DF-01` | High-Severity Configuration Changes Allowed or Unresolved | **High** | `LAB-01`, `LAB-02`, `LAB-03` | 4 | Two-person change approval, immutable config baselines & drift rollback alerts |
| `DF-02` | High-Severity Login Events Permitted or Pending Triage | **High** | `LAB-01`, `LAB-02`, `LAB-03` | 4 | Enforce MFA, least-privilege admin sessions & 4-hour high-sev triage SLA |
| `DF-03` | Contradictory `access_denied` / `allow` Decisions & High-Sev Denials | **Medium** | `LAB-01`, `LAB-02` | 4 | Reconcile RBAC/ACL rule ordering & prioritize high-severity denial reviews |
| `DF-04` | Low/Medium Config Changes Allowed Without Maintenance Tags | **Low** | `LAB-02`, `LAB-03` | 3 | Tag approved maintenance windows & tune noisy `LAB-02` rules (50% FP rate in Task 02) |
| `DF-05` | Unresolved Medium/Low Review Queue & Routine Enforcement Baseline | **Low** | `LAB-01`, `LAB-02`, `LAB-03` | 9 | Apply tiered SLAs (24h medium / 72h low) & weekly configuration compliance audits |

*Total observations reconciled: **24 / 24** (`EVENT-0001` through `EVENT-0024`).*

## 6. Validation Evidence (`output/validation-results.csv`)

| Test ID | Test Case | Result | Observed Evidence |
| :--- | :--- | :---: | :--- |
| `T01` | Normal input (`input/practice-data.csv`, 24 records) | **PASS** | Exit code `0`; 5 defensive findings covering 24 observations across 3 local lab assets (`evidence/validation-test-log.txt`, Section T01) |
| `T02` | Missing or empty input (`tests/test-empty-input.csv`) | **PASS** | Exit code `1`; rejected with `"Input CSV contains 0 data records"`, no output written (`evidence/validation-test-log.txt`, Section T02) |
| `T03` | Constraint violation (`EXT-PROD-01` & severity `critical`) | **PASS** | Exit code `1`; enforced local-authorized-lab-only scope & valid severity enum (`evidence/validation-test-log.txt`, Section T03) |
| `T04` | Missing field without silent fill (blank `event_type`) | **PASS** | Exit code `1`; flagged blank `'event_type'` without imputing defaults (`evidence/validation-test-log.txt`, Section T04) |

## 7. Limitations

* **Synthetic Practice Data Only:** Observations are fictional records without live host configs, OS versions, or vulnerability scan outputs (CVE/CVSS).
* **Log-Derived Configuration Review:** Because `practice-data.csv` omits raw config files and patch levels, defensive recommendations target control-plane patterns (change gating, RBAC alignment, MFA, and triage SLAs).
* **Static Local Lab Scope:** Authorized assets remain strictly locked to `LAB-01`, `LAB-02`, and `LAB-03`.

## 8. Submission Hygiene Confirmation

* Zero passwords, API keys, tokens, real student/customer records, or confidential files.
* All inputs and outputs are explicitly labeled `synthetic` and restricted to the local authorized lab.
* Clean separation between untouched originals (`input/`), scripts (`scripts/`), final outputs (`output/`), and raw CLI evidence (`evidence/`).
