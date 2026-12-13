# Release checks

Import Semgrep, Trivy vulnerabilities, OSV dependencies and Gitleaks JSON on Findings using the repository URL and full commit SHA. Open Releases → Release policies. Save a policy version, choose it, and evaluate the exact repository/commit. Evidence reports and Evidence export also open the saved check workflow.

Policies define block and review severity thresholds, required scanner reports, and flag/block for missing evidence. Policy versions and decision snapshots cannot be edited through the API. Dismissed findings always flag for human review; unknown severity follows the missing-evidence setting. Scanner errors or unsupported results are incomplete coverage. No report, including for an empty finding set, means missing evidence. Legacy imports need re-importing to capture provenance.

A later empty report does not erase findings. The latest import metadata for each scanner is captured along with all retained findings for that exact repository/commit. No automatic cross-commit matching or fix verification is claimed. Reports are user-supplied, not proof the scanner executed. The saved decision is policy evaluation, not a GitHub branch protection check.

Download JSON preserves the exact snapshot bytes. Its SHA-256 is displayed separately; this is not a digital signature. Download report produces escaped standalone HTML suitable for printing to PDF. No remote scripts or images are embedded.

Limits per account: 50 policy versions, 200 checks, 2,000 imports, existing 1,000 findings. All routes require verified account authentication; writes require CSRF protection. Data remains scoped to its owner.

## Report groups in 0.17.0

In Findings, select **Add scanner** to combine results for a single commit. Enter a scanner version if known. Use **Failed without a report** when the scanner did not complete. Review the import history before saving a release decision. The latest result per scanner drives coverage, even when the latest run failed. A later successful run can restore coverage. Existing findings still require review.

| Evidence on a required scanner | Effect on the decision |
| --- | --- |
| No recorded run | Apply the missing evidence policy |
| Failed run, scanner error or unsupported results | Apply the missing evidence policy |
| Legacy import without provenance, Semgrep missing diagnostics or explicitly scanning no paths | Apply the missing evidence policy |
| Completed report with zero findings | Satisfy this scanner requirement only |
| Completed report with findings | Evaluate retained findings against the policy |

The new metadata table is additive. No historical snapshot changes. Previously saved checks keep their original decision and exact export bytes. A new evaluation of legacy imports needs fresh reports to establish coverage. In a saved report, finding counts refer to distinct findings in each upload, while the decision covers all retained findings on that commit.

### Account API

The authenticated, CSRF-protected `POST /api/account/findings/import` accepts the existing single-report shape or this grouped shape. The example illustrates an empty Semgrep report and a failed Gitleaks run.

```json
{
  "repository": "https://github.com/example/project",
  "commit": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "reports": [
    {"scanner":"semgrep","report":{"version":"1.90.1","results":[],"errors":[]}},
    {"scanner":"gitleaks","scannerVersion":"8.30.1","status":"failed"}
  ]
}
```

Each group requires a 40- or 64-character commit, with at most one entry per scanner. The entire group is validated before storage and written in one database transaction. The dashboard allows 900 KB total and the API limits the encoded request to 1 MiB. The 500-finding limit applies before deduplication across the group. Every entry counts toward the account import limit. Repeated submissions record new history while skipping existing findings.

Each result includes its group ID, outcome, optional scanner version and distinct finding count. A completed report has a SHA-256 digest of the parsed JSON representation. Failed runs have no report digest or finding count in the API. Versions come from the user or embedded Semgrep version or Trivy.Version, never the Trivy schema version. Reports and versions are user-supplied. The GitHub Actions pilot retains its separate identity checks and summary format.
