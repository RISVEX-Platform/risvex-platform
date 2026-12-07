# Release checks

Import Semgrep, Trivy vulnerabilities and Gitleaks JSON on Findings using the repository URL and full commit SHA. Open Releases → Release policies. Save a policy version, choose it, and evaluate the exact repository/commit. Evidence reports and Evidence export also open the saved check workflow.

Policies define block and review severity thresholds, required scanner reports, and flag/block for missing evidence. Policy versions and decision snapshots cannot be edited through the API. Dismissed findings always flag for human review; unknown severity follows the missing-evidence setting. Scanner errors or unsupported results are incomplete coverage. No report, including for an empty finding set, means missing evidence. Legacy imports need re-importing to capture provenance.

A later empty report does not erase findings. The latest import metadata for each scanner is captured along with all retained findings for that exact repository/commit. No automatic cross-commit matching or fix verification is claimed. Reports are user-supplied, not proof the scanner executed. The saved decision is policy evaluation, not a GitHub branch protection check.

Download JSON preserves the exact snapshot bytes. Its SHA-256 is displayed separately; this is not a digital signature. Download report produces escaped standalone HTML suitable for printing to PDF. No remote scripts or images are embedded.

Limits per account: 50 policy versions, 200 checks, 2,000 imports, existing 1,000 findings. All routes require verified account authentication; writes require CSRF protection. Data remains scoped to its owner.
