# OSV-Scanner JSON imports

Select OSV dependencies on Findings. Supported shape: results → source (lockfile or sbom) → packages → package / vulnerabilities / groups. For absolute source paths, enter the absolute checkout root that was used by the scanner. Path conversion is lexical only; RISVEX does not access that directory. Paths outside that root, parent traversal and unsupported source types are rejected.

Identity includes repository, commit, advisory ID, relative path, ecosystem, package and version. Advisory aliases remain separate; this is not cross-scanner deduplication. Numeric groups[].max_severity maps to Critical at 9, High at 7, Medium at 4, Low above 0, Info at 0. Missing or unsupported score stays Unknown; CVSS vectors are not recalculated. Group severity is applied conservatively to each matching advisory ID. Raw advisory descriptions and reference content are discarded. No automatic reachability or fix assertions are imported.

Existing limits apply: 900 KB in the interface, 500 findings, 500 sources, 2,000 packages. OSV can be required by a release policy; existing policies remain unchanged. The scanner itself still runs outside RISVEX.

Format references checked 19 November 2026:
https://google.github.io/osv-scanner/output/
https://pkg.go.dev/github.com/google/osv-scanner/pkg/models
