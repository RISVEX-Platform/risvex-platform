# Ranking evaluation for the pilot

Run `npm run evaluate:ranking` for the synthetic smoke test. For reviewed data run `node scripts/evaluate-ranking.js reviewed.json 3`. Both orderings use the application scoring and tie-break rules. Results include each method’s top finding IDs per PR, NDCG at the cutoff with exponential gain and base-2 logarithmic discount, and recall at the cutoff for grades 2 and 3. The summary averages eligible PRs equally. Undefined metrics are null and excluded from their own average. A PR shorter than the cutoff uses all its findings.

Use the JSON fixture as a format example. Give each PR and each finding within a PR a unique ID. Record severity, review status, and the risk context known at the time of the PR. Missing context is permitted. Grade each finding independently of its displayed score: 0 = no action on this change, 1 = routine follow-up, 2 = review before merge, 3 = urgent pre-merge action. Hide both generated orderings from reviewers until labels are frozen. Retain reviewer rationale, label disagreements and adjudication privately. Set kind to reviewed for that dataset. Keep all findings from each held-out PR together and avoid tuning on these labels. The three synthetic cases include a ranking improvement, a regression and an all-zero judgement set. They exercise the evaluator and cannot establish product superiority.

## Collect independent grades

The coordinator freezes a source in the existing PR JSON format, sets kind to pilot (or fixture for practice), and adds a short evidence description to each finding. Describe the change and its impact using material the reviewer may see. Omit generated rankings, scores, prior grades and secrets from that text. The evidence and PR identifier are visible to reviewers.

Run `node scripts/ranking-review.js prepare source.json packet.json`. Give each reviewer a separate copy of the packet and ranking-review.html. The page opens locally and exports progress. Reviewers return completed JSON with a grade and reason for every item. Keep original submissions, compare disagreements and have a human record the final adjudicated packet. Run `node scripts/ranking-review.js apply source.json final-packet.json reviewed.json`, then run the evaluation command above. Keep the original source file for this round: changes to evidence or scoring inputs require a new packet. Packet checks detect accidental mismatches and do not authenticate reviewer identity.

## Resolve two independent reviews

Keep the two original submissions separately. The coordinator must ensure they came from different reviewers. The software cannot verify authorship. From the project directory run:

    node scripts/ranking-review.js compare source.json reviewer-a.json reviewer-b.json conflicts.json

The summary gives exact agreement and a 4×4 count matrix (rows A, columns B, grades 0 through 3). The conflict packet contains only disagreements. An adjudicator opens it in ranking-review.html, reads both original reasons and the original evidence, assigns a final grade and records a reason, then downloads decisions.json. For zero disagreements, use the empty conflicts.json directly in place of decisions.json.

    node scripts/ranking-review.js finalize source.json reviewer-a.json reviewer-b.json decisions.json reviewed.json
    node scripts/evaluate-ranking.js reviewed.json 3

The final dataset preserves both original grades and reasons alongside the final decision and can be passed directly to the ranking evaluator. Source and review consistency checks detect stale or incomplete decision packets. Fixture datasets retain their fixture designation.
