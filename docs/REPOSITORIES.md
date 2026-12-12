# GitHub repositories

Sign in and open [Repositories](https://app.risvex.io/repositories/). Enter a public GitHub repository URL and select **Check and add**. RISVEX fetches its name, stable repository ID, visibility, default branch and archive status. **Check** refreshes an existing entry, including an older saved reference. The check time is UTC. A workspace can save up to 25 entries. Removing an entry deletes its saved metadata from RISVEX.

Choose **Findings** on a saved repository to see its report history and findings and prefill the report import form. The view matches the repository URL recorded when the report was imported. After a rename, use **Show all repositories** to find imports under the old URL.

The workspace home shows your saved repositories, findings that are open or in review, report imports and release checks. Its recent activity lists use your own workspace records.

## Enable member access

1. Open [Administration](https://risvex.io/admin/#github), choose **GitHub** and unlock protected settings.
2. In **Member repository access**, open your GitHub App settings. The registration link on this page prefills the callback if you need to create a GitHub App. Register the app for installation on other accounts if your users belong to different organizations.
3. Set the authorization callback to `https://risvex.io/github/callback/`. Repository metadata read access is sufficient. Copy the app slug and client ID. Generate a client secret in GitHub and enter it in the RISVEX admin form, then choose **Save member access**.
4. In **Repositories**, choose **Choose repositories on GitHub** to install the app on the intended account and select its repositories. Then choose **Connect GitHub**, approve the request on GitHub and return to RISVEX. **Browse repositories** lists the installations and repositories accessible to that member. Organizations that require installation approval must approve the app on GitHub.

RISVEX uses the member's GitHub authorization for private lookups. The workspace stores credentials encrypted on the server and renews expiring tokens when GitHub supplies a valid refresh token. **Disconnect GitHub** deletes the local credential and pending authorization. **Manage GitHub permissions** opens GitHub to revoke its authorization there. Saved entries show the last successful metadata check. A renamed repository keeps its stable ID. If the former URL is reassigned, RISVEX asks for review.

Source code, automated scanning and pull request checks have separate workflows. The repository connection reads metadata. The existing administrative installation and webhook settings are independent of member access.

[GitHub user authorization](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-user-access-token-for-a-github-app) · [GitHub installation access](https://docs.github.com/en/rest/apps/installations)

## Review incoming pull requests

Open **Administration → GitHub → Pull request activity**. Expand a revision to see its full base commit, head commit and receipt time in UTC. **Webhook deliveries** shows the underlying event history. This view is restricted to administrators.

RISVEX records new signed events when a pull request opens, reopens, synchronizes or becomes ready for review. The comparison is identified by the installation, base repository, pull request number and both commit SHAs. A retry or a second delivery for the same comparison appears once in the revision list. A change to either commit creates a separate entry. Late deliveries remain historical records. The list is ordered by receipt time, so check the head on GitHub when reviewing the current revision.

Receipt records identify the comparison for report intake. Scanner execution, a release decision and publication of a GitHub check are separate steps.

## CI reports for the RISVEX pilot

On pushes to `RISVEX-Platform/risvex-platform` on `development`, the CI workflow scans the pushed commit with Gitleaks and runs npm audit on production dependencies. The separate delivery job requests a short-lived GitHub Actions identity bound to the SHA-256 digest of the submitted summary. Repository, owner, workflow, branch and commit come from the signed identity. The privileged job runs without a checkout.

**Administration → GitHub → Pull request activity** matches each report to a signed revision by installation, repository ID and head commit. Reports and webhook deliveries can arrive in either order. Each run attempt is immutable. The most recent run and attempt are displayed, including a failed attempt. If only one scanner ran, the other is marked missing. Expand a report to compare its SHA-256 digest or follow the link to GitHub Actions.

The report contains scanner versions, outcome, finding counts and digests. Raw findings and credentials stay out of the delivery payload. Gitleaks findings and npm advisories at moderate severity or above fail the verification job. A CI summary is independent of workspace policy decisions and member-authorized GitHub checks.
