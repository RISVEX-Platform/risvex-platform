# RISVEX Platform

RISVEX brings security findings, release policies and review evidence into a workspace for software teams. The public site and API run on risvex.io. The user, app and support subdomains have separate document roots.

## Development

Use Node.js 22 and install the locked dependencies with `npm ci`. Run `npm test` for the local suite. Database integration tests use `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER` and `DB_PASSWORD`. Point these variables at a disposable MySQL database for development. GitHub Actions provisions its own database.

## Scanner reports

See [release checks](docs/RELEASE_CHECKS.md) for grouped imports, scanner versions and coverage rules. Run `python tests/report_ui.py` and `python tests/responsive.py` with Python Playwright and Chromium for local browser checks.

## Release

Develop on `development`. Review and test changes before promoting a release to `production`. The hosted build runs `npm run verify-live` with the existing Hostinger settings. The PHP workspace gate, sign-in pages and support portal have their own document roots and require a separate deployment when their files change.

The initial import omits machine-local hosting settings and private provisioning records. Existing production accounts and integration settings live in the hosted database. See [setup](docs/SETUP.md) and [repository access](docs/REPOSITORIES.md) for details.
