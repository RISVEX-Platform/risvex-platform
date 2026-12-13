"""Local-only browser test. Run with Python Playwright and Chromium."""
import json
import os
from pathlib import Path
from urllib.parse import urlsplit
from playwright.sync_api import sync_playwright, expect

base = Path(__file__).resolve().parents[1] / 'subdomains/app'
submissions = []
issues = []
repository = 'https://github.com/example/demo'
commit = 'a'*40
history = []


def serve(route):
    request = route.request
    url = urlsplit(request.url)
    if url.hostname != 'localhost':
        return route.abort()
    if url.path == '/api/account/findings/import':
        assert request.headers['x-csrf-token'] == 'test-session'
        payload = request.post_data_json
        submissions.append(payload)
        for entry in payload.get('reports', [payload]):
            failed = entry['status'] == 'failed'
            history.append(dict(repository_url=repository, commit_sha=commit,
                                scanner=entry['scanner'], scanner_version=entry['scannerVersion'],
                                outcome='failed' if failed else 'empty', finding_count=None if failed else 0,
                                batch_id='import-example', report_digest=None if failed else 'e'*64,
                                scanner_errors=int(failed), ignored_count=0, created_at='2026-12-13'))
        return route.fulfill(json=dict(message='Saved results.'))
    if url.path.startswith('/api/'):
        return route.fulfill(json=dict(csrf='test-session',user={'name':'Reviewer'},
                                       repositories=[], findings=[], imports=history))
    file = base / ('dashboard.html' if request.resource_type == 'document' else url.path.lstrip('/'))
    if file.is_file() and file.resolve().is_relative_to(base):
        return route.fulfill(path=str(file))
    return route.abort()


def attach(row, data):
    row.locator('[type=file]').set_input_files(dict(name='results.json',mimeType='application/json',
                                                   buffer=json.dumps(data).encode()))


with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=os.getenv("CHROMIUM_PATH"))
    page = browser.new_page(reduced_motion='reduce')
    page.set_default_timeout(5000)
    page.on('pageerror', lambda error: issues.append(str(error)))
    page.route('**/*',serve)
    page.goto('http://localhost/findings/')
    page.wait_for_selector('#logout')
    page.locator('[name=repository]').fill(repository)
    page.locator('[name=commit]').fill(commit[:8])
    rows = page.locator('.scanner-entry')
    attach(rows.first,dict(results=[],errors=[]))
    rows.first.locator('[name=scannerVersion]').fill('1.90.1')
    add = page.locator('#add-report')
    for _ in range(3):
        add.click()
    expect(add).to_be_hidden()
    expect(rows).to_have_count(4)
    assert not page.locator('[name=commit]').evaluate('e=>e.checkValidity()')
    page.locator('[name=commit]').fill(commit)
    attach(rows.nth(1),dict(Results=[]))
    rows.nth(2).locator('[name=status]').select_option('failed')
    expect(rows.nth(2).locator('[type=file]')).to_be_hidden()
    expect(rows.last.locator('[name=sourceRoot]')).to_be_visible()
    rows.last.get_by_role('button',name='Remove report').click()
    add.click()
    attach(rows.last,dict(results=[]))
    for width in [320,375,768,1024,1440]:
        page.set_viewport_size(dict(width=width,height=850))
        assert page.evaluate('''() => document.documentElement.scrollWidth<=innerWidth+1 &&
            [...document.querySelectorAll('.scanner-entry input, .scanner-entry select')].every(el=>
            el.getBoundingClientRect().right<=el.closest('fieldset').getBoundingClientRect().right+1)'''), width
    page.locator('#import-submit').click()
    expect(page.locator('#import-history')).to_contain_text('Semgrep 1.90.1')
    expect(page.locator('#import-history')).to_contain_text('Failed')
    assert len(submissions)==1
    posted = submissions[0]
    assert posted['commit']==commit and posted['repository']==repository
    assert [e['scanner'] for e in posted['reports']]==['semgrep','trivy','gitleaks','osv']
    assert 'report' not in posted['reports'][2]
    assert not issues,issues
    print('Batch import form, outcome, version, privacy and five layout sizes passed.')
    browser.close()
