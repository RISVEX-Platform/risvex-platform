"""Optional local regression check. Install Python Playwright and its Chromium,
then run python tests/responsive.py. All responses come from local fixtures.
"""
from pathlib import Path
from urllib.parse import urlsplit
import os
from playwright.sync_api import sync_playwright

root = Path(__file__).resolve().parents[1]
routes = {
    "public": ["", "company/", "product/", "contact/", "privacy/", "terms/",
               "guides/trivy-osv-deduplication/"],
    "app": ["", "settings/", "repositories/", "findings/", "release-checks/",
            "risk/", "dependency-matches/"],
    "user": ["login/", "signup/", "forgot-password/", "reset-password/",
             "verify-email/", "resend-verification/"],
    "support": [""],
}
widths = [320, 360, 390, 430, 480, 540, 560, 561, 600, 720, 721, 740, 768,
          820, 900, 901, 960, 1000, 1001, 1024, 1180, 1280, 1440, 1920]
fixture = dict(csrf="fixture", user=dict(name="Alexandra " + "Montgomery"*6,
               email="reviewer@example.org"),
               counts=dict(repositories=1, openFindings=4, checks=2, imports=4),
               imports=[], checks=[], sessions=[], events=[], repositories=[],
               findings=[], policies=[], matches=[], rows=[])

def serve(r):
    url = urlsplit(r.request.url)
    if url.hostname != "localhost":
        return r.abort()
    path = url.path.lstrip("/")
    if path.startswith("api/"):
        return r.fulfill(json=fixture)
    if site == "app" and r.request.resource_type == "document":
        path = "dashboard.html"
    f = base / path
    if f.is_dir():
        f /= "index.html"
    if f.is_file() and f.resolve().is_relative_to(base):
        return r.fulfill(path=str(f))
    return r.abort()

check = """() => {
  const box = e => e.getBoundingClientRect();
  if (document.documentElement.scrollWidth > innerWidth + 1) return 'page overflow';
  for(const e of document.querySelectorAll(
      '.section-line > *, .topbar > *, #logout, .site-nav > *, .actions > *')) {
    const a=box(e), b=box(e.parentElement);
    if(a.width && (a.left<b.left-1 || a.right>b.right+1 ||
                   a.top<b.top-1 || a.bottom>b.bottom+1)) return e.outerHTML.slice(0,120);
  }
  const cards=document.querySelectorAll('#workspace-summary > .grid');
  if(cards.length===2 && box(cards[1]).top-box(cards[0]).bottom<12) return 'card spacing';
  return '';
}"""

with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=os.getenv("CHROMIUM_PATH"))
    page = browser.new_page(reduced_motion="reduce")
    page.route("**/*", serve)
    count = 0
    for site, paths in routes.items():
        base = root / ("public" if site == "public" else "subdomains/" + site)
        for path in paths:
            page.goto("http://localhost/" + path)
            if site == "app":
                page.wait_for_selector("#logout")
                if not path:
                    page.wait_for_selector("#workspace-summary .metric")
                if path == "findings/":
                    page.get_by_role("button", name="Export JSON").wait_for()
            for large in [False, True]:
                if large:
                    page.add_style_tag(content="html{font-size:24px}body{font-size:22px}.site-nav{font-size:21px!important}")
                for w in widths:
                    page.set_viewport_size(dict(width=w, height=900))
                    error = page.evaluate(check)
                    assert not error, (site, path, large, w, error)
                    count += 1
    print(f"{count} layout checks passed.")
