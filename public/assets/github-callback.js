'use strict';
(async () => {
  const result = document.querySelector('#github-result');
  const params = new URLSearchParams(location.search);
  history.replaceState(null, '', location.pathname);
  if (params.has('error') || !params.get('state') || !params.get('code')) {
    result.textContent = 'Authorization was not completed. Return to Repositories to try again.';
    return;
  }
  try {
    // A fresh same-origin request sends the existing Strict session cookie after GitHub's cross-site navigation.
    const bootstrap = await fetch('/api/bootstrap', { credentials: 'same-origin', cache: 'no-store', signal: AbortSignal.timeout(15000) });
    if (!bootstrap.ok) throw Error('Could not confirm your RISVEX session. Please sign in and try again.');
    const { csrf } = await bootstrap.json();
    const response = await fetch('/api/account/github/complete', {
      method: 'POST', credentials: 'same-origin', cache: 'no-store', signal: AbortSignal.timeout(30000),
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
      body: JSON.stringify({ code: params.get('code'), state: params.get('state') })
    });
    const data = await response.json();
    if (!response.ok) throw Error(data.error || 'GitHub authorization could not be completed.');
    location.replace('https://app.risvex.io/repositories/');
  } catch (error) { result.textContent = error.message; }
})();
