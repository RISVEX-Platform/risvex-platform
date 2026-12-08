'use strict';
(async () => {
  const result = document.querySelector('#github-result');
  const params = new URLSearchParams(location.search);
  history.replaceState(null, '', location.pathname);
  const state = params.get('state');
  const code = params.get('code');
  const denied = params.get('error') === 'access_denied';
  if (!state || (!denied && (params.has('error') || !code))) {
    result.textContent = denied ? 'GitHub authorization canceled.' : 'GitHub could not finish this request. Start a new connection from Repositories.';
    return;
  }
  try {
    // A fresh same-origin request sends the existing Strict session cookie after GitHub's cross-site navigation.
    const bootstrap = await fetch('/api/bootstrap', { credentials: 'same-origin', cache: 'no-store', signal: AbortSignal.timeout(15000) });
    if (!bootstrap.ok) throw Error('Could not confirm your RISVEX session. Please sign in and try again.');
    const { csrf } = await bootstrap.json();
    const endpoint = denied ? 'cancel' : 'complete';
    const response = await fetch('/api/account/github/' + endpoint, {
      method: 'POST', credentials: 'same-origin', cache: 'no-store', signal: AbortSignal.timeout(30000),
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
      body: JSON.stringify(denied ? { state } : { code, state })
    });
    if (!response.ok) {
      const data = await response.json().catch(() => null);
      throw Error(data?.error || 'GitHub authorization could not be completed.');
    }
    if (denied) {
      result.textContent = 'GitHub authorization canceled. You can return to your workspace.';
      return;
    }
    location.replace('https://app.risvex.io/repositories/');
  } catch (error) { result.textContent = error.message; }
})();
