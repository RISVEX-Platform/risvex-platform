'use strict';
(async () => {
  const status = document.getElementById('setup-status');
  const start = document.getElementById('start');
  const install = document.getElementById('install');
  const params = new URLSearchParams(location.search);
  const callback = params.has('code') || params.has('state');
  if (callback) {
    history.replaceState(null, '', location.pathname);
    start.hidden = true;
    status.textContent = 'Finishing registration…';
  }
  let csrf;
  async function send(action, data) {
    const r = await fetch('/api/admin/github/registration/' + action, {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
      body: JSON.stringify(data)
    });
    const result = await r.json();
    if (!r.ok) throw Error(result.error || 'Registration could not be completed.');
    return result;
  }
  start.disabled = true;
  try {
    const session = await fetch('/api/bootstrap', { credentials:'same-origin' });
    if (!session.ok) throw Error('The account service is unavailable. Try again shortly.');
    csrf = (await session.json()).csrf;
    if (callback) {
      const result = await send('complete', { code:params.get('code'), state:params.get('state') });
      status.textContent = 'App registered. Choose the repositories that can use RISVEX.';
      install.href = result.installURL;
      install.hidden = false;
    } else {
      start.disabled = false;
      start.onclick = async () => {
        start.disabled = true;
        try {
          const result = await send('start', {});
          const form = document.createElement('form');
          form.method = 'post';
          form.action = result.action;
          const input = document.createElement('input');
          input.type = 'hidden'; input.name = 'manifest'; input.value = JSON.stringify(result.manifest);
          form.append(input); document.body.append(form); form.submit();
        } catch (error) { status.textContent = error.message; start.disabled = false; }
      };
    }
  } catch (error) { status.textContent = error.message; }
})();
