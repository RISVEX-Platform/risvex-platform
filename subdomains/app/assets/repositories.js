'use strict';

async function repositoriesView() {
  const content = document.querySelector('#content');
  content.innerHTML = `<div class="hero-row"><div><h1>Repositories</h1>
    <p>Choose the GitHub repositories you want to follow in this workspace.</p></div></div>
    <div id="repo-workspace" aria-busy="true"><p role="status">Loading repositories…</p></div>`;
  if (!account) return;
  const root = document.querySelector('#repo-workspace');
  const current = () => root.isConnected;
  const base = '/api/account/github';
  let state;
  const notice = (text, error = false) => {
    if (!current()) return;
    const box = root.querySelector('[data-status]');
    box.textContent = text;
    box.classList.toggle('error', error);
  };
  async function action(button, task) {
    button.disabled = true;
    try { await task(); }
    catch (error) { notice(error.message, true); }
    finally { if (button.isConnected) button.disabled = false; }
  }

  function savedRows(rows) {
    if (!rows.length) return '<p>Your saved repositories will appear here.</p>';
    return `<div class="tablewrap"><table><thead><tr><th scope="col">Repository</th><th scope="col">Visibility</th>
      <th scope="col">Default branch</th><th scope="col">Last checked (UTC)</th><th scope="col">Actions</th></tr></thead>
      <tbody>${rows.map(row => {
        const id = esc(row.id);
        return `<tr><td><a href="${esc(row.url)}" target="_blank" rel="noopener noreferrer">${esc(row.name)}</a>
          ${row.archived ? '<small>Archived</small>' : ''}</td><td>${esc(row.visibility || 'Unverified reference')}</td>
          <td>${esc(row.default_branch || '—')}</td><td>${esc(row.checked_at || '—')}</td>
          <td class="row-actions"><a class="text-link" href="/findings/?repo=${encodeURIComponent(row.id)}">Findings</a> <button class="secondary" data-refresh="${id}" aria-label="Check ${esc(row.name)} on GitHub">Check</button>
          <button class="secondary" data-remove="${id}" aria-label="Remove ${esc(row.name)} from workspace">Remove</button></td></tr>`;
      }).join('')}</tbody></table></div>`;
  }

  function connection() {
    if (!state.available) return `<p>Public repositories are ready. An administrator can enable private repositories in GitHub settings.</p>
      ${account.administrator ? '<a class="text-link" href="https://risvex.io/admin/#github">Set up GitHub access</a>' : ''}`;
    const install = `<a class="text-link" target="_blank" rel="noopener noreferrer" href="${esc(state.installURL)}">Choose repositories on GitHub ↗</a>`;
    if (!state.login) return `<p>Authorize your GitHub account to choose private repositories.</p>
      <div class="toolbar"><button data-connect>Connect GitHub</button>${install}</div>`;
    return `<p>Connected as <strong>${esc(state.login)}</strong>.</p>
      <div class="toolbar"><button data-browse>Browse repositories</button>${install}</div>
      <details><summary>Manage connection</summary><p>Disconnect to delete the access credential stored by RISVEX.</p>
      <div class="toolbar"><button class="secondary" data-connect>Reauthorize</button>
      <button class="secondary" data-disconnect>Disconnect GitHub</button>
      <a class="text-link" href="https://github.com/settings/apps/authorizations" target="_blank" rel="noopener noreferrer">Manage GitHub permissions ↗</a></div></details>`;
  }

  async function load() {
    const next = await api(base + '/');
    if (!current()) return;
    state = next;
    account.repositories = state.repositories;
    root.setAttribute('aria-busy', 'false');
    root.innerHTML = `<div class="grid two"><section class="panel"><h2>Add a repository</h2>
      <form data-add><label>GitHub repository URL<input type="url" name="url" required maxlength="300" placeholder="https://github.com/owner/project"></label>
      ${state.login ? '<label>GitHub access<select name="access"><option value="public">Public</option><option value="member">My authorized repositories</option></select></label>' : ''}
      <button>Check and add</button></form></section><section class="panel"><h2>GitHub account</h2>
      ${connection()}</section></div><div data-status role="status" aria-live="polite" class="message"></div>
      <section class="panel" data-picker hidden></section><section class="panel"><h2>Saved repositories</h2>
      ${savedRows(state.repositories)}</section>`;
    const form = root.querySelector('[data-add]');
    form.onsubmit = e => { e.preventDefault(); action(e.submitter, async () => {
      const result = await api(base + '/repositories', 'POST', Object.fromEntries(new FormData(form)));
      await load(); notice(result.message);
    }); };
    root.querySelector('[data-connect]')?.addEventListener('click', e => action(e.currentTarget, async () => {
      const result = await api(base + '/start', 'POST', {});
      if (current()) location.assign(result.authorizeURL);
    }));
    root.querySelector('[data-disconnect]')?.addEventListener('click', e => action(e.currentTarget, async () => {
      const result = await api(base + '/disconnect', 'POST', {});
      await load(); notice(result.message);
    }));
    root.querySelector('[data-browse]')?.addEventListener('click', e => action(e.currentTarget, () => browse(null, 1)));
    root.querySelectorAll('[data-refresh]').forEach(button => button.onclick = () => action(button, async () => {
      const row = state.repositories.find(r => r.id === button.dataset.refresh);
      const access = state.login && row.visibility !== 'public' ? 'member' : 'public';
      const result = await api(base + '/repositories/' + row.id + '/refresh', 'POST', { access });
      await load(); notice(result.message);
    }));
    root.querySelectorAll('[data-remove]').forEach(button => button.onclick = () => action(button, async () => {
      await api('/api/account/repositories/' + button.dataset.remove, 'DELETE', {});
      await load(); notice('Repository removed from this workspace.');
    }));
  }

  async function browse(installation, page) {
    const picker = root.querySelector('[data-picker]');
    picker.hidden = false;
    picker.textContent = 'Loading from GitHub…';
    const endpoint = installation ? '/installations/' + installation.id + '/repositories' : '/installations';
    try {
      const list = await api(base + endpoint + '?page=' + page);
      if (!picker.isConnected) return;
      const buttons = list.items.map((item, index) => `<button class="secondary" data-item="${index}">
        ${esc(item.name)}${installation ? ' · ' + esc(item.visibility) : ''}</button>`).join('');
      picker.innerHTML = `<h2>${installation ? esc(installation.name) + ' repositories' : 'Choose a GitHub installation'}</h2>
        <p>${installation ? 'Select a repository to save it to your workspace.' : 'Choose the account or organization where the GitHub App is installed.'}</p>
        <div class="toolbar">${buttons || 'GitHub returned no entries on this page.'}</div><div class="toolbar">
        ${installation ? '<button class="secondary" data-back>All installations</button>' : ''}
        ${page > 1 ? '<button class="secondary" data-prev>Previous page</button>' : ''}
        ${list.more ? '<button class="secondary" data-next>Next page</button>' : ''}</div>`;
      for (const button of picker.querySelectorAll('[data-item]')) button.onclick = () => action(button, async () => {
        const item = list.items[Number(button.dataset.item)];
        if (!installation) return browse(item, 1);
        const saved = await api(base + '/repositories', 'POST', { url: item.url, access: 'member' });
        await load(); notice(saved.message);
      });
      for (const [key, target, number] of [['back', null, 1], ['prev', installation, page - 1], ['next', installation, page + 1]]) {
        const button = picker.querySelector('[data-' + key + ']');
        if (button) button.onclick = () => action(button, () => browse(target, number));
      }
    } catch (error) { if (picker.isConnected) picker.textContent = error.message; }
  }

  try { await load(); } catch (error) {
    if (current()) { root.setAttribute('aria-busy', 'false'); root.textContent = error.message; }
  }
}
