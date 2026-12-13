import { randomUUID } from 'node:crypto';
import { query, transaction } from './database.js';
import { problem } from './member-github.js';

export async function savedRepositories(owner) {
  const rows = await query(`SELECT r.id,r.url,r.created_at,m.github_id,m.visibility,m.default_branch,
    m.archived,m.checked_at FROM repositories r LEFT JOIN repository_metadata m
    ON m.repository_id=r.id AND m.user_id=r.user_id WHERE r.user_id=? ORDER BY r.created_at DESC,r.id`, [owner]);
  return rows.map(r => ({ ...r, name: r.url.replace(/^https:\/\/github\.com\//, '') }));
}

export async function rememberRepository(owner, requestedURL, data, { referenceId = null, grantId = null } = {}) {
  return transaction(async q => {
    await q('SELECT id FROM users WHERE id=? FOR UPDATE', [owner]);
    if (grantId) {
      const [grant] = await q('SELECT link_id FROM github_member_links WHERE user_id=? AND link_id=? FOR UPDATE', [owner, grantId]);
      if (!grant) throw problem('GitHub access changed. Refresh the page and try again.', 409);
    }
    const matches = await q(`SELECT r.id,m.github_id FROM repositories r LEFT JOIN repository_metadata m
      ON m.repository_id=r.id WHERE r.user_id=? AND (r.id=? OR r.url=? OR r.url=? OR m.github_id=?) FOR UPDATE`,
      [owner, referenceId, requestedURL, data.url, data.id]);
    const existing = matches[0];
    if (referenceId && !matches.some(r => r.id === referenceId)) throw problem('That saved repository was removed.', 404);
    if (matches.length > 1 || (existing?.github_id && existing.github_id !== data.id))
      throw problem('The saved URL and GitHub repository ID now point to different records. Review your saved repositories before adding this one.', 409);
    const id = existing?.id || randomUUID();
    // Existing reference rows have a 120-character display column. The canonical URL preserves the full name.
    if (!existing) {
      const [count] = await q('SELECT COUNT(*) AS n FROM repositories WHERE user_id=?', [owner]);
      if (count.n >= 25) throw problem('Your workspace already has 25 repositories. Remove one before adding another.', 409);
      await q('INSERT INTO repositories(id,user_id,url,name) VALUES(?,?,?,?)', [id, owner, data.url, data.name.slice(0,120)]);
    } else {
      await q('UPDATE repositories SET url=?,name=? WHERE id=? AND user_id=?', [data.url, data.name.slice(0,120), id, owner]);
    }
    await q(`INSERT INTO repository_metadata(repository_id,user_id,github_id,visibility,default_branch,archived,checked_at)
      VALUES(?,?,?,?,?,?,UTC_TIMESTAMP()) ON DUPLICATE KEY UPDATE visibility=VALUES(visibility),default_branch=VALUES(default_branch),
      archived=VALUES(archived),checked_at=UTC_TIMESTAMP()`, [id, owner, data.id, data.visibility, data.branch, data.archived]);
    await q('INSERT INTO audit_events(user_id,action) VALUES(?,?)', [owner, 'repository.metadata_checked']);
    return id;
  });
}
