import test from 'node:test';import assert from 'node:assert/strict';import inject from 'light-my-request';
test('report requests are parsed once before service readiness check',async()=>{process.env.NODE_ENV='test';const {app}=await import('../server.js');const r=await inject(app,{method:'POST',url:'/api/account/findings/import',headers:{'content-type':'application/json'},payload:JSON.stringify({report:{results:[]}})});assert.equal(r.statusCode,503);assert.match(r.json().error,/starting/);});

test('CI intake requires a workflow identity before creating a browser session', async () => {
  process.env.NODE_ENV='test';
  const {app}=await import('../server.js');
  const r=await inject(app,{method:'POST',url:'/api/integrations/github/ci',
    headers:{'content-type':'application/json'},payload:'{}'});
  assert.equal(r.statusCode,401);
  assert.equal(r.headers['set-cookie'],undefined);
  assert.match(r.json().error,/GitHub Actions identity/);
});
