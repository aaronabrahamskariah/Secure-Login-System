// test.js - quick end-to-end test:  npm test
process.env.DB_FILE = ':memory:';
const app = require('./server');
const { generate } = require('otplib');

const server = app.listen(0, async () => {
  const base = `http://localhost:${server.address().port}`;
  let cookie = '';
  const results = [];
  const check = (name, cond) => { results.push(cond); console.log((cond ? 'PASS' : 'FAIL') + '  ' + name); };

  async function req(path, opts = {}) {
    const r = await fetch(base + path, { redirect: 'manual', ...opts,
      headers: { cookie, 'content-type': 'application/x-www-form-urlencoded', ...(opts.headers || {}) } });
    const set = r.headers.get('set-cookie');
    if (set) cookie = set.split(';')[0];
    return { status: r.status, loc: r.headers.get('location'), text: await r.text() };
  }
  const csrfOf = async (path) => (await req(path)).text.match(/name="_csrf" value="([^"]+)"/)[1];
  const post = async (path, data, from = path) => {
    const _csrf = await csrfOf(from);
    return req(path, { method: 'POST', body: new URLSearchParams({ _csrf, ...data }) });
  };

  try {
    let r = await req('/dashboard');
    check('dashboard blocked when logged out', r.status === 302 && r.loc === '/login');

    r = await post('/register', { username: 'a!', email: 'bad', password: 'weak', confirm: 'weak' });
    check('weak/invalid registration rejected', r.status === 400);

    r = await post('/register', { username: 'asha', email: 'asha@example.com', password: 'Str0ng#Pass1', confirm: 'Str0ng#Pass1' });
    check('valid registration accepted', r.status === 302);

    r = await req('/register', { method: 'POST', body: new URLSearchParams({ username: 'x' }) });
    check('POST without CSRF token rejected', r.status === 403);

    r = await post('/login', { username: "' OR '1'='1' --", password: "' OR '1'='1" }, '/login');
    check('SQL injection attempt rejected', r.status === 401 || r.status === 400);

    r = await post('/login', { username: 'asha', password: 'wrong' }, '/login');
    check('wrong password rejected', r.status === 401);

    r = await post('/login', { username: 'asha', password: 'Str0ng#Pass1' }, '/login');
    check('correct login works', r.status === 302 && r.loc === '/dashboard');

    r = await req('/dashboard');
    check('dashboard visible after login', r.status === 200 && r.text.includes('Welcome, asha'));

    r = await req('/2fa/setup');
    const secret = r.text.match(/<code>([A-Z2-7]+)<\/code>/)[1];
    r = await post('/2fa/setup', { token: '000000' }, '/2fa/setup');
    check('2FA setup rejects wrong code', r.status === 400);
    const secret2 = secret;
    r = await post('/2fa/setup', { token: await generate({ secret: secret2 }) }, '/2fa/setup');
    check('2FA enabled with correct code', r.status === 302);

    r = await post('/logout', {}, '/dashboard');
    check('logout works', r.status === 302 && r.loc === '/login');
    r = await req('/dashboard');
    check('dashboard blocked after logout', r.status === 302);

    r = await post('/login', { username: 'asha', password: 'Str0ng#Pass1' }, '/login');
    check('login with 2FA asks for code', r.loc === '/login/2fa');
    r = await req('/dashboard');
    check('no access after password only', r.status === 302);
    r = await post('/login/2fa', { token: '123456' }, '/login/2fa');
    check('wrong 2FA code rejected', r.status === 401);
    r = await post('/login/2fa', { token: await generate({ secret: secret2 }) }, '/login/2fa');
    check('correct 2FA code logs in', r.status === 302 && r.loc === '/dashboard');
    await post('/logout', {}, '/dashboard');

    for (let i = 0; i < 5; i++) await post('/login', { username: 'asha', password: 'bad' + i }, '/login');
    r = await post('/login', { username: 'asha', password: 'Str0ng#Pass1' }, '/login');
    check('account locked after 5 failures', r.status === 429);
  } catch (e) { console.log('ERROR', e); results.push(false); }
  console.log(results.every(Boolean) ? '\nAll tests passed' : '\nSome tests FAILED');
  server.close(); process.exit(results.every(Boolean) ? 0 : 1);
});
