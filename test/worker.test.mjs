import test from 'node:test';
import assert from 'node:assert/strict';
import worker from '../cloudflare/worker.js';

const ORIGIN = 'https://admin.example.test';
const env = { GITHUB_TOKEN: 'test-token', ADMIN_USER: 'manager', ADMIN_PASSWORD: 'test-only-password' };
const call = (path, init = {}) => worker.fetch(new Request(ORIGIN + path, init), env);
const post = (path, body, headers = {}) => call(path, { method: 'POST', body, headers: { origin: ORIGIN, ...headers } });
const form = (user, password) => new URLSearchParams({ user, password });
const cookieOf = (res) => res.headers.get('set-cookie').split(';')[0];
const signIn = async () => cookieOf(await post('/login', form(env.ADMIN_USER, env.ADMIN_PASSWORD)));

// 가짜 GitHub·사이트: 요청을 기록하고 handler(주소, 요청)가 준 응답을 돌려준다.
function fake(t, handler) {
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (url, init = {}) => {
    calls.push({ url: String(url), method: init.method || 'GET', headers: init.headers || {}, body: init.body ? JSON.parse(init.body) : undefined });
    const [status, body] = handler(String(url), init);
    return new Response(status === 204 ? null : JSON.stringify(body), { status });
  });
  return calls;
}
const fileOf = (list, sha) => ({ content: btoa(`${JSON.stringify(list, null, 2)}\n`), sha });

test('로그인하지 않으면 로그인 화면만 보이고 다른 주소는 막힌다', async () => {
  const page = await call('/');
  assert.equal(page.status, 200);
  const body = await page.text();
  assert.match(body, /name="password"/);
  assert.doesNotMatch(body, /id="list"/);
  assert.equal(page.headers.get('cache-control'), 'no-store');
  assert.match(page.headers.get('content-security-policy'), /frame-ancestors 'none'/);
  for (const path of ['/api/hidden', '/api/data/meta.json', '/api/data/featured.json']) assert.equal((await call(path)).status, 401, path);
  assert.equal((await post('/api/hidden', JSON.stringify({ hidden: [], sha: 'a' }))).status, 401);
});

test('로그인: 틀리면 401, 맞으면 쿠키를 주고 관리 화면이 열린다', async () => {
  for (const [user, password] of [['manager', 'wrong'], ['other', env.ADMIN_PASSWORD], ['', '']]) {
    const res = await post('/login', form(user, password));
    assert.equal(res.status, 401);
    assert.equal(res.headers.get('set-cookie'), null);
  }
  const res = await post('/login', form(env.ADMIN_USER, env.ADMIN_PASSWORD));
  assert.equal(res.status, 303);
  assert.match(res.headers.get('set-cookie'), /^session=\d+\.[0-9a-f]{64}; Max-Age=28800; Path=\/; HttpOnly; Secure; SameSite=Strict$/);
  const page = await call('/', { headers: { cookie: cookieOf(res) } });
  assert.match(await page.text(), /id="list"/);
});

test('로그인 표: 고친 것, 기간이 지난 것, 비밀번호를 바꾸기 전의 것은 받지 않는다', async () => {
  const cookie = await signIn();
  const [exp, sig] = cookie.slice('session='.length).split('.');
  const at = (c, e = env) => worker.fetch(new Request(`${ORIGIN}/api/nothing`, { headers: { cookie: c } }), e);
  assert.equal((await at(cookie)).status, 404); // 통과하면 없는 주소(404), 막히면 401
  assert.equal((await at(`session=${Number(exp) + 1}.${sig}`)).status, 401);
  assert.equal((await at(`session=${exp}.${'0'.repeat(64)}`)).status, 401);
  assert.equal((await at(`session=1.${sig}`)).status, 401);
  assert.equal((await at(cookie, { ...env, ADMIN_PASSWORD: 'changed' })).status, 401);
  assert.equal((await at(`other=1; ${cookie}`)).status, 404);
});

test('다른 사이트에서 보낸 요청과 시크릿이 빈 Worker는 받지 않는다', async () => {
  const cookie = await signIn();
  assert.equal((await call('/login', { method: 'POST', body: form(env.ADMIN_USER, env.ADMIN_PASSWORD) })).status, 403);
  assert.equal((await post('/api/hidden', '{}', { cookie, origin: 'https://evil.example' })).status, 403);
  for (const missing of ['ADMIN_USER', 'ADMIN_PASSWORD', 'GITHUB_TOKEN']) {
    const res = await worker.fetch(new Request(`${ORIGIN}/login`, { method: 'POST', body: form('undefined', 'undefined'), headers: { origin: ORIGIN } }), { ...env, [missing]: undefined });
    assert.equal(res.status, 503, missing);
  }
});

test('숨김 목록: 읽고, 정리해서 저장하고, 그사이 바뀌었으면 409를 알린다', async (t) => {
  const cookie = await signIn();
  const calls = fake(t, (url, init) => {
    if (init.method !== 'PUT') return [200, fileOf(['CVE-2026-1111'], 'sha-1')];
    return JSON.parse(init.body).sha === 'sha-1' ? [200, { content: { sha: 'sha-2' } }] : [409, { message: 'does not match' }];
  });
  const read = await call('/api/hidden', { headers: { cookie } });
  assert.deepEqual(await read.json(), { hidden: ['CVE-2026-1111'], sha: 'sha-1' });
  assert.equal(calls[0].url, 'https://api.github.com/repos/emmaptech/CVE_Build/contents/hidden.json?ref=main');
  assert.equal(calls[0].headers.Authorization, 'Bearer test-token');

  const save = (body) => post('/api/hidden', JSON.stringify(body), { cookie });
  const saved = await save({ hidden: ['CVE-2026-2222', 'CVE-2026-1111', 'CVE-2026-2222'], sha: 'sha-1' });
  assert.deepEqual(await saved.json(), { hidden: ['CVE-2026-1111', 'CVE-2026-2222'], sha: 'sha-2' });
  const put = calls.at(-1);
  assert.equal(put.method, 'PUT');
  assert.equal(put.body.branch, 'main');
  assert.deepEqual(JSON.parse(atob(put.body.content)), ['CVE-2026-1111', 'CVE-2026-2222']);

  assert.equal((await save({ hidden: [], sha: 'old' })).status, 409);
  const before = calls.length;
  for (const bad of [{ hidden: 'x', sha: 'a' }, { hidden: ['<script>'], sha: 'a' }, { hidden: [1], sha: 'a' }, { hidden: [] }, null]) assert.equal((await save(bad)).status, 400);
  assert.equal(calls.length, before); // 잘못된 요청은 GitHub까지 가지 않는다
});

test('데이터 전달과 예약 실행', async (t) => {
  const cookie = await signIn();
  const calls = fake(t, (url) => (url.includes('/dispatches') ? [204, null] : [200, { ok: true }]));
  assert.deepEqual(await (await call('/api/data/meta.json', { headers: { cookie } })).json(), { ok: true });
  assert.match(calls[0].url, /^https:\/\/emmaptech\.github\.io\/CVE_Build\/data\/meta\.json\?t=\d+$/);
  await worker.scheduled({}, env);
  assert.equal(calls[1].url, 'https://api.github.com/repos/emmaptech/CVE_Build/actions/workflows/update.yml/dispatches');
  assert.deepEqual(calls[1].body, { ref: 'main' });
  t.mock.restoreAll();
  fake(t, () => [403, { message: 'no' }]);
  await assert.rejects(worker.scheduled({}, env), /GitHub 403/);
});
