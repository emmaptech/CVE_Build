import test from 'node:test';
import assert from 'node:assert/strict';
import worker, { adminUrlOf } from '../cloudflare/worker.js';
import { fakeD1 } from './helpers/d1.mjs';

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
// GitHub가 주는 파일 모양(내용은 UTF-8을 base64로)과, 저장 요청에 실린 내용을 되읽는 함수
const b64 = (str) => Buffer.from(str, 'utf8').toString('base64');
const fileOf = (value, sha) => ({ content: b64(`${JSON.stringify(value, null, 2)}\n`), sha });
const sent = (put) => JSON.parse(Buffer.from(put.body.content, 'base64').toString('utf8'));

test('로그인하지 않으면 로그인 화면만 보이고 다른 주소는 막힌다', async () => {
  const page = await call('/');
  assert.equal(page.status, 200);
  const body = await page.text();
  assert.match(body, /name="password"/);
  assert.doesNotMatch(body, /id="list"/);
  assert.equal(page.headers.get('cache-control'), 'no-store');
  assert.match(page.headers.get('content-security-policy'), /frame-ancestors 'none'/);
  for (const path of ['/api/state', '/api/stats', '/api/runs', '/api/data/meta.json', '/api/data/featured.json']) assert.equal((await call(path)).status, 401, path);
  for (const path of ['/api/save', '/api/run']) assert.equal((await post(path, '{}')).status, 401, path);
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
  assert.equal((await post('/api/save', '{}', { cookie, origin: 'https://evil.example' })).status, 403);
  assert.equal((await post('/api/run', '{}', { cookie, origin: 'https://evil.example' })).status, 403);
  for (const missing of ['ADMIN_USER', 'ADMIN_PASSWORD', 'GITHUB_TOKEN']) {
    const res = await worker.fetch(new Request(`${ORIGIN}/login`, { method: 'POST', body: form('undefined', 'undefined'), headers: { origin: ORIGIN } }), { ...env, [missing]: undefined });
    assert.equal(res.status, 503, missing);
  }
});

test('회원 로그인 증명(/sso): 이 관리 페이지의 관리자로 적힌 회원만 바로 열어 준다', async (t) => {
  const SITE = 'https://emmaptech.github.io';
  const tokenOf = (claims) => `h.${btoa(JSON.stringify(claims)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')}.s`;
  const send = (token, origin = SITE) => post('/sso', new URLSearchParams({ token }), { origin });
  const str = (stringValue) => ({ stringValue });
  const docs = {
    'boss%40example.com': { fields: { urls: { mapValue: { fields: { 'emmaptech.github.io': str(`${ORIGIN}/`), 'other.example': str('https://other-admin.example') } } } } },
    'old%40example.com': { fields: { url: str(ORIGIN) } }, // 주소를 하나만 적던 옛 모양
    'company%40example.com': { fields: { url: str('https://company-admin.example') } }, // 같은 Firebase를 쓰는 다른 사이트의 관리자
    'mixed%40example.com': { fields: { url: str(ORIGIN), urls: { mapValue: { fields: { 'emmaptech.github.io': str('https://company-admin.example') } } } } },
    'empty%40example.com': { fields: {} },
  };
  const calls = fake(t, (url) => {
    const doc = docs[url.split('/admins/')[1]];
    return doc ? [200, doc] : [403, {}];
  });

  const boss = tokenOf({ email: 'Boss@Example.com' });
  const ok = await send(boss);
  assert.equal(ok.status, 200);
  assert.match(ok.headers.get('set-cookie'), /^session=\d+\.[0-9a-f]{64}; Max-Age=28800; Path=\/; HttpOnly; Secure; SameSite=Strict$/);
  assert.match(await ok.text(), /id="list"/);
  assert.equal(calls[0].url, 'https://firestore.googleapis.com/v1/projects/cve-board/databases/(default)/documents/admins/boss%40example.com');
  assert.equal(calls[0].headers.Authorization, `Bearer ${boss}`);
  assert.equal((await call('/api/nothing', { headers: { cookie: cookieOf(ok) } })).status, 404); // 받은 쿠키로 통과한다
  assert.equal((await send(tokenOf({ email: 'old@example.com' }))).status, 200);

  // 관리자 문서가 읽히더라도 거기 적힌 주소가 이 관리 페이지가 아니면 들어가지 못한다
  for (const email of ['company@example.com', 'mixed@example.com', 'empty@example.com']) {
    const res = await send(tokenOf({ email }));
    assert.equal(res.status, 403, email);
    assert.equal(res.headers.get('set-cookie'), null, email);
  }
  // Firestore가 읽기를 거절하면(관리자 문서가 없거나, 이메일이 확인되지 않았거나, 가짜 증명) 들어가지 못한다
  const no = await send(tokenOf({ email: 'member@example.com' }));
  assert.equal(no.status, 403);
  assert.equal(no.headers.get('set-cookie'), null);
  assert.match(await no.text(), /name="password"/);

  // 모양이 틀린 증명은 Firestore까지 가지 않는다
  const before = calls.length;
  for (const bad of ['', 'abc', 'a.b.c', tokenOf({}), tokenOf({ email: 'a/b@example.com' }), tokenOf({ email: 'no-at-sign' })]) assert.equal((await send(bad)).status, 403, bad);
  // 사이트가 아닌 곳에서 보낸 것, 사이트에서 보냈더라도 /sso가 아닌 것은 받지 않는다
  assert.equal((await send(boss, 'https://evil.example')).status, 403);
  assert.equal((await post('/login', form(env.ADMIN_USER, env.ADMIN_PASSWORD), { origin: SITE })).status, 403);
  assert.equal(calls.length, before);

  assert.equal(adminUrlOf(docs['mixed%40example.com'], 'emmaptech.github.io'), 'https://company-admin.example'); // 사이트별 주소가 먼저
  assert.equal(adminUrlOf(docs['mixed%40example.com'], 'elsewhere.example'), ORIGIN);
  assert.equal(adminUrlOf(undefined, 'x'), '');
});

test('로그인 잠금: 같은 곳에서 연달아 다섯 번 틀리면 맞는 비밀번호도 잠시 받지 않는다', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const DB = fakeD1();
  const tryLogin = async (password, ip) => {
    const pending = worker.fetch(new Request(`${ORIGIN}/login`, { method: 'POST', body: form(env.ADMIN_USER, password), headers: { origin: ORIGIN, 'cf-connecting-ip': ip } }), { ...env, DB });
    // 틀렸을 때 1초 기다리는 부분을 가짜 시계로 넘긴다. 응답이 나올 때까지 시계를 계속 돌린다.
    let done = false;
    pending.then(() => (done = true), () => (done = true));
    while (!done) {
      await new Promise((r) => setImmediate(r));
      t.mock.timers.tick(1000);
    }
    return pending;
  };
  for (let i = 0; i < 5; i++) assert.equal((await tryLogin('wrong', '203.0.113.5')).status, 401);
  const blocked = await tryLogin(env.ADMIN_PASSWORD, '203.0.113.5');
  assert.equal(blocked.status, 429);
  assert.equal(blocked.headers.get('set-cookie'), null);
  assert.match(await blocked.text(), /15분 뒤/);
  assert.equal((await tryLogin(env.ADMIN_PASSWORD, '203.0.113.9')).status, 303); // 다른 곳에서는 그대로 된다
  // 시간이 지나면(기록이 15분보다 오래되면) 풀린다
  await DB.prepare('UPDATE logins SET at = at - ?1').bind(16 * 60000).run();
  assert.equal((await tryLogin(env.ADMIN_PASSWORD, '203.0.113.5')).status, 303);
});

const CONFIG = { watchTypes: ['rce'], featuredWindowDays: 7, retentionDays: 90, translateTiers: [1, 2], translatePerRun: 40, statsUrl: 'https://stats.example.test' };
// 가짜 저장소: 파일 셋을 들고 있다가 읽기·저장 요청에 GitHub처럼 답한다.
function repo(t, files) {
  let n = 1;
  return fake(t, (url, init) => {
    const path = url.split('/contents/')[1]?.split('?')[0];
    if (!path) return [404, {}];
    if (init.method !== 'PUT') return files[path] ? [200, fileOf(files[path].value, files[path].sha)] : [404, {}];
    const body = JSON.parse(init.body);
    if ((files[path]?.sha ?? undefined) !== body.sha) return [409, { message: 'does not match' }];
    files[path] = { value: JSON.parse(Buffer.from(body.content, 'base64').toString('utf8')), sha: `new-${n++}` };
    return [200, { content: { sha: files[path].sha } }];
  });
}

test('설정 읽기: 파일 셋을 한꺼번에 주고, 아직 없는 파일은 빈 값으로 준다', async (t) => {
  const cookie = await signIn();
  const calls = repo(t, { 'hidden.json': { value: ['CVE-2026-1111'], sha: 'h1' }, 'config.json': { value: CONFIG, sha: 'c1' } });
  const res = await call('/api/state', { headers: { cookie } });
  assert.deepEqual(await res.json(), {
    hidden: { value: ['CVE-2026-1111'], sha: 'h1' },
    admin: { value: { notice: { text: '', level: 'info' }, pinned: [], notes: {}, tiers: {}, appliance: { add: [], skip: [] } }, sha: null },
    config: { value: CONFIG, sha: 'c1' },
  });
  assert.deepEqual(calls.map((c) => c.url).sort(), ['admin', 'config', 'hidden'].map((n) => `https://api.github.com/repos/emmaptech/CVE_Build/contents/${n}.json?ref=main`));
  assert.equal(calls[0].headers.Authorization, 'Bearer test-token');
  t.mock.restoreAll();
  fake(t, () => [500, {}]);
  assert.equal((await call('/api/state', { headers: { cookie } })).status, 502);
});

test('저장: 값을 다듬어 저장소에 쓰고, 그사이 바뀌었으면 409를 알린다', async (t) => {
  const cookie = await signIn();
  const files = { 'hidden.json': { value: ['CVE-2026-1111'], sha: 'h1' }, 'config.json': { value: CONFIG, sha: 'c1' } };
  const calls = repo(t, files);
  const save = (body) => post('/api/save', JSON.stringify(body), { cookie });

  // 숨김 목록
  const hidden = await save({ file: 'hidden', value: ['CVE-2026-2222', 'CVE-2026-1111', 'CVE-2026-2222'], sha: 'h1' });
  assert.deepEqual(await hidden.json(), { value: ['CVE-2026-1111', 'CVE-2026-2222'], sha: 'new-1' });
  assert.equal(calls.at(-1).method, 'PUT');
  assert.equal(calls.at(-1).url, 'https://api.github.com/repos/emmaptech/CVE_Build/contents/hidden.json');
  assert.equal(calls.at(-1).body.branch, 'main');
  assert.deepEqual(sent(calls.at(-1)), ['CVE-2026-1111', 'CVE-2026-2222']);
  assert.equal((await save({ file: 'hidden', value: [], sha: 'h1' })).status, 409); // 옛 판을 들고 저장

  // 공지·고정·메모·등급: 파일이 아직 없으면 새로 만든다(sha 없이). 한글이 깨지지 않는다.
  const admin = await save({ file: 'admin', value: { notice: { text: ' 12월 20일  서버 점검 ', level: 'warn' }, pinned: ['CVE-2026-1111', 'x'], notes: { 'CVE-2026-1111': '패치 예정' }, tiers: { 'CVE-2026-1111': 1, 'CVE-2026-2222': 9 }, appliance: { add: ['Hikvision'] }, extra: '<script>' }, sha: null });
  const cleaned = { notice: { text: '12월 20일 서버 점검', level: 'warn' }, pinned: ['CVE-2026-1111'], notes: { 'CVE-2026-1111': '패치 예정' }, tiers: { 'CVE-2026-1111': 1 }, appliance: { add: ['hikvision'], skip: [] } };
  assert.deepEqual(await admin.json(), { value: cleaned, sha: 'new-2' });
  assert.equal('sha' in calls.at(-1).body, false);
  assert.deepEqual(sent(calls.at(-1)), cleaned);
  assert.deepEqual(files['admin.json'].value, cleaned);

  // 설정: 저장소에 있는 값을 바탕으로 고친다. 관리 페이지가 다루지 않는 항목(집계 주소)은 바꾸지 못한다.
  const config = await save({ file: 'config', value: { watchTypes: ['dos', 'auth'], featuredWindowDays: 10, retentionDays: 9999, translateTiers: [], translatePerRun: 5, statsUrl: 'https://evil.example' }, sha: 'c1' });
  const expected = { ...CONFIG, watchTypes: ['auth', 'dos'], featuredWindowDays: 10, translateTiers: [], translatePerRun: 5 };
  assert.deepEqual(await config.json(), { value: expected, sha: 'new-3' });
  assert.deepEqual(sent(calls.at(-1)), expected);
  assert.equal((await save({ file: 'config', value: { featuredWindowDays: 3 }, sha: 'c1' })).status, 409);
  assert.equal(files['config.json'].value.featuredWindowDays, 10);

  // 모양이 틀린 요청은 GitHub까지 가지 않는다
  const before = calls.length;
  for (const bad of [null, {}, { file: 'other', value: [], sha: 'a' }, { file: '__proto__', value: [], sha: 'a' }, { file: 'hidden', value: 'x', sha: 'a' }, { file: 'hidden', value: ['<script>'], sha: 'a' }, { file: 'hidden', value: [1], sha: 'a' }, { file: 'hidden', value: [] }, { file: 'admin', value: 'x', sha: null }])
    assert.equal((await save(bad)).status, 400, JSON.stringify(bad));
  assert.equal(calls.length, before);
});

test('지금 갱신·다시 가져오기·실행 기록·데이터 전달·예약 실행', async (t) => {
  const cookie = await signIn();
  const calls = fake(t, (url) => {
    if (url.includes('/dispatches')) return [204, null];
    if (url.includes('/runs')) return [200, { workflow_runs: [{ created_at: '2026-12-14T11:00:20Z', event: 'workflow_dispatch', status: 'completed', conclusion: 'success', html_url: 'https://github.com/x/actions/runs/1', actor: { login: 'someone' } }] }];
    return [200, { ok: true }];
  });
  const DISPATCH = 'https://api.github.com/repos/emmaptech/CVE_Build/actions/workflows/update.yml/dispatches';
  const run = (body) => post('/api/run', JSON.stringify(body), { cookie });

  assert.deepEqual(await (await run({})).json(), { cves: [] });
  assert.equal(calls.at(-1).url, DISPATCH);
  assert.deepEqual(calls.at(-1).body, { ref: 'main' });
  assert.deepEqual(await (await run({ cves: ' cve-2026-22222, CVE-2026-11111 그리고 CVE-2026-22222' })).json(), { cves: ['CVE-2026-11111', 'CVE-2026-22222'] });
  assert.deepEqual(calls.at(-1).body, { ref: 'main', inputs: { cves: 'CVE-2026-11111 CVE-2026-22222' } });
  const before = calls.length;
  assert.equal((await run({ cves: '번호가 아닌 글 $(rm -rf)' })).status, 400); // 번호가 없으면 실행하지 않는다
  assert.equal(calls.length, before);

  assert.deepEqual(await (await call('/api/runs', { headers: { cookie } })).json(), { runs: [{ at: '2026-12-14T11:00:20Z', event: 'workflow_dispatch', status: 'completed', conclusion: 'success', url: 'https://github.com/x/actions/runs/1' }] });
  assert.deepEqual(await (await call('/api/data/meta.json', { headers: { cookie } })).json(), { ok: true });
  assert.match(calls.at(-1).url, /^https:\/\/emmaptech\.github\.io\/CVE_Build\/data\/meta\.json\?t=\d+$/);
  await worker.scheduled({}, env);
  assert.equal(calls.at(-1).url, DISPATCH);
  assert.deepEqual(calls.at(-1).body, { ref: 'main' });
  t.mock.restoreAll();
  fake(t, () => [403, { message: 'no' }]);
  await assert.rejects(worker.scheduled({}, env), /GitHub 403/);
  assert.equal((await run({})).status, 502);
});

test('접속 현황: 날짜별 방문자와 지금 접속 중인 사람', async () => {
  const cookie = await signIn();
  const get = (DB) => worker.fetch(new Request(`${ORIGIN}/api/stats`, { headers: { cookie } }), { ...env, DB });
  assert.deepEqual(await (await get(undefined)).json(), { off: true }); // 데이터베이스를 연결하지 않았을 때

  const DB = fakeD1();
  const now = Date.now();
  const kst = (t) => new Date(t + 9 * 3600e3).toISOString().slice(0, 10);
  const visit = (day, vid, uid, views) => DB.prepare('INSERT INTO visits (day, vid, uid, views, first, last) VALUES (?1, ?2, ?3, ?4, 0, 0)').bind(day, vid, uid, views).run();
  const here = (vid, uid, name, page, since, seen) => DB.prepare('INSERT INTO presence (vid, uid, name, page, since, seen) VALUES (?1, ?2, ?3, ?4, ?5, ?6)').bind(vid, uid, name, page, since, seen).run();
  await visit(kst(now), 'a', 'u1', 3);
  await visit(kst(now), 'b', 'u1', 2); // 같은 회원이 기기 두 대로
  await visit(kst(now), 'c', null, 1);
  await visit(kst(now - 864e5), 'a', null, 4);
  await visit(kst(now - 40 * 864e5), 'old', null, 9); // 30일보다 오래된 것은 빼고 준다
  await here('a', 'u1', '김관리', 'board', now - 600000, now - 5000);
  await here('c', null, null, 'dashboard:watch', now - 30000, now - 20000);
  await here('gone', 'u2', '나간사람', 'index', now - 900000, now - 200000); // 2분 30초 넘게 소식이 없으면 접속 중이 아니다

  const out = await (await get(DB)).json();
  assert.equal(out.today, kst(now));
  assert.deepEqual(out.days, [
    { day: kst(now), visitors: 3, members: 1, views: 6 },
    { day: kst(now - 864e5), visitors: 1, members: 0, views: 4 },
  ]);
  assert.deepEqual(out.online, [
    { name: '김관리', member: true, page: 'board', since: now - 600000, seen: now - 5000 },
    { name: null, member: false, page: 'dashboard:watch', since: now - 30000, seen: now - 20000 },
  ]);
  assert.equal(JSON.stringify(out).includes('u1'), false); // 회원 번호는 내보내지 않는다
});

test('관리 화면의 스크립트: 문법이 맞고, 밖에서 온 글을 HTML로 넣지 않는다', async () => {
  const page = await (await call('/', { headers: { cookie: await signIn() } })).text();
  const script = /<script nonce="[0-9a-f-]{36}">([\s\S]*?)<\/script>/.exec(page)[1];
  assert.doesNotThrow(() => new Function(script));
  assert.doesNotMatch(script, /innerHTML|insertAdjacentHTML|document\.write|eval\(/);
  for (const id of ['save', 'status', 'online', 'days', 'runs', 'run', 'refetch', 'cves', 'q', 'only', 'add', 'add-id', 'list', 'notice', 'types', 'window', 'retention', 'tr-tiers', 'per-run', 'ap-add', 'ap-skip']) assert.match(page, new RegExp(`id="${id}"`), id);
});
