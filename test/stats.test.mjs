import test from 'node:test';
import assert from 'node:assert/strict';
import worker, { hit } from '../cloudflare/stats.js';
import { fakeD1 } from './helpers/d1.mjs';

const SITE = 'https://emmaptech.github.io';
const URL_HIT = 'https://stats.example.test/hit';
const V1 = '11111111-1111-4111-8111-111111111111';
const V2 = '22222222-2222-4222-8222-222222222222';
const T0 = Date.parse('2026-12-14T03:00:00Z'); // 한국 시간 12월 14일 정오
const tokenOf = (claims) => `h.${Buffer.from(JSON.stringify(claims)).toString('base64url')}.s`;
const send = (DB, body, now) => hit(new Request(URL_HIT, { method: 'POST', body: typeof body === 'string' ? body : JSON.stringify(body) }), { DB }, now);
// 가짜 Firestore: 주어진 회원 번호의 증명만 진짜로 쳐 준다.
function firestore(t, good) {
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (url, init = {}) => {
    calls.push({ url: String(url), auth: init.headers?.Authorization });
    const uid = String(url).split('/users/')[1];
    return new Response('{}', { status: good[uid] ?? 403 });
  });
  return calls;
}

test('방문 집계: 화면을 열 때마다 조회 1회, 1분마다의 알림은 세지 않는다', async () => {
  const DB = fakeD1();
  assert.equal((await send(DB, { vid: V1, page: 'index', view: true, anon: true }, T0)).status, 204);
  await send(DB, { vid: V1, page: 'index', view: false }, T0 + 60000);
  await send(DB, { vid: V1, page: 'board', view: true, anon: true }, T0 + 90000);
  await send(DB, { vid: V2, page: 'dashboard:watch', view: false }, T0 + 95000); // 알림만 와도 방문자로는 센다
  assert.deepEqual(DB.rows('SELECT day, vid, uid, views, first, last FROM visits ORDER BY vid'), [
    { day: '2026-12-14', vid: V1, uid: null, views: 2, first: T0, last: T0 + 90000 },
    { day: '2026-12-14', vid: V2, uid: null, views: 0, first: T0 + 95000, last: T0 + 95000 },
  ]);
  // 날짜가 바뀌면(한국 시간 자정) 새 줄
  await send(DB, { vid: V1, page: 'index', view: true, anon: true }, Date.parse('2026-12-14T15:00:01Z'));
  assert.deepEqual(DB.rows('SELECT day, views FROM visits WHERE vid = ?1 ORDER BY day', V1), [{ day: '2026-12-14', views: 2 }, { day: '2026-12-15', views: 1 }]);
});

test('접속 중: 보고 있는 화면과 접속한 시각. 한동안 끊겼다 오면 새 접속으로 본다', async () => {
  const DB = fakeD1();
  const presence = () => DB.rows('SELECT page, since, seen FROM presence WHERE vid = ?1', V1)[0];
  await send(DB, { vid: V1, page: 'index', view: true, anon: true }, T0);
  await send(DB, { vid: V1, page: 'board', view: true, anon: true }, T0 + 60000);
  assert.deepEqual(presence(), { page: 'board', since: T0, seen: T0 + 60000 });
  await send(DB, { vid: V1, page: 'board', view: false }, T0 + 60000 + 150001);
  assert.deepEqual(presence(), { page: 'board', since: T0 + 210001, seen: T0 + 210001 });
});

test('회원: 로그인 증명이 확인된 때에만 이름을 적는다. 증명과 이메일은 남기지 않는다', async (t) => {
  const DB = fakeD1();
  const calls = firestore(t, { memberuid001: 200, newmember02: 404 });
  const who = () => DB.rows('SELECT uid, name FROM presence WHERE vid = ?1', V1)[0];
  const good = tokenOf({ user_id: 'memberuid001', name: ' 김  관리 ', email: 'kim@example.com' });

  await send(DB, { vid: V1, page: 'index', view: true, anon: true }, T0); // 화면을 열 때는 아직 로그인 확인 전
  assert.deepEqual(who(), { uid: null, name: null });
  await send(DB, { vid: V1, page: 'index', view: false, token: good }, T0 + 2000);
  assert.deepEqual(who(), { uid: 'memberuid001', name: '김 관리' });
  assert.equal(calls[0].url, 'https://firestore.googleapis.com/v1/projects/cve-board/databases/(default)/documents/users/memberuid001');
  assert.equal(calls[0].auth, `Bearer ${good}`);
  assert.deepEqual(DB.rows('SELECT uid, views FROM visits'), [{ uid: 'memberuid001', views: 1 }]); // 그날 기록에도 회원으로
  // 누구인지 말하지 않는 알림은 이름을 그대로 둔다
  await send(DB, { vid: V1, page: 'board', view: false }, T0 + 60000);
  assert.deepEqual(who(), { uid: 'memberuid001', name: '김 관리' });
  // 로그아웃하면 비회원으로
  await send(DB, { vid: V1, page: 'board', view: false, anon: true }, T0 + 70000);
  assert.deepEqual(who(), { uid: null, name: null });
  // 가짜 증명(Firestore가 거절)은 회원으로 치지 않는다
  await send(DB, { vid: V1, page: 'board', view: false, token: tokenOf({ user_id: 'someoneelse99', name: '사칭' }) }, T0 + 80000);
  assert.deepEqual(who(), { uid: null, name: null });
  // 이름이 없으면 이메일 앞부분, 설정 문서가 아직 없는 새 회원(404)도 진짜로 본다
  await send(DB, { vid: V2, page: 'index', view: true, token: tokenOf({ user_id: 'newmember02', email: 'lee@example.com' }) }, T0);
  assert.deepEqual(DB.rows('SELECT uid, name FROM presence WHERE vid = ?1', V2)[0], { uid: 'newmember02', name: 'lee' });
  const all = JSON.stringify([DB.rows('SELECT * FROM presence'), DB.rows('SELECT * FROM visits')]);
  assert.equal(/@|example\.com|h\.ey/.test(all), false);
  // 모양이 틀린 회원 번호는 Firestore까지 가지 않는다
  const before = calls.length;
  await send(DB, { vid: V1, page: 'index', view: false, token: tokenOf({ user_id: '../admins/x' }) }, T0 + 90000);
  await send(DB, { vid: V1, page: 'index', view: false, token: 'not-a-token' }, T0 + 90000);
  assert.equal(calls.length, before);
});

test('모양이 틀린 요청은 받지 않는다', async () => {
  const DB = fakeD1();
  for (const bad of ['', 'x', '[]', { page: 'index' }, { vid: 'short', page: 'index' }, { vid: V1, page: 'Index' }, { vid: V1, page: 'list:all:more' }, { vid: V1, page: "x'; DROP TABLE visits;--" }, { vid: V1, page: 'index?q=secret' }]) assert.equal((await send(DB, bad, T0)).status, 400, JSON.stringify(bad));
  assert.equal((await send(DB, JSON.stringify({ vid: V1, page: 'index', pad: 'x'.repeat(5000) }), T0)).status, 413);
  assert.deepEqual(DB.rows('SELECT * FROM visits'), []);
});

test('주소와 보낸 곳 확인: 사이트의 화면이 보낸 /hit만 받는다', async () => {
  const DB = fakeD1();
  const body = JSON.stringify({ vid: V1, page: 'index', view: true, anon: true });
  const call = (init, env = { DB }, path = '/hit') => worker.fetch(new Request(`https://stats.example.test${path}`, init), env);
  const ok = await call({ method: 'POST', body, headers: { origin: SITE } });
  assert.equal(ok.status, 204);
  assert.equal(ok.headers.get('access-control-allow-origin'), SITE);
  assert.equal(DB.rows('SELECT COUNT(*) AS n FROM visits')[0].n, 1);
  assert.equal((await call({ method: 'POST', body, headers: { origin: 'https://evil.example' } })).status, 403);
  assert.equal((await call({ method: 'POST', body })).status, 403);
  assert.equal((await call({ method: 'GET', headers: { origin: SITE } })).status, 403);
  assert.equal((await call({ method: 'POST', body, headers: { origin: SITE } }, {})).status, 503); // 데이터베이스가 없을 때
  assert.equal((await call({ method: 'GET' }, { DB }, '/')).status, 404);
  const pre = await call({ method: 'OPTIONS', headers: { origin: SITE } });
  assert.equal(pre.status, 204);
  assert.equal(pre.headers.get('access-control-allow-methods'), 'POST');
  assert.equal(DB.rows('SELECT COUNT(*) AS n FROM visits')[0].n, 1);
});
