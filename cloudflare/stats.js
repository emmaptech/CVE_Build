// Cloudflare Worker: 접속 집계. 사이트의 모든 화면(assets/stats.js)이 여기로 '보고 있어요'를 알린다.
// 받은 것은 D1 데이터베이스(바인딩 이름 DB, 표는 schema.sql)에 적고, 관리 페이지(worker.js)가 같은 데이터베이스를 읽어 보여 준다.
// 이 Worker의 주소는 공개 사이트에 적히므로(config.json의 statsUrl) 관리 페이지와는 따로 둔다. 시크릿은 쓰지 않는다.
const SITE = 'https://emmaptech.github.io/CVE_Build';
const FIREBASE_PROJECT = 'cve-board'; // 사이트의 회원 로그인(assets/firebase-config.js의 projectId)
const ORIGIN = new URL(SITE).origin;
const GAP = 150000; // 이 시간(2분 30초) 넘게 소식이 없다가 다시 오면 새 접속으로 본다
const KEEP_DAYS = 400; // 날짜별 방문 기록을 두는 기간

const kstDay = (t) => new Date(t + 9 * 3600e3).toISOString().slice(0, 10);
const CORS = { 'access-control-allow-origin': ORIGIN, vary: 'origin', 'cache-control': 'no-store' };
const reply = (status, body = null) => new Response(body, { status, headers: CORS });

// 로그인 증명(Firebase ID 토큰)이 진짜인지 Firestore에 물어본다: 그 증명으로 본인 설정 문서(users/{회원 번호})를 읽어 본다.
// 규칙(firestore.rules)이 본인에게만 읽기를 허락하므로, 읽히거나(200) 문서가 아직 없다는 답(404)이 오면 진짜다.
// 이름만 꺼내 쓰고 증명과 이메일 주소는 저장하지 않는다.
async function member(token) {
  try {
    const claims = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0))));
    const uid = String(claims.user_id || '');
    if (!/^[A-Za-z0-9]{6,128}$/.test(uid)) return null;
    const res = await fetch(`https://firestore.googleapis.com/v1/projects/${FIREBASE_PROJECT}/databases/(default)/documents/users/${uid}`, { headers: { Authorization: `Bearer ${token}` } });
    if (res.status !== 200 && res.status !== 404) return null;
    const name = String(claims.name || String(claims.email || '').split('@')[0] || '회원')
      .replace(/\s+/g, ' ')
      .trim()
      .slice(0, 40);
    return { uid, name: name || '회원' };
  } catch {
    return null;
  }
}

export async function hit(request, env, now = Date.now()) {
  const raw = await request.text();
  if (raw.length > 4000) return reply(413);
  let body;
  try {
    body = JSON.parse(raw);
  } catch {
    return reply(400);
  }
  const vid = String(body?.vid ?? '');
  const page = String(body?.page ?? '');
  if (!/^[0-9a-f-]{36}$/.test(vid) || !/^[a-z]{1,12}(:[a-z]{1,12})?$/.test(page)) return reply(400);

  // 누구인지: 증명이 오면 확인해서 회원으로, 비회원이라고 알려 오면 비회원으로, 아무 말이 없으면 전에 적어 둔 대로 둔다.
  const who = typeof body.token === 'string' && body.token.length < 4000 ? await member(body.token) : null;
  const clear = body.anon === true || (typeof body.token === 'string' && !who);
  const uid = who?.uid ?? null;
  const name = who?.name ?? null;
  const keep = !who && !clear; // 이름을 그대로 둘 것인가

  const day = kstDay(now);
  const jobs = [
    body.view === true
      ? env.DB.prepare('INSERT INTO visits (day, vid, uid, views, first, last) VALUES (?1, ?2, ?3, 1, ?4, ?4) ON CONFLICT (day, vid) DO UPDATE SET views = views + 1, last = ?4, uid = COALESCE(?3, uid)').bind(day, vid, uid, now)
      : uid // 화면을 연 뒤에 로그인이 확인된 경우: 그날 기록에 회원 번호를 채운다
        ? env.DB.prepare('INSERT INTO visits (day, vid, uid, views, first, last) VALUES (?1, ?2, ?3, 0, ?4, ?4) ON CONFLICT (day, vid) DO UPDATE SET uid = ?3, last = ?4').bind(day, vid, uid, now)
        : env.DB.prepare('INSERT OR IGNORE INTO visits (day, vid, uid, views, first, last) VALUES (?1, ?2, ?3, 0, ?4, ?4)').bind(day, vid, uid, now),
    env.DB.prepare(
      `INSERT INTO presence (vid, uid, name, page, since, seen) VALUES (?1, ?2, ?3, ?4, ?5, ?5)
       ON CONFLICT (vid) DO UPDATE SET page = ?4, since = CASE WHEN seen < ?6 THEN ?5 ELSE since END, seen = ?5,
         uid = CASE WHEN ?7 = 1 THEN uid ELSE ?2 END, name = CASE WHEN ?7 = 1 THEN name ELSE ?3 END`,
    ).bind(vid, uid, name, page, now, now - GAP, keep ? 1 : 0),
  ];
  // 가끔 묵은 기록을 치운다.
  if (Math.random() < 0.02) {
    jobs.push(env.DB.prepare('DELETE FROM presence WHERE seen < ?1').bind(now - 864e5));
    jobs.push(env.DB.prepare('DELETE FROM visits WHERE day < ?1').bind(kstDay(now - KEEP_DAYS * 864e5)));
  }
  await env.DB.batch(jobs);
  return reply(204);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname !== '/hit') return new Response('취약점 상황판의 접속 집계용 주소입니다.', { status: 404, headers: { 'content-type': 'text/plain; charset=utf-8' } });
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: { ...CORS, 'access-control-allow-methods': 'POST', 'access-control-allow-headers': 'content-type', 'access-control-max-age': '86400' } });
    // 사이트의 화면이 보낸 것만 받는다.
    if (request.method !== 'POST' || request.headers.get('origin') !== ORIGIN) return reply(403);
    if (!env.DB) return reply(503);
    try {
      return await hit(request, env);
    } catch {
      return reply(500); // 집계가 안 되어도 사이트에는 영향이 없다
    }
  },
};
