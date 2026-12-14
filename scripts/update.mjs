// 취약점 데이터 수집: CVE 목록(cve.org GitHub 미러) + CISA KEV + KISA 보안공지를 모아
// data/ 아래에 화면과 외부 프로그램이 읽을 JSON 파일을 만든다. 1시간마다 실행되는 것을 전제로 한다.
import fs from 'node:fs/promises';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { computeTier, computeThreat, refreshTypes } from '../lib/classify.mjs';
import { normalizeRecord, kstDay, rawUrl } from '../lib/normalize.mjs';
import { KISA_BASE, listUrl, viewUrl, parseList, parseNoticeCves, parseAlertLevel, makeNotice } from '../lib/kisa.mjs';
import { createTranslator, sourceOf } from '../assets/claude.js';
import { cleanAdmin, parseIds } from '../lib/admin.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DATA = path.resolve(process.env.DATA_DIR || path.join(ROOT, 'data'));
const cfg = JSON.parse(await fs.readFile(path.join(ROOT, 'config.json'), 'utf8'));
// 관리 페이지에서 메인 목록에서 내린 취약점 번호. 화면이 읽도록 meta.json에 그대로 싣는다.
const hidden = JSON.parse(await fs.readFile(path.join(ROOT, 'hidden.json'), 'utf8'));
// 관리 페이지에서 정한 공지·고정·메모·등급 조정·장비 목록. 파일이 없으면 모두 비어 있는 것으로 본다.
const admin = cleanAdmin(JSON.parse(await fs.readFile(path.join(ROOT, 'admin.json'), 'utf8').catch(() => '{}')));
const pinned = new Set(admin.pinned);
const adminRefs = new Set([...admin.pinned, ...Object.keys(admin.notes), ...Object.keys(admin.tiers)]);
// 관리 페이지의 '다시 가져오기'로 넘어온 CVE 번호. 이미 갖고 있어도 원본을 새로 받는다.
const forced = parseIds(process.env.FORCE_IDS);

const DELTA_URL = 'https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json';
const KEV_URL = 'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json';
const UA = 'Mozilla/5.0 (compatible; cve-board)';
const DAY = 864e5;
const NOW = Date.now();
const NOW_ISO = new Date(NOW).toISOString();
const CUTOFF_DAY = kstDay(NOW - cfg.retentionDays * DAY);

// 날짜만 아는 항목의 시각: 그날의 끝으로 보되 현재 시각을 넘지 않게 한다(초기 수집 때만 사용).
const dayEnd = (day, zone) => new Date(Math.min(NOW, Date.parse(`${day}T23:59:59${zone}`))).toISOString();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);

async function get(url, { as = 'json', tries = 4, timeout = 30000 } = {}) {
  let err;
  for (let i = 0; i < tries; i++) {
    try {
      const res = await fetch(url, { headers: { 'user-agent': UA }, signal: AbortSignal.timeout(timeout) });
      if (res.status === 404) return null;
      if (!res.ok) throw new Error(`HTTP ${res.status} ${url}`);
      return as === 'json' ? await res.json() : await res.text();
    } catch (e) {
      err = e;
      if (i < tries - 1) await sleep(700 * 2 ** i);
    }
  }
  throw err;
}

async function pool(items, size, fn) {
  let i = 0;
  await Promise.all(
    Array.from({ length: Math.min(size, items.length) }, async () => {
      while (i < items.length) await fn(items[i++]);
    }),
  );
}

async function readJson(rel, fallback) {
  try {
    return JSON.parse(await fs.readFile(path.join(DATA, rel), 'utf8'));
  } catch {
    return fallback;
  }
}
async function writeJson(rel, value) {
  const file = path.join(DATA, rel);
  await fs.mkdir(path.dirname(file), { recursive: true });
  await fs.writeFile(file, JSON.stringify(value));
}

// ---------- 이전 실행 결과 불러오기 ----------
const state = await readJson('state.json', { cursor: null, pending: [], gone: [] });
const prevMeta = await readJson('meta.json', { sources: {} });
const prevKisa = await readJson('kisa.json', { alert: null, notices: [] });
const bootstrap = !state.cursor;
const store = new Map();
try {
  for (const f of await fs.readdir(path.join(DATA, 'days'))) {
    if (f.endsWith('.json')) for (const r of await readJson(`days/${f}`, [])) store.set(r.id, r);
  }
} catch {}
for (const r of await readJson('tracked.json', [])) store.set(r.id, r);
for (const r of await readJson('featured.json', [])) store.set(r.id, r);
log(`이전 데이터 ${store.size}건, ${bootstrap ? '처음 실행(초기 수집)' : `마지막 수집 ${state.cursor}`}`);

const sources = {};
const mark = (name, ok, extra = {}) => {
  sources[name] = { ok, checkedAt: NOW_ISO, lastOk: ok ? NOW_ISO : prevMeta.sources?.[name]?.lastOk || null, ...extra };
};

// ---------- 1. CISA KEV (실제 악용 목록) ----------
let kevMap = null;
try {
  const j = await get(KEV_URL, { timeout: 60000 });
  kevMap = new Map(
    j.vulnerabilities.map((v) => [
      v.cveID,
      { d: v.dateAdded, due: v.dueDate || null, rw: v.knownRansomwareCampaignUse === 'Known', name: v.vulnerabilityName || '', vp: [v.vendorProject || '', v.product || ''] },
    ]),
  );
  mark('kev', true, { count: kevMap.size });
  log(`KEV ${kevMap.size}건`);
} catch (e) {
  mark('kev', false, { error: String(e.message || e) });
  log('KEV 수집 실패:', e.message);
}

// ---------- 2. KISA 보안공지 + 경보단계 ----------
let kisa = prevKisa;
try {
  const known = new Map(prevKisa.notices.map((n) => [n.id, n]));
  const items = new Map();
  for (let page = 1; page <= 30; page++) {
    const html = await get(listUrl(page), { as: 'text' });
    const list = html ? parseList(html) : [];
    if (page === 1 && !list.length) throw new Error('공지 목록을 읽지 못했습니다');
    if (!list.length) break;
    for (const it of list) items.set(it.id, it);
    const normal = list.filter((x) => !x.pinned);
    if (!normal.length || normal.every((x) => x.date < CUTOFF_DAY)) break;
    if (known.size && normal.every((x) => known.has(x.id))) break;
    await sleep(200);
  }
  const notices = new Map();
  for (const n of prevKisa.notices) if (n.date >= CUTOFF_DAY) notices.set(n.id, { ...n, pinned: items.has(n.id) ? items.get(n.id).pinned : false });
  let added = 0;
  for (const it of items.values()) {
    if (it.date < CUTOFF_DAY || known.has(it.id)) continue;
    const html = await get(viewUrl(it.id), { as: 'text' });
    const n = makeNotice(it, html ? parseNoticeCves(html) : [], cfg.bulkNoticeThreshold);
    n.seen = bootstrap ? dayEnd(it.date, '+09:00') : NOW_ISO;
    notices.set(n.id, n);
    added++;
    await sleep(200);
  }
  let alert = prevKisa.alert;
  try {
    const level = parseAlertLevel((await get(`${KISA_BASE}/kr/main.do`, { as: 'text' })) || '');
    if (level) alert = { ...level, checkedAt: NOW_ISO };
  } catch (e) {
    log('KISA 경보단계 확인 실패:', e.message);
  }
  kisa = { alert, notices: [...notices.values()].sort((a, b) => b.date.localeCompare(a.date) || Number(b.id) - Number(a.id)) };
  mark('kisa', true, { count: kisa.notices.length, added });
  log(`KISA 공지 ${kisa.notices.length}건 (신규 ${added}건), 경보단계 ${alert?.label ?? '확인 불가'}`);
} catch (e) {
  mark('kisa', false, { error: String(e.message || e) });
  log('KISA 수집 실패:', e.message);
}
const noticeById = new Map(kisa.notices.map((n) => [n.id, n]));
const kisaRefs = new Map();
for (const n of kisa.notices) for (const id of n.cves) (kisaRefs.get(id) || kisaRefs.set(id, []).get(id)).push(n.id);

// ---------- 3. CVE 신규·변경분 ----------
const gone = new Set(state.gone || []);
const want = new Set(state.pending || []);
let cursor = state.cursor;
try {
  const delta = await get(DELTA_URL, { timeout: 180000 });
  const since = state.cursor ? Date.parse(state.cursor) : NOW - cfg.bootstrapDays * DAY;
  let newest = since;
  for (const entry of delta) {
    const t = Date.parse(entry.fetchTime);
    if (!(t > since)) continue;
    if (t > newest) newest = t;
    for (const x of entry.new || []) want.add(x.cveId);
    for (const x of entry.updated || []) if (store.has(x.cveId)) want.add(x.cveId);
  }
  cursor = new Date(newest).toISOString();
  mark('cve', true);
} catch (e) {
  mark('cve', false, { error: String(e.message || e) });
  log('CVE 변경 목록 수집 실패:', e.message);
}
// KEV·KISA가 가리키지만 아직 갖고 있지 않은 CVE(오래전에 공개된 것 포함)
if (kevMap) for (const [id, k] of kevMap) if (k.d >= CUTOFF_DAY && !store.has(id)) want.add(id);
for (const id of kisaRefs.keys()) if (!store.has(id) && !gone.has(id)) want.add(id);
// 관리 페이지에서 고정·메모·등급 조정한 것 가운데 갖고 있지 않은 것, 그리고 다시 가져오라고 한 것
for (const id of adminRefs) if (!store.has(id) && !gone.has(id)) want.add(id);
for (const id of forced) want.add(id);
if (forced.length) log(`다시 가져오기 요청 ${forced.length}건: ${forced.join(', ')}`);

const ids = [...want];
const failed = [];
let fetched = 0;
log(`CVE 레코드 ${ids.length}건 가져오는 중…`);
await pool(ids, 24, async (id) => {
  try {
    const json = await get(rawUrl(id), { tries: 3 });
    const rec = json && normalizeRecord(json);
    if (!rec) {
      store.delete(id);
      gone.add(id);
      return;
    }
    const prev = store.get(id);
    if (prev) for (const k of ['kev', 'seen', 'us', 'ko']) if (prev[k] != null) rec[k] = prev[k];
    store.set(id, rec);
    gone.delete(id); // 전에는 없다고 적어 둔 것이 이제 공개된 경우
    fetched++;
  } catch {
    failed.push(id);
  }
});
if (sources.cve) Object.assign(sources.cve, { fetched, failed: failed.length });
log(`가져옴 ${fetched}건, 실패 ${failed.length}건(다음 실행 때 재시도)`);

// ---------- 4. 등급·메인 노출 여부 판정 ----------
for (const rec of store.values()) {
  if (kevMap) {
    const k = kevMap.get(rec.id);
    if (k) rec.kev = k;
    else delete rec.kev;
  }
  const refIds = kisaRefs.get(rec.id);
  if (refIds) rec.kisa = refIds;
  else delete rec.kisa;
  rec.tier = computeTier({ score: rec.s, expl: rec.e, kev: rec.kev });
  // 관리자가 등급을 직접 정한 것: 자동 판정(ta)은 따로 남겨 상세 창에서 알려 준다.
  const override = admin.tiers[rec.id];
  if (override && override !== rec.tier) [rec.ta, rec.tier] = [rec.tier, override];
  else delete rec.ta;

  const refs = (refIds || []).map((n) => noticeById.get(n));
  // 메인 노출: CISA가 다뤘거나(KEV·악용 판정), KISA가 공지한 것. 묶음 공지(MS 정기 공지 등)는 높음 이상만.
  const viaKisa = refs.filter((n) => !n.bulk || rec.tier <= 2);
  rec.f = !!rec.kev || rec.e === 'active' || viaKisa.length > 0;
  if (rec.f) {
    if (!rec.seen) {
      const dates = [rec.kev && dayEnd(rec.kev.d, 'Z'), ...viaKisa.map((n) => dayEnd(n.date, '+09:00'))].filter(Boolean).sort();
      rec.seen = bootstrap ? dates[0] || rec.p || NOW_ISO : NOW_ISO;
    }
    if (rec.tier === 1 && !rec.us) rec.us = bootstrap ? (rec.kev ? dayEnd(rec.kev.d, 'Z') : rec.seen) : NOW_ISO;
    if (rec.tier !== 1) delete rec.us;
    rec.fa = kstDay(Math.max(Date.parse(rec.seen), rec.us ? Date.parse(rec.us) : 0));
  } else {
    delete rec.seen;
    delete rec.us;
    delete rec.fa;
  }
}

// ---------- 5. 한글 번역 (설정한 등급만, 기본은 긴급) ----------
// Claude API 키(ANTHROPIC_API_KEY)가 있을 때만 한다. 번역은 레코드의 ko에 남아 다음 실행부터는 다시 번역하지 않는다.
// 여기서 실패해도 수집은 계속한다. 못 한 건은 다음 실행 때 이어서 한다.
const translation = await translateTiers();
async function translateTiers() {
  const tiers = cfg.translateTiers || [];
  const out = { enabled: Boolean(process.env.ANTHROPIC_API_KEY) && tiers.length > 0, tiers, done: 0, pending: 0 };
  const hash = (src) => createHash('sha1').update(`${src.title}\n${src.description}`).digest('hex').slice(0, 10);
  // 원문이 바뀐 건은 다시 번역한다. 최근에 메인에 올라온 것부터.
  const todo = [...store.values()]
    .filter((r) => r.f && r.fa >= CUTOFF_DAY && tiers.includes(r.tier) && r.ko?.h !== hash(sourceOf(r)))
    .sort((a, b) => (b.us || b.seen).localeCompare(a.us || a.seen) || a.id.localeCompare(b.id));
  out.pending = todo.length;
  if (!out.enabled || !todo.length) return out;

  const translate = createTranslator(process.env.ANTHROPIC_API_KEY, { timeout: 30000, ...(process.env.ANTHROPIC_BASE_URL ? { base: process.env.ANTHROPIC_BASE_URL } : {}) });
  const scale = Number(process.env.TRANSLATE_WAIT_SCALE ?? 1); // 테스트에서 기다리는 시간을 줄이는 용도
  const gap = 1000 * scale; // 요청이 한꺼번에 몰리지 않도록 간격을 둔다.
  const deadline = Date.now() + 8 * 60000 * scale; // 번역 때문에 수집이 길어지지 않게 한다.
  const queue = todo.slice(0, cfg.translatePerRun || 30);
  let streak = 0; // 연달아 실패한 건수
  let waits = 0; // 분당 한도 때문에 기다린 횟수
  for (let i = 0; i < queue.length && Date.now() < deadline; i++) {
    if (i) await sleep(gap);
    const rec = queue[i];
    const src = sourceOf(rec);
    try {
      const { t, d, model } = await translate(src);
      rec.ko = { t, d, h: hash(src) };
      out.model = model;
      out.done++;
      out.pending--;
      streak = 0;
      delete out.error;
    } catch (e) {
      out.error = [e.code || 'fail', e.status, e.capped && 'capped'].filter(Boolean).join(' ');
      log(`번역 실패 ${rec.id}: ${[out.error, e.reason].filter(Boolean).join(' ')}`);
      if (e.code === 'key' || e.code === 'billing' || e.capped) break; // 키·결제 문제와 월 사용 한도는 계속해도 같다.
      if (e.code === 'refusal') continue; // 거절은 그 건만의 문제다. 다음 실행으로 넘기고 바로 다음 건을 한다.
      if (e.code === 'quota' && waits < 4) {
        // 분당 한도: 안내받은 시간(없으면 30초)만큼 쉬고 같은 건을 다시 한다.
        waits++;
        await sleep(Math.min(e.retryAfter || 30, 60) * 1000 * scale);
        i--;
        continue;
      }
      // 그 밖의 오류(Claude 과부하 529 등)는 흔히 잠깐이다. 이 건은 다음 실행으로 넘기고 조금 쉬었다가 다음 건을 한다.
      // 다섯 번 연달아 실패하면 이번 실행에서는 그만한다.
      if (e.code === 'quota' || ++streak >= 5) break;
      await sleep(10000 * scale);
    }
  }
  log(`번역 ${out.done}건, 남은 것 ${out.pending}건${out.error ? ` (오류: ${out.error})` : ''}`);
  return out;
}

// ---------- 6. 보관 기간 정리 후 파일로 나누기 ----------
// 유형 규칙이 바뀌었을 수 있으니, 저장해 둔 레코드도 지금 규칙으로 유형을 다시 매긴다.
let retyped = 0;
for (const rec of store.values()) {
  const ty = refreshTypes(rec);
  if (ty.join() !== (rec.ty || []).join()) retyped++;
  rec.ty = ty;
}
if (retyped) log(`유형을 다시 매긴 레코드 ${retyped}건`);

const days = new Map();
const featured = [];
const tracked = [];
for (const rec of store.values()) {
  const day = kstDay(rec.p);
  const inDays = day && day >= CUTOFF_DAY;
  // 관리자가 고정한 것은 KISA·CISA가 다루지 않았거나 기간이 지났어도 메인 목록에 싣는다.
  if (pinned.has(rec.id) && !rec.fa) rec.fa = kstDay(rec.p || NOW_ISO);
  const inFeatured = (rec.f && rec.fa >= CUTOFF_DAY) || pinned.has(rec.id);
  if (inDays) (days.get(day) || days.set(day, []).get(day)).push(rec);
  if (inFeatured) featured.push(rec);
  // 보관 기간 밖이어도 계속 지켜볼 것: KISA·CISA가 가리키는 것, 관리자가 메모·등급을 붙여 둔 것
  else if (!inDays && (rec.kisa || (rec.kev && rec.kev.d >= CUTOFF_DAY) || adminRefs.has(rec.id))) tracked.push(rec);
}
const byNewest = (a, b) => (b.p || '').localeCompare(a.p || '') || a.id.localeCompare(b.id);
featured.sort((a, b) => b.fa.localeCompare(a.fa) || a.tier - b.tier || (b.s ?? 0) - (a.s ?? 0) || a.id.localeCompare(b.id));

const recent = (iso) => iso && NOW - Date.parse(iso) < DAY;
const threat = computeThreat({
  recentNotices: kisa.notices.filter((n) => recent(n.seen)),
  recentUrgent: featured.filter((r) => r.tier === 1 && recent(r.us)),
});

const dayList = [...days.keys()].sort().reverse();
const meta = {
  updatedAt: NOW_ISO,
  config: { featuredWindowDays: cfg.featuredWindowDays, retentionDays: cfg.retentionDays, watchTypes: cfg.watchTypes, hidden, notice: admin.notice, pinned: admin.pinned, notes: admin.notes, appliance: admin.appliance, statsUrl: cfg.statsUrl || '' },
  threat,
  kisaAlert: kisa.alert,
  sources,
  translation,
  featuredCount: featured.length,
  days: dayList.map((d) => {
    const t = [0, 0, 0, 0, 0];
    for (const r of days.get(d)) t[r.tier - 1]++;
    return { date: d, n: days.get(d).length, t };
  }),
};

await fs.mkdir(path.join(DATA, 'days'), { recursive: true });
for (const f of await fs.readdir(path.join(DATA, 'days'))) {
  if (f.endsWith('.json') && !days.has(f.slice(0, -5))) await fs.rm(path.join(DATA, 'days', f));
}
const slim = ({ rf, ...rest }) => rest; // 날짜별 파일은 참고 링크를 빼서 가볍게 유지
for (const [d, list] of days) await writeJson(`days/${d}.json`, list.sort(byNewest).map(slim));
await writeJson('featured.json', featured);
await writeJson('tracked.json', tracked);
await writeJson('kisa.json', kisa);
await writeJson('meta.json', meta);
const referenced = (id) => kisaRefs.has(id) || (kevMap?.get(id)?.d ?? '') >= CUTOFF_DAY || adminRefs.has(id);
// 날짜별 파일에만 있던 레코드가 메인 대상이 되면 참고 링크가 없으므로 다음 실행 때 다시 가져온다.
const needRefs = featured.filter((r) => r.rf === undefined).map((r) => r.id);
await writeJson('state.json', { cursor, pending: [...new Set([...failed, ...needRefs])], gone: [...gone].filter(referenced) });

log(`완료: 날짜별 ${dayList.length}일 ${[...days.values()].reduce((n, l) => n + l.length, 0)}건, 메인 대상 ${featured.length}건, 위협 수준 ${threat.label}`);
if (!sources.cve?.ok && !sources.kev?.ok && !sources.kisa?.ok) {
  console.error('모든 데이터 소스 수집에 실패했습니다.');
  process.exit(1);
}
