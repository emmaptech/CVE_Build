// 관리 페이지에서 고치는 값(admin.json, config.json)을 안전한 모양으로 다듬는다.
// 수집기가 쓰고, 관리 페이지(cloudflare/worker.js)에도 같은 함수가 들어 있다(Worker는 파일 하나로 올리기 때문).
// 두 쪽이 같은 결과를 내는지는 test/admin.test.mjs가 확인한다. 한쪽을 고치면 다른 쪽도 같이 고친다.

export const TYPE_KEYS = ['priv', 'rce', 'data', 'auth', 'dos', 'mem', 'file', 'inject', 'forge', 'crypto'];
const CVE = /^CVE-\d{4}-\d{4,}$/;
const line = (s, max) => (typeof s === 'string' ? s.replace(/\s+/g, ' ').trim().slice(0, max) : '');
const ids = (list, max) => [...new Set((Array.isArray(list) ? list : []).filter((id) => typeof id === 'string' && CVE.test(id)))].sort().slice(0, max);
const words = (list) => [...new Set((Array.isArray(list) ? list : []).map((s) => line(s, 60).toLowerCase()).filter((s) => s.length >= 2))].sort().slice(0, 200);
const int = (v, min, max, fallback) => (Number.isInteger(v) && v >= min && v <= max ? v : fallback);
const entries = (obj) => (obj && typeof obj === 'object' && !Array.isArray(obj) ? Object.entries(obj).filter(([id]) => CVE.test(id)).sort(([a], [b]) => a.localeCompare(b)) : []);

// admin.json: 공지, 고정, 메모, 등급 조정, 검사기 제작 버튼을 숨길 장비 목록
export function cleanAdmin(raw) {
  const text = line(raw?.notice?.text, 200);
  return {
    notice: { text, level: raw?.notice?.level === 'warn' ? 'warn' : 'info' },
    pinned: ids(raw?.pinned, 50),
    notes: Object.fromEntries(
      entries(raw?.notes)
        .map(([id, memo]) => [id, line(memo, 300)])
        .filter(([, memo]) => memo)
        .slice(0, 500),
    ),
    tiers: Object.fromEntries(
      entries(raw?.tiers)
        .filter(([, tier]) => [1, 2, 3, 4].includes(tier))
        .slice(0, 500),
    ),
    appliance: { add: words(raw?.appliance?.add), skip: words(raw?.appliance?.skip) },
  };
}

// config.json: 관리 페이지에서 바꾸는 항목만 다듬고, 나머지 항목은 그대로 둔다.
export function cleanConfig(raw, prev = {}) {
  const types = TYPE_KEYS.filter((t) => Array.isArray(raw?.watchTypes) && raw.watchTypes.includes(t));
  const tiers = [1, 2, 3, 4].filter((t) => Array.isArray(raw?.translateTiers) && raw.translateTiers.includes(t));
  return {
    ...prev,
    watchTypes: types.length ? types : prev.watchTypes,
    featuredWindowDays: int(raw?.featuredWindowDays, 1, 30, prev.featuredWindowDays),
    retentionDays: int(raw?.retentionDays, 30, 365, prev.retentionDays),
    translateTiers: Array.isArray(raw?.translateTiers) ? tiers : prev.translateTiers,
    translatePerRun: int(raw?.translatePerRun, 0, 200, prev.translatePerRun),
  };
}

// 수동으로 다시 가져올 CVE 번호(갱신을 실행할 때 넘기는 글) → 번호 목록
export const parseIds = (text) => ids(String(text ?? '').toUpperCase().match(/CVE-\d{4}-\d{4,}/g), 50);
