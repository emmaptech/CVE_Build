// CVE 원본 레코드(cve.org JSON 5 형식)를 화면에서 쓰는 작은 레코드로 바꾼다.
import { classifyTypes } from './classify.mjs';

const CVSS_KEYS = ['cvssV4_0', 'cvssV3_1', 'cvssV3_0', 'cvssV2_0'];

// 가장 최신 버전의 CVSS 점수를 고른다.
export function pickCvss(metrics) {
  for (const key of CVSS_KEYS) {
    for (const m of metrics || []) {
      const c = m?.[key];
      if (c?.baseScore != null) return { score: Number(c.baseScore), ver: String(c.version || key.slice(5).replace('_', '.')), vector: c.vectorString || '' };
    }
  }
  return null;
}

const clean = (s) => (s && !/^(n\/a|unknown|unspecified|-)$/i.test(s.trim()) ? s.trim() : '');
const cut = (s, n) => (s.length > n ? s.slice(0, n - 1).trimEnd() + '…' : s);

export function normalizeRecord(json) {
  const meta = json?.cveMetadata;
  if (!meta || meta.state !== 'PUBLISHED') return null;
  const cna = json.containers?.cna || {};
  const adps = json.containers?.adp || [];

  let cvss = pickCvss(cna.metrics);
  let src = cvss ? 'CNA' : null;
  let expl = null;
  for (const adp of adps) {
    if (!cvss) {
      cvss = pickCvss(adp.metrics);
      if (cvss) src = adp.providerMetadata?.shortName || 'ADP';
    }
    for (const m of adp.metrics || []) {
      if (m.other?.type !== 'ssvc') continue;
      for (const o of m.other.content?.options || []) if (o.Exploitation) expl = String(o.Exploitation).toLowerCase();
    }
  }
  if (expl === 'none') expl = null;

  const prods = [];
  const seen = new Set();
  for (const a of cna.affected || []) {
    const v = clean(a.vendor);
    const p = clean(a.product);
    const k = `${v}|${p}`.toLowerCase();
    if ((v || p) && !seen.has(k)) {
      seen.add(k);
      prods.push([v, p]);
    }
  }

  const desc = ((cna.descriptions || []).find((d) => (d.lang || '').toLowerCase().startsWith('en')) || cna.descriptions?.[0])?.value || '';
  const cwe = [];
  for (const pt of cna.problemTypes || []) for (const d of pt.descriptions || []) if (d.cweId && !cwe.includes(d.cweId)) cwe.push(d.cweId);
  const refs = [];
  for (const r of cna.references || []) if (r.url && refs.length < 6) refs.push(r.url);

  const title = (cna.title || '').replace(/\s+/g, ' ').trim();
  const rec = {
    id: meta.cveId,
    p: meta.datePublished || meta.dateReserved || null,
    u: meta.dateUpdated || null,
    t: cut(title, 200),
    d: cut(desc.replace(/\s+/g, ' ').trim(), 600),
    s: cvss?.score ?? null,
    sv: cvss?.ver ?? null,
    v: cvss?.vector ?? null,
    src,
    e: expl,
    pr: prods.slice(0, 4),
    pn: prods.length,
    cw: cwe.slice(0, 4),
    rf: refs,
  };
  rec.ty = classifyTypes({ title: rec.t, desc: rec.d, cwe });
  return rec;
}

// 날짜 문자열(ISO)을 한국 시간 기준 YYYY-MM-DD로 바꾼다.
export function kstDay(iso) {
  const t = typeof iso === 'number' ? iso : Date.parse(iso);
  if (Number.isNaN(t)) return null;
  return new Date(t + 9 * 3600e3).toISOString().slice(0, 10);
}

export function rawUrl(id) {
  const m = /^CVE-(\d{4})-(\d+)$/.exec(id);
  if (!m) return null;
  const n = m[2];
  const dir = n.length <= 3 ? '0xxx' : `${n.slice(0, -3)}xxx`;
  return `https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/${m[1]}/${dir}/${id}.json`;
}
