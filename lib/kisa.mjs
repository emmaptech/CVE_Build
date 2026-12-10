// KISA 보호나라 보안공지 목록·본문과 첫 화면의 경보단계를 읽는 파서.
import { isSpecialNotice } from './classify.mjs';

export const KISA_BASE = 'https://www.boho.or.kr';
export const listUrl = (page) => `${KISA_BASE}/kr/bbs/list.do?menuNo=205020&bbsId=B0000133&pageIndex=${page}`;
export const viewUrl = (id) => `${KISA_BASE}/kr/bbs/view.do?bbsId=B0000133&menuNo=205020&nttId=${id}`;

const ENT = { amp: '&', lt: '<', gt: '>', quot: '"', nbsp: ' ', '#39': "'" };
const text = (html) =>
  html
    .replace(/<[^>]+>/g, ' ')
    .replace(/&(#39|amp|lt|gt|quot|nbsp);/g, (_, k) => ENT[k])
    .replace(/\s+/g, ' ')
    .trim();

// 목록 페이지 → [{id, date, title, pinned}]
export function parseList(html) {
  const start = html.indexOf('<tbody');
  if (start < 0) return [];
  const body = html.slice(start, html.indexOf('</tbody>', start));
  const out = [];
  for (const row of body.match(/<tr[\s\S]*?<\/tr>/g) || []) {
    const cells = (row.match(/<td[\s\S]*?<\/td>/g) || []).map(text);
    const id = /nttId=(\d+)/.exec(row)?.[1];
    const date = cells.find((c) => /^\d{4}-\d{2}-\d{2}$/.test(c));
    if (!id || !date || cells.length < 2) continue;
    out.push({ id, date, title: cells[1], pinned: cells[0] === '공지' });
  }
  return out;
}

// 공지 본문에 적힌 CVE 번호 목록
export function parseNoticeCves(html) {
  const start = html.indexOf('class="content_html"');
  if (start < 0) return [];
  let end = html.indexOf('이전 글', start);
  if (end < 0) end = html.length;
  return [...new Set(html.slice(start, end).match(/CVE-\d{4}-\d{4,}/g) || [])].sort();
}

// 첫 화면의 '인터넷침해사고 경보단계' (s01~s04 = 관심~심각, 표시 없음 = 정상)
const ALERT = ['정상', '관심', '주의', '경계', '심각'];
export function parseAlertLevel(html) {
  const at = html.indexOf('침해사고 경보단계');
  if (at < 0) return null;
  const m = /<dl class="step(?:\s+s0(\d))?\s*"/.exec(html.slice(at, at + 3000));
  if (!m) return null;
  const step = m[1] ? Number(m[1]) : 0;
  return step >= 0 && step <= 4 ? { step, label: ALERT[step] } : null;
}

export function makeNotice(item, cves, bulkThreshold) {
  return {
    id: item.id,
    date: item.date,
    title: item.title,
    pinned: !!item.pinned,
    special: isSpecialNotice(item.title),
    bulk: cves.length >= bulkThreshold,
    cves,
  };
}
