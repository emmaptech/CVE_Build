import test from 'node:test';
import assert from 'node:assert/strict';
import { parseList, parseNoticeCves, parseAlertLevel, makeNotice } from '../lib/kisa.mjs';

const LIST = `<table><thead><tr><th>번호</th><th>제목</th></tr></thead><tbody>
<tr><td class="num"><span>공지</span></td><td><a href="/kr/bbs/view.do?bbsId=B0000133&amp;nttId=72000">최근 사이버공격 대비 기업 보안강화 권고</a></td><td>295,391</td><td></td><td>2026-10-03</td></tr>
<tr><td class="num">2676</td><td><a href="/kr/bbs/view.do?searchCnd=&amp;bbsId=B0000133&amp;nttId=73310"> Fortinet 제품 &amp; 보안 업데이트 권고 </a></td><td>5,496</td><td></td><td>2026-12-10</td></tr>
<tr><td>머리글만 있는 줄</td></tr>
</tbody></table>`;

test('공지 목록 읽기', () => {
  assert.deepEqual(parseList(LIST), [
    { id: '72000', date: '2026-10-03', title: '최근 사이버공격 대비 기업 보안강화 권고', pinned: true },
    { id: '73310', date: '2026-12-10', title: 'Fortinet 제품 & 보안 업데이트 권고', pinned: false },
  ]);
  assert.deepEqual(parseList('<html>점검 중</html>'), []);
});

test('공지 본문에서 CVE 번호만 뽑는다 (본문 밖의 번호는 제외)', () => {
  const html = `<a>CVE-2020-0001</a><div class="content_html"><p>SSRF 취약점(CVE-2026-126260) [1]</p><td>CVE-2026-126260</td><td>CVE-2026-99</td><td>CVE-2026-126261</td></div><div>이전 글 CVE-2026-777777</div>`;
  assert.deepEqual(parseNoticeCves(html), ['CVE-2026-126260', 'CVE-2026-126261']);
  assert.deepEqual(parseNoticeCves('<div>본문 없음</div>'), []);
});

test('경보단계 읽기', () => {
  const page = (cls) => `<a>경보단계</a><div class="alert"><span>인터넷침해사고 경보단계</span><dl class="${cls}"><dd></dd></dl></div>`;
  assert.deepEqual(parseAlertLevel(page('step s02')), { step: 2, label: '주의' });
  assert.deepEqual(parseAlertLevel(page('step s04')), { step: 4, label: '심각' });
  assert.deepEqual(parseAlertLevel(page('step')), { step: 0, label: '정상' });
  assert.equal(parseAlertLevel('<html>구조가 바뀐 페이지</html>'), null);
});

test('공지 정리: 묶음 공지와 특별 공지 표시', () => {
  const many = Array.from({ length: 120 }, (_, i) => `CVE-2026-${1000 + i}`);
  assert.equal(makeNotice({ id: '1', date: '2026-12-09', title: 'MS 12월 보안 위협에 따른 정기 보안 업데이트 권고' }, many, 100).bulk, true);
  const n = makeNotice({ id: '2', date: '2026-10-24', title: 'PHP 신규 취약점 임시 조치 권고' }, ['CVE-2026-115560'], 100);
  assert.equal(n.bulk, false);
  assert.equal(n.special, true);
});
