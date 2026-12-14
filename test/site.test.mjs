import test from 'node:test';
import assert from 'node:assert/strict';
import { setSite, isHidden, isPinned, noteOf, onMain, pinnedOf, statsUrl, noticeOf, applianceExtra } from '../assets/site.js';
import { pageName } from '../assets/stats.js';
import { isAppliance } from '../assets/appliance.js';

test('관리 페이지에서 정한 값 읽기', () => {
  setSite({ hidden: ['CVE-2026-10001'], pinned: ['CVE-2026-10002', 'bad', 3], notes: { 'CVE-2026-10002': '패치 예정', nope: 'x', 'CVE-2026-10003': '' }, notice: { text: ' 점검 ', level: 'warn' }, appliance: { add: ['hikvision'], skip: [1, 'webex'] }, statsUrl: 'https://stats.example.test/' });
  assert.equal(isHidden('CVE-2026-10001'), true);
  assert.equal(isPinned('CVE-2026-10002'), true);
  assert.equal(isPinned('bad'), false);
  assert.equal(noteOf('CVE-2026-10002'), '패치 예정');
  assert.equal(noteOf('CVE-2026-10003'), '');
  assert.deepEqual(noticeOf(), { text: '점검', level: 'warn' });
  assert.deepEqual(applianceExtra(), { add: ['hikvision'], skip: ['webex'] });
  assert.equal(statsUrl(), 'https://stats.example.test');
  for (const bad of ['http://stats.example.test', 'javascript:alert(1)', 'https://a b', 7, undefined]) assert.equal(setSite({ statsUrl: bad }).statsUrl, '', String(bad));
  // 값이 없는 옛 데이터에서도 그대로 돈다
  setSite(undefined);
  assert.equal(isHidden('CVE-2026-10001'), false);
  assert.deepEqual(noticeOf(), { text: '', level: 'info' });
});

test('첫 화면에 올릴 것: 기간 안의 것과 고정한 것, 숨긴 것과 미평가는 뺀다', () => {
  setSite({ hidden: ['CVE-2026-3'], pinned: ['CVE-2026-0004', 'CVE-2026-0005', 'CVE-2026-0006'] });
  const from = '2026-12-08';
  const rec = (id, fa, tier) => ({ id, fa, tier });
  assert.equal(onMain(rec('CVE-2026-0001', '2026-12-08', 2), from), true);
  assert.equal(onMain(rec('CVE-2026-0002', '2026-12-07', 2), from), false);
  assert.equal(onMain(rec('CVE-2026-0004', '2026-11-01', 3), from), true); // 고정: 기간이 지나도
  assert.equal(onMain(rec('CVE-2026-0005', '2026-12-10', 5), from), false); // 미평가는 고정해도 올리지 않는다
  setSite({ hidden: ['CVE-2026-0006'], pinned: ['CVE-2026-0004', 'CVE-2026-0005', 'CVE-2026-0006'] });
  assert.equal(onMain(rec('CVE-2026-0006', '2026-12-10', 1), from), false); // 숨김이 고정보다 먼저
  const rows = [rec('CVE-2026-0006', '2026-12-10', 1), rec('CVE-2026-0005', '2026-12-10', 3), rec('CVE-2026-0004', '2026-11-01', 2), rec('CVE-2026-0001', '2026-12-10', 1)];
  assert.deepEqual(pinnedOf(rows).map((r) => r.id), ['CVE-2026-0004', 'CVE-2026-0005']);
});

test('접속 집계에 보내는 화면 이름: 파일 이름과 메뉴만', () => {
  const at = (pathname, search = '') => pageName({ pathname, search });
  assert.equal(at('/CVE_Build/'), 'index');
  assert.equal(at('/CVE_Build/board.html'), 'board');
  assert.equal(at('/CVE_Build/list.html', '?view=all&q=secret'), 'list:all');
  assert.equal(at('/CVE_Build/dashboard.html', '?view=watch'), 'dashboard:watch');
  assert.equal(at('/CVE_Build/list.html', '?view=<script>'), 'list');
  assert.equal(at('/CVE_Build/list.html', '?q=apache'), 'list');
});

test('검사기 제작 버튼: 관리자가 넣은 낱말로 장비 판정을 더하거나 뺀다', () => {
  const cam = { id: 'x', pr: [['Hikvision', 'DS-2CD']] };
  const fw = { id: 'y', pr: [['Fortinet', 'FortiOS']] };
  assert.equal(isAppliance(cam), false);
  assert.equal(isAppliance(cam, { add: ['hikvision'], skip: [] }), true);
  assert.equal(isAppliance(fw), true);
  assert.equal(isAppliance(fw, { add: [], skip: ['fortios'] }), false);
  assert.equal(isAppliance(fw, { add: ['fortinet'], skip: ['fortios'] }), false); // 빼기가 먼저
  assert.equal(isAppliance(fw, {}), true);
});
