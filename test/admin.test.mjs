import test from 'node:test';
import assert from 'node:assert/strict';
import * as lib from '../lib/admin.mjs';
import * as worker from '../cloudflare/worker.js';

const PREV = { watchTypes: ['rce', 'auth'], featuredWindowDays: 7, retentionDays: 90, translateTiers: [1, 2], translatePerRun: 40, statsUrl: 'https://stats.example.test', other: 'keep' };

test('admin.json 다듬기: 모양이 틀린 것은 버리고 정해진 모양으로 맞춘다', () => {
  assert.deepEqual(lib.cleanAdmin(undefined), { notice: { text: '', level: 'info' }, pinned: [], notes: {}, tiers: {}, appliance: { add: [], skip: [] } });
  const out = lib.cleanAdmin({
    notice: { text: '  점검  안내\n입니다 ', level: 'warn', extra: 1 },
    pinned: ['CVE-2026-2', 'CVE-2026-20000', 'CVE-2026-10000', 'CVE-2026-20000', '<b>', 7],
    notes: { 'CVE-2026-10000': '  패치   예정 ', 'CVE-2026-30000': '   ', bad: 'x', 'CVE-2026-40000': 5 },
    tiers: { 'CVE-2026-10000': 1, 'CVE-2026-20000': 5, 'CVE-2026-30000': '2', nope: 1 },
    appliance: { add: [' HikVision ', 'hikvision', 'a', 3], skip: 'cisco' },
    unknown: true,
  });
  assert.deepEqual(out, {
    notice: { text: '점검 안내 입니다', level: 'warn' },
    pinned: ['CVE-2026-10000', 'CVE-2026-20000'],
    notes: { 'CVE-2026-10000': '패치 예정' },
    tiers: { 'CVE-2026-10000': 1 },
    appliance: { add: ['hikvision'], skip: [] },
  });
  assert.equal(lib.cleanAdmin({ notice: { text: 'x'.repeat(500) } }).notice.text.length, 200);
  assert.equal(lib.cleanAdmin({ pinned: Array.from({ length: 80 }, (_, i) => `CVE-2026-${10000 + i}`) }).pinned.length, 50);
});

test('config.json 다듬기: 범위를 벗어난 값은 이전 값을 두고, 다루지 않는 항목은 그대로 둔다', () => {
  assert.deepEqual(lib.cleanConfig({}, PREV), PREV);
  assert.deepEqual(lib.cleanConfig({ watchTypes: ['dos', 'rce', 'bogus'], featuredWindowDays: 14, retentionDays: 120, translateTiers: [3, 1, 9], translatePerRun: 0, statsUrl: 'https://evil.example', other: 'x' }, PREV), {
    ...PREV,
    watchTypes: ['rce', 'dos'],
    featuredWindowDays: 14,
    retentionDays: 120,
    translateTiers: [1, 3],
    translatePerRun: 0,
  });
  const bad = lib.cleanConfig({ watchTypes: [], featuredWindowDays: 0, retentionDays: 29, translateTiers: 'all', translatePerRun: 2.5 }, PREV);
  assert.deepEqual(bad, PREV);
  assert.deepEqual(lib.cleanConfig({ translateTiers: [] }, PREV).translateTiers, []); // 번역 끄기는 허용
  assert.equal(lib.cleanConfig({ featuredWindowDays: 31 }, PREV).featuredWindowDays, 7);
  assert.equal(lib.cleanConfig({ retentionDays: 366 }, PREV).retentionDays, 90);
});

test('다시 가져올 CVE 번호 읽기', () => {
  assert.deepEqual(lib.parseIds(' cve-2026-12345, CVE-2025-0001;CVE-2026-12345\nhttps://x/CVE-2024-99999999 '), ['CVE-2024-99999999', 'CVE-2025-0001', 'CVE-2026-12345']);
  assert.deepEqual(lib.parseIds(''), []);
  assert.deepEqual(lib.parseIds(undefined), []);
  assert.deepEqual(lib.parseIds('CVE-26-1 hello'), []);
});

test('관리 페이지(Worker)에 들어 있는 같은 함수가 같은 결과를 낸다', () => {
  const admins = [undefined, null, 'x', [], {}, { notice: { text: ' a  b ', level: 'warn' } }, { pinned: ['CVE-2026-20000', 'CVE-2026-10000', 'no'], notes: { 'CVE-2026-10000': ' m ' }, tiers: { 'CVE-2026-10000': 4, 'CVE-2026-2': 2 }, appliance: { add: ['Zyxel', 'x'], skip: ['Cisco Webex'] } }];
  for (const raw of admins) assert.deepEqual(worker.cleanAdmin(raw), lib.cleanAdmin(raw));
  const configs = [undefined, {}, { watchTypes: ['mem'] }, { watchTypes: 'x', featuredWindowDays: '7', retentionDays: 365, translateTiers: [4], translatePerRun: 200 }];
  for (const raw of configs) assert.deepEqual(worker.cleanConfig(raw, PREV), lib.cleanConfig(raw, PREV));
  for (const text of ['', 'cve-2026-1234 CVE-2020-99999', 5, null]) assert.deepEqual(worker.parseIds(text), lib.parseIds(text));
});
