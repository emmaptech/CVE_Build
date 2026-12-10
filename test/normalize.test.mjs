import test from 'node:test';
import assert from 'node:assert/strict';
import { normalizeRecord, pickCvss, kstDay, rawUrl } from '../lib/normalize.mjs';

const sample = (over = {}) => ({
  cveMetadata: { cveId: 'CVE-2026-1234', state: 'PUBLISHED', datePublished: '2026-12-09T16:30:00.000Z', dateUpdated: '2026-12-10T01:00:00.000Z' },
  containers: {
    cna: {
      title: 'Example  Gateway   Command Injection',
      descriptions: [{ lang: 'ko', value: '한국어 설명' }, { lang: 'en', value: 'An unauthenticated attacker can execute arbitrary commands as root.' }],
      affected: [{ vendor: 'Example', product: 'Gateway' }, { vendor: 'Example', product: 'Gateway' }, { vendor: 'n/a', product: 'n/a' }],
      problemTypes: [{ descriptions: [{ cweId: 'CWE-78' }, { description: 'no id' }] }],
      metrics: [{ cvssV3_1: { baseScore: 9.8, version: '3.1', vectorString: 'CVSS:3.1/AV:N' } }],
      references: [{ url: 'https://example.com/advisory' }],
    },
    adp: [{ providerMetadata: { shortName: 'CISA-ADP' }, metrics: [{ other: { type: 'ssvc', content: { options: [{ Exploitation: 'poc' }, { Automatable: 'yes' }] } } }] }],
  },
  ...over,
});

test('레코드 변환: 필요한 항목만 뽑는다', () => {
  const r = normalizeRecord(sample());
  assert.equal(r.id, 'CVE-2026-1234');
  assert.equal(r.t, 'Example Gateway Command Injection');
  assert.equal(r.d, 'An unauthenticated attacker can execute arbitrary commands as root.');
  assert.equal(r.s, 9.8);
  assert.equal(r.src, 'CNA');
  assert.equal(r.e, 'poc');
  assert.deepEqual(r.pr, [['Example', 'Gateway']]);
  assert.deepEqual(r.cw, ['CWE-78']);
  assert.deepEqual(r.ty, ['priv', 'rce', 'auth']);
});

test('레코드 변환: 폐기된 CVE는 버린다', () => {
  assert.equal(normalizeRecord({ cveMetadata: { cveId: 'CVE-2026-1', state: 'REJECTED' }, containers: {} }), null);
  assert.equal(normalizeRecord(null), null);
});

test('레코드 변환: 등록 기관 점수가 없으면 CISA 평가 점수를 쓴다', () => {
  const j = sample();
  delete j.containers.cna.metrics;
  j.containers.adp[0].metrics.push({ cvssV3_1: { baseScore: 7.5, version: '3.1', vectorString: 'x' } });
  const r = normalizeRecord(j);
  assert.equal(r.s, 7.5);
  assert.equal(r.src, 'CISA-ADP');
});

test('레코드 변환: 점수도 악용 정보도 없으면 비워 둔다', () => {
  const j = sample();
  delete j.containers.cna.metrics;
  j.containers.adp = [{ metrics: [{ other: { type: 'ssvc', content: { options: [{ Exploitation: 'none' }] } } }] }];
  const r = normalizeRecord(j);
  assert.equal(r.s, null);
  assert.equal(r.e, null);
});

test('CVSS는 가장 최신 버전을 고른다', () => {
  const c = pickCvss([{ cvssV3_1: { baseScore: 8.8, version: '3.1' } }, { cvssV4_0: { baseScore: 9.3, version: '4.0' } }]);
  assert.equal(c.score, 9.3);
  assert.equal(c.ver, '4.0');
  assert.equal(pickCvss([{ other: {} }]), null);
});

test('날짜는 한국 시간 기준', () => {
  assert.equal(kstDay('2026-12-09T14:59:59Z'), '2026-12-09');
  assert.equal(kstDay('2026-12-09T15:00:00Z'), '2026-12-10');
  assert.equal(kstDay('엉뚱한 값'), null);
});

test('CVE 번호로 원본 주소를 만든다', () => {
  assert.equal(rawUrl('CVE-2026-148752'), 'https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/148xxx/CVE-2026-148752.json');
  assert.equal(rawUrl('CVE-2026-1234'), 'https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/1xxx/CVE-2026-1234.json');
  assert.equal(rawUrl('CVE-2024-0123'), 'https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2024/0xxx/CVE-2024-0123.json');
  assert.equal(rawUrl('nope'), null);
});
