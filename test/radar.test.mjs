import test from 'node:test';
import assert from 'node:assert/strict';
import { CATS, catOf, layoutRadar, countTable, WIDE, COMPACT } from '../assets/radar.js';

const nameOf = (vendor, product, kev) => CATS[catOf({ id: 'x', pr: [[vendor, product]], kev })].name;

test('레이더 분류: 운영체제는 회사가 달라도 OS 하나로 모은다', () => {
  assert.equal(nameOf('Microsoft', 'Windows Server 2016'), 'OS');
  assert.equal(nameOf('Microsoft', 'Windows 11 Version 24H2'), 'OS');
  assert.equal(nameOf('Linux', 'Linux'), 'OS');
  assert.equal(nameOf('Linux', 'Kernel'), 'OS');
  assert.equal(nameOf('Apple', 'macOS'), 'OS');
  assert.equal(nameOf('Microsoft', 'Windows Admin Center'), '기타');
  assert.equal(nameOf('Microsoft', 'Exchange Server'), '기타');
});

test('레이더 분류: 웹서버 3종과 DB', () => {
  assert.equal(nameOf('Apache Software Foundation', 'Apache HTTP Server'), 'Apache');
  assert.equal(nameOf('F5', 'NGINX Open Source'), 'Nginx');
  assert.equal(nameOf('Apache Software Foundation', 'Apache Tomcat'), 'Tomcat');
  assert.equal(nameOf('Apache Software Foundation', 'Apache Struts'), '기타');
  assert.equal(nameOf('MongoDB Inc', 'MongoDB Server'), 'DB');
  assert.equal(nameOf('SAP_SE', 'SAP HANA'), 'DB');
  assert.equal(nameOf('PostgreSQL', 'PostgreSQL'), 'DB');
  assert.equal(nameOf('Microsoft', 'SQL Server 2022'), 'DB');
});

test('레이더 분류: 네트워크는 Cisco와 Broadcom(VMware)만, 나머지 장비는 기타', () => {
  assert.equal(nameOf('Cisco', 'Secure Email Gateway'), 'Cisco');
  assert.equal(nameOf('Broadcom', 'Brocade Fabric OS'), 'Broadcom');
  assert.equal(nameOf('VMware', 'vCenter Server'), 'Broadcom');
  assert.equal(nameOf('Citrix', 'NetScaler ADC'), '기타');
  assert.equal(nameOf('Fortinet', 'FortiManager'), '기타');
  assert.equal(nameOf('F5', 'BIG-IP APM'), '기타');
});

test('레이더 분류: 하드웨어는 서버 하드웨어만', () => {
  assert.equal(nameOf('Dell', 'iDRAC9'), '하드웨어');
  assert.equal(nameOf('HPE', 'Integrated Lights-Out 5'), '하드웨어');
  assert.equal(nameOf('Supermicro', 'BMC Firmware'), '하드웨어');
  assert.equal(nameOf('NVIDIA', 'GeForce GPU Display Driver'), '기타');
  assert.equal(nameOf('TP-Link', 'Archer AX21'), '기타');
});

test('레이더 분류: CISA 목록의 이름이 있으면 그 이름을 먼저 본다', () => {
  assert.equal(nameOf('n/a', 'n/a', { vp: ['Cisco', 'IOS XE'] }), 'Cisco');
  assert.equal(nameOf('', '', undefined), '기타');
});

const sample = () => {
  const items = [];
  const add = (n, vendor, product, tier) => { for (let i = 0; i < n; i++) items.push({ id: `CVE-2026-${items.length + 1000}`, pr: [[vendor, product]], tier, s: 8 }); };
  add(10, 'Microsoft', 'Windows Server 2022', 2); add(2, 'MongoDB Inc', 'MongoDB Server', 3); add(1, 'Cisco', 'IOS XE', 1); add(70, 'Acme', 'Widget', 3); add(5, 'Acme', 'Gadget', 1);
  return items;
};

for (const [label, geom] of [['넓은 화면', WIDE], ['좁은 화면', COMPACT]]) {
  test(`레이더 배치(${label}): 칸은 한 바퀴를 꼭 채우고 이름표는 서로 겹치지 않는다`, () => {
    for (const items of [sample(), []]) {
      const L = layoutRadar(items, geom);
      assert.ok(Math.abs(L.span.reduce((a, b) => a + b, 0) - Math.PI * 2) < 1e-6);
      assert.equal(L.labels.length, CATS.length);
      assert.equal(L.dots.length, items.length);
      for (let i = 0; i < L.labels.length; i++) {
        const a = L.labels[i];
        assert.ok(a.x0 >= 0 && a.x0 + a.w <= L.W && a.y0 >= 0 && a.y0 + a.h <= L.H, `${a.name} 이름표가 그림 밖으로 나감`);
        for (let j = i + 1; j < L.labels.length; j++) {
          const b = L.labels[j];
          assert.ok(!(a.x0 < b.x0 + b.w && b.x0 < a.x0 + a.w && a.y0 < b.y0 + b.h && b.y0 < a.y0 + a.h), `${a.name} 이름표와 ${b.name} 이름표가 겹침`);
        }
      }
    }
  });

  test(`레이더 배치(${label}): 점은 자기 등급 고리 안에 찍히고, 같은 자료면 늘 같은 자리`, () => {
    const L = layoutRadar(sample(), geom), again = layoutRadar(sample(), geom);
    L.dots.forEach((d, i) => {
      const dist = Math.hypot(d.x - L.cx, d.y - L.cy);
      assert.ok(dist >= L.R[d.r.tier - 1] - 0.01 && dist <= L.R[d.r.tier] + 0.01, `${d.r.id}가 등급 ${d.r.tier} 고리를 벗어남`);
      assert.deepEqual([d.x, d.y], [again.dots[i].x, again.dots[i].y]);
    });
  });
}

test('표로 보기: 분류 × 등급 건수의 합이 전체 건수와 같다', () => {
  const items = sample(), rows = countTable(items);
  assert.equal(rows.length, CATS.length);
  assert.equal(rows.reduce((a, r) => a + r.n, 0), items.length);
  for (const r of rows) assert.equal(r.t.reduce((a, b) => a + b, 0), r.n);
  const by = Object.fromEntries(rows.map((r) => [r.name, r]));
  assert.deepEqual(by.OS.t, [0, 10, 0, 0]);
  assert.deepEqual(by.Cisco.t, [1, 0, 0, 0]);
  assert.deepEqual(by['기타'].t, [5, 0, 70, 0]);
});

// 대시보드는 같은 계산에 미평가 고리(5번째)와 수천 건짜리 화면을 더해 쓴다.
const big = (n) =>
  Array.from({ length: n }, (_, i) => ({
    id: `CVE-2026-${String(100000 + i)}`,
    tier: (i % 5) + 1,
    pr: [i % 7 === 0 ? ['Microsoft', 'Windows 11'] : i % 11 === 0 ? ['Cisco', 'IOS XE'] : ['Acme', `Widget ${i}`]],
  }));

for (const n of [60, 3000]) {
  test(`레이더 배치(고리 5개, ${n}건): 미평가까지 자기 고리와 자기 분류 칸 안에 찍힌다`, () => {
    const items = big(n), L = layoutRadar(items, { ...WIDE, rings: 5, dot: n > 400 ? 0.34 : 1 });
    assert.equal(L.R.length, 6);
    assert.equal(L.dots.length, n);
    const tau = 2 * Math.PI;
    for (const d of L.dots) {
      const dist = Math.hypot(d.x - L.cx, d.y - L.cy);
      assert.ok(Number.isFinite(d.x) && Number.isFinite(d.y) && d.size > 0, `${d.r.id} 자리가 숫자가 아님`);
      assert.ok(dist >= L.R[d.r.tier - 1] - 0.01 && dist <= L.R[d.r.tier] + 0.01, `${d.r.id}가 등급 ${d.r.tier} 고리를 벗어남`);
      const off = (((Math.atan2(d.y - L.cy, d.x - L.cx) - L.start[d.cat]) % tau) + tau) % tau;
      assert.ok(off <= L.span[d.cat] + 1e-9, `${d.r.id}가 자기 분류 칸을 벗어남`);
      assert.equal(d.cat, catOf(d.r));
    }
  });
}

test('레이더 배치(많을 때): 목록 순서가 바뀌어도 같은 CVE는 같은 자리', () => {
  const items = big(1200), opt = { ...WIDE, rings: 5, dot: 0.5 };
  const at = (L) => new Map(L.dots.map((d) => [d.r.id, [d.x, d.y]]));
  const a = at(layoutRadar(items, opt)), b = at(layoutRadar([...items].reverse(), opt));
  for (const [id, xy] of a) assert.deepEqual(b.get(id), xy);
});

test('레이더 배치(많을 때): 같은 고리의 점은 서로 붙지 않을 만큼 작아진다', () => {
  const L = layoutRadar(big(3000), { ...WIDE, rings: 5, dot: 0.34 });
  const ring = L.dots.filter((d) => d.r.tier === 3 && d.cat === CATS.length - 1);
  let near = Infinity;
  for (let i = 0; i < ring.length; i++) for (let j = i + 1; j < ring.length; j++) near = Math.min(near, Math.hypot(ring[i].x - ring[j].x, ring[i].y - ring[j].y));
  assert.ok(near > ring[0].size * 1.5, `가장 가까운 두 점 사이 ${near.toFixed(2)}, 점 반지름 ${ring[0].size.toFixed(2)}`);
});

test('표로 보기(고리 5개): 미평가 칸까지 센다', () => {
  const items = big(60), rows = countTable(items, 5);
  for (const r of rows) { assert.equal(r.t.length, 5); assert.equal(r.t.reduce((a, b) => a + b, 0), r.n); }
  assert.equal(rows.reduce((a, r) => a + r.t[4], 0), items.filter((r) => r.tier === 5).length);
});
