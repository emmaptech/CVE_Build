// 위협 레이더의 분류와 배치 계산. 화면(DOM)을 건드리지 않으므로 그대로 테스트할 수 있다.
// 방향(칸)은 회사가 아니라 아래에 정해 둔 분류이고, 순서와 자리는 날마다 같다.

// 분류를 바꾸려면 이 목록만 고치면 된다. 위에서부터 먼저 맞는 분류로 들어가고, 어디에도 안 맞으면 기타.
// v = 회사 이름, p = 제품 이름 (CISA 목록에 있으면 그 이름, 없으면 CVE의 첫 제품)
export const CATS = [
  { name: 'OS', group: 'OS', test: ({ v, p }) => /^(Microsoft )?Windows( (\d|Server|RT|NT)|$)/i.test(p) || (/^Linux$/i.test(v) && /^(Linux|Kernel)/i.test(p)) || (/^apple/i.test(v) && /^(macOS|iOS|iPadOS)/i.test(p)) || /Red Hat Enterprise Linux|^Android$|^Ubuntu|^Debian Linux|FreeBSD|^AIX|^VIOS/i.test(p) },
  { name: 'Apache', group: '웹서버', test: ({ p }) => /Apache HTTP Server|^httpd/i.test(p) },
  { name: 'Nginx', group: '웹서버', test: ({ p }) => /nginx/i.test(p) },
  { name: 'Tomcat', group: '웹서버', test: ({ p }) => /tomcat/i.test(p) },
  { name: 'DB', group: 'DB', test: ({ v, p }) => /oracle database|database server|mysql|mariadb|sql server|postgres|redis|tibero|\bdb2\b|cassandra|elasticsearch|sqlite|sap hana/i.test(p) || /^MongoDB( Server)?$/i.test(p) || (/mongodb/i.test(v) && /server/i.test(p)) },
  { name: 'Cisco', group: '네트워크', test: ({ v }) => /^cisco/i.test(v) },
  { name: 'Broadcom', group: '네트워크', test: ({ v }) => /broadcom|vmware/i.test(v) },
  // 하드웨어는 서버 하드웨어만: 서버 본체, 관리 보드(BMC·iDRAC·iLO), 서버용 BIOS·펌웨어
  { name: '하드웨어', group: '하드웨어', test: ({ p }) => /poweredge|idrac|proliant|integrated lights-out|\bilo\b|xclarity|thinksystem|supermicro|\bbmc\b|baseboard management|\bipmi\b|\bxeon\b|\bepyc\b|server (bios|firmware)|primergy|\bcimc\b/i.test(p) },
  { name: '기타', group: '기타', test: () => true },
];

const key = (r) => ({ v: r.kev?.vp?.[0] || r.pr?.[0]?.[0] || '', p: r.kev?.vp?.[1] || r.pr?.[0]?.[1] || '' });
export const catOf = (r) => { const k = key(r); return CATS.findIndex((c) => c.test(k)); };

// 같은 CVE는 언제나 같은 자리에 찍히도록, 번호에서 뽑아내는 난수.
function hashRand(str) {
  let h = 2166136261;
  for (let i = 0; i < str.length; i++) h = Math.imul(h ^ str.charCodeAt(i), 16777619);
  return () => {
    h = Math.imul(h ^ (h >>> 15), 2246822507);
    h = Math.imul(h ^ (h >>> 13), 3266489909);
    return ((h ^= h >>> 16) >>> 0) / 4294967296;
  };
}

// 글자 너비 어림: 한글은 거의 정사각, 영문·숫자는 그 절반 남짓.
export const textWidth = (str, size, bold) =>
  [...String(str)].reduce((w, ch) => w + (/[가-힣]/.test(ch) ? 0.93 : /[A-Z]/.test(ch) ? 0.68 : /[a-z]/.test(ch) ? 0.56 : /[0-9]/.test(ch) ? 0.6 : 0.3), 0) * size * (bold ? 1.04 : 1);

// 넓은 자리용과 좁은 자리용 치수. 좁은 쪽은 원을 줄이고 글자를 키워, 화면에서 글자가 13px 아래로 내려가지 않게 한다.
export const WIDE = { rmax: 300, pad: 150, vpad: 92, font: 25, group: true, dot: 1, minShare: 0.062 };
export const COMPACT = { rmax: 236, pad: 116, vpad: 106, font: 30, group: false, dot: 0.85, minShare: 0.066 };

// 점이 이보다 많으면 하나하나 자리를 비교하지 않고 규칙적인 무늬로 뿌린다(수천 건도 바로 그려진다).
const MANY = 400;

// 레이더 한 장의 배치를 계산한다. 고리 = 등급(중심이 긴급), 칸 = 분류.
// rings: 고리 수. 4면 긴급~보통, 5면 맨 바깥에 미평가 고리를 하나 더 둔다.
export function layoutRadar(items, { rmax, pad, vpad, font, group, dot, minShare, rings = 4 } = WIDE) {
  const W = (rmax + pad) * 2, H = (rmax + vpad) * 2, cx = W / 2, cy = H / 2;
  const R = (rings === 5 ? [0, 0.22, 0.42, 0.6, 0.78, 1] : [0, 0.28, 0.587, 0.833, 1]).map((k) => k * rmax);
  const TIERS = R.slice(1).map((_, i) => i + 1);
  const SIZE = { 1: 10 * dot, 2: 6.5 * dot, 3: 5.5 * dot, 4: 5 * dot, 5: 4.5 * dot };
  const last = CATS.length - 1;
  const share = CATS.map(() => 0);
  const cat = new Map();
  for (const r of items) { const i = catOf(r); cat.set(r.id, i); share[i]++; }

  // 칸 너비: 건수의 제곱근에 비례하되, 이름표가 자기 칸 정면에 겹치지 않고 들어갈 만큼은 키운다. 남는 만큼을 기타가 쓴다.
  const f2 = font * 0.88, lineGap = font * 1.15, GAP = font * 0.7, LH = font * 2.35;
  const num = (v) => v.toLocaleString('ko-KR');
  const second = CATS.map((c, i) => (!group || c.group === c.name ? `${num(share[i])}건` : `${c.group} · ${num(share[i])}건`));
  const lw = CATS.map((c, i) => Math.max(textWidth(c.name, font, true), textWidth(second[i], f2)));
  const raw = share.map((n) => Math.sqrt(n + 1)), rs = raw.reduce((a, b) => a + b, 0);
  const base = raw.map((w) => w / rs);
  const frac = base.map((f, i) => (i === last ? f : Math.max(f, minShare)));
  let start = [], span = [];
  const lay = () => {
    frac[last] = 1 - frac.slice(0, last).reduce((a, b) => a + b, 0);
    start = [];
    frac.reduce((acc, f, i) => ((start[i] = acc), acc + f * 2 * Math.PI), -Math.PI / 2);
    span = frac.map((f) => f * 2 * Math.PI);
  };
  lay();
  const LR = rmax + 24;
  for (let n = 0; n < 6; n++) {
    for (let i = 0; i < last; i++) {
      const am = start[i] + span[i] / 2, cs = Math.abs(Math.cos(am)), sn = Math.abs(Math.sin(am));
      const need = cs > 0.3 && sn < 0.95 ? Math.min((LH + GAP * 0.4) / (LR * cs), (lw[i] + GAP) / (LR * Math.max(sn, 0.05))) : (lw[i] + GAP) / (LR * sn);
      frac[i] = Math.max(base[i], minShare, Math.min(need / (2 * Math.PI), 0.14));
    }
    const used = frac.slice(0, last).reduce((a, b) => a + b, 0);
    if (used > 0.72) for (let i = 0; i < last; i++) frac[i] *= 0.72 / used; // 기타 자리는 남긴다
    lay();
  }

  // 점: 같은 칸·같은 고리 안에서 서로 최대한 떨어지게, 고리 이름표 자리는 피해서 놓는다.
  const placed = [];
  const many = items.length > MANY, total = new Map(), seen = new Map();
  if (many) for (const r of items) { const k = cat.get(r.id) * 8 + r.tier; total.set(k, (total.get(k) || 0) + 1); }
  // 많을 때 점 크기: 고리마다 가장 빽빽한 칸에서도 점이 서로 붙지 않을 만큼으로 줄인다.
  const fit = {};
  for (const [k, cnt] of total) {
    const t = k % 8, si = (k - t) / 8, lo = R[t - 1] + SIZE[t] + 7 * dot, hi = R[t] - SIZE[t] - 6 * dot;
    const room = Math.sqrt(((hi * hi - lo * lo) / 2) * span[si] * 0.92 / cnt);
    fit[t] = Math.min(fit[t] ?? SIZE[t], Math.max(0.36 * room, 1));
  }
  // 많을 때는 번호순으로 놓아, 정렬이나 검색을 바꿔도 같은 CVE가 되도록 같은 자리에 오게 한다.
  const dots = (many ? [...items].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)) : items).map((r) => {
    const si = cat.get(r.id), rand = hashRand(r.id);
    const lo = R[r.tier - 1] + (r.tier === 1 ? 18 * dot : SIZE[r.tier] + 7 * dot), hi = R[r.tier] - SIZE[r.tier] - 6 * dot;
    if (many) {
      // 해바라기 씨 무늬: 각도는 황금비로 돌리고, 반지름은 넓이가 고르게 나뉘도록 잡는다.
      const k = si * 8 + r.tier, j = seen.get(k) || 0;
      seen.set(k, j + 1);
      const a = start[si] + (0.04 + 0.92 * ((0.5 + j * 0.61803399) % 1)) * span[si];
      const rr = Math.sqrt(lo * lo + (hi * hi - lo * lo) * ((j + 0.5) / total.get(k)));
      return { r, x: cx + rr * Math.cos(a), y: cy + rr * Math.sin(a), size: fit[r.tier], cat: si };
    }
    let best = null;
    for (let k = 0; k < 60; k++) {
      const a = start[si] + (0.08 + rand() * 0.84) * span[si], rr = lo + (hi - lo) * Math.sqrt(rand());
      const x = cx + rr * Math.cos(a), y = cy + rr * Math.sin(a);
      let d = Infinity;
      for (const p of placed) d = Math.min(d, Math.hypot(p.x - x, p.y - y));
      if (Math.abs(x - cx) < font * 2.2 && y < cy && TIERS.some((t) => Math.abs(y - (cy - R[t] + font * 0.7)) < font * 0.8)) d -= 1000;
      if (!best || d > best.d) best = { x, y, d };
    }
    placed.push(best);
    return { r, x: best.x, y: best.y, size: SIZE[r.tier], cat: si };
  });

  // 이름표: 상자의 한가운데를 그 칸의 중심선 위에 두고, 원에 닿지 않을 때까지만 그 선을 따라 바깥으로 민다.
  const labels = CATS.map((c, i) => {
    const am = start[i] + span[i] / 2, cs = Math.cos(am), sn = Math.sin(am);
    const w = lw[i], h = LH, clear = rmax + 15 + font * 0.5 + Math.max(0, sn - 0.6) * font * 0.55; // 아래쪽은 조금 더 띄운다
    let t = rmax;
    for (; t < rmax * 2; t += 2) {
      const nx = Math.max(Math.abs(t * cs) - w * 0.4, 0), ny = Math.max(Math.abs(t * sn) - h * 0.44, 0);
      if (Math.hypot(nx, ny) >= clear) break;
    }
    return { name: c.name, group: c.group, count: share[i], second: second[i], w, h, x0: cx + t * cs - w / 2, y0: cy + t * sn - h / 2, side: Math.abs(cs) > 0.72 };
  });
  // 그래도 이웃끼리 겹치면 겹친 만큼만 벌린다.
  for (let n = 0; n < 12; n++) for (let i = 0; i < labels.length; i++) {
    const a = labels[i], b = labels[(i + 1) % labels.length];
    const ox = Math.min(a.x0 + a.w, b.x0 + b.w) - Math.max(a.x0, b.x0) + GAP * 0.6, oy = Math.min(a.y0 + a.h, b.y0 + b.h) - Math.max(a.y0, b.y0) + GAP * 0.2;
    if (ox <= 0 || oy <= 0) continue;
    if (a.side && b.side) { const d = (oy / 2) * (a.y0 < b.y0 ? 1 : -1); a.y0 -= d; b.y0 += d; }
    else if (a.side !== b.side) { const sd = a.side ? a : b, ot = a.side ? b : a; sd.y0 += oy * (sd.y0 < ot.y0 ? -1 : 1); }
    else { const d = (ox / 2) * (a.x0 < b.x0 ? 1 : -1); a.x0 -= d; b.x0 += d; }
  }
  // 이름표가 그림 밖으로 나가 잘리지 않게 가장자리 안으로 들인다.
  for (const l of labels) { l.x0 = Math.min(Math.max(l.x0, 2), W - l.w - 2); l.y0 = Math.min(Math.max(l.y0, 2), H - l.h - 2); }
  for (const l of labels) { l.x = l.x0 + l.w / 2; l.y = l.y0 + font * 0.82; l.y2 = l.y + lineGap; }

  // 묶음 띠: 같은 분류(웹서버 3, 네트워크 2)를 바깥 띠 하나로 묶는다.
  const groups = [];
  CATS.forEach((c, i) => { const g = groups[groups.length - 1]; if (g && g.name === c.group) g.to = i; else groups.push({ name: c.group, from: i, to: i }); });
  const bands = groups.map((g) => ({ name: g.name, a0: start[g.from] + 0.022, a1: start[g.to] + span[g.to] - 0.022 }));
  const edges = CATS.map((c, i) => ({ a: start[i], major: i === 0 || CATS[i - 1].group !== c.group }));

  return { W, H, cx, cy, R, font, f2, share, start, span, dots, labels, bands, edges };
}

// 표로 보기용: 분류 × 등급 건수
export function countTable(items, rings = 4) {
  const rows = CATS.map((c) => ({ name: c.name, group: c.group, t: Array(rings).fill(0), n: 0 }));
  for (const r of items) { const row = rows[catOf(r)]; row.t[r.tier - 1]++; row.n++; }
  return rows;
}
