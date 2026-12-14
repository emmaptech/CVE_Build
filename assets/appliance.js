// 전용 OS 장비 가려내기. 화면(DOM)을 건드리지 않으므로 그대로 테스트할 수 있다.
// 이런 장비는 관리자가 장비 안에서 스크립트를 돌릴 수 없어, 상세 창에 '검사기 제작' 버튼을 내놓지 않는다.
// 범위는 네트워크·보안 장비와 NAS·스토리지다. 가상화 호스트(ESXi)와 서버 관리 보드·펌웨어는 넣지 않았다.
// 목록을 바꾸려면 이 파일만 고치면 된다.
// v = 회사 이름, p = 제품 이름 (레이더 분류와 같은 기준: CISA 목록에 있으면 그 이름, 없으면 CVE의 첫 제품)

// 장비 회사의 제품이라도 PC나 일반 서버에 깔아 쓰는 프로그램은 장비가 아니다.
const NOT_DEVICE = /client|agent|anyconnect|webex|jabber|netextender|connect tunnel|assistant|desktop|endpoint|zonealarm|harmony|packet tracer|qfinder|qsync|broadworks/i;

const RULES = [
  // 네트워크·보안 장비: 회사의 제품이 거의 다 장비인 곳
  ({ v }) => /^(cisco|fortinet|juniper|sonicwall|check ?point|barracuda|zyxel|mikrotik|draytek|d-?link|tp-?link|netgear|ubiquiti|tenda|totolink|linksys|ruijie|h3c|arista|watchguard|a10 networks|ruckus|extreme networks|peplink|teltonika|iptime|efm)/i.test(v),
  // 네트워크·보안 장비: 다른 제품도 파는 회사는 장비 이름으로 가린다
  ({ v, p }) => /netscaler/i.test(`${v} ${p}`),
  ({ p }) => /pan-os|big-ip|big-iq|f5os|junos|session smart|arubaos|aos-cx|central on-premises|fireware/i.test(p),
  ({ v, p }) => /ivanti|pulse ?secure/i.test(v) && /connect secure|policy secure|sentry|cloud services app|zta gateway/i.test(p),
  ({ v, p }) => /sophos/i.test(v) && /firewall|utm|sfos|\bxg\b/i.test(p),
  // NAS·스토리지
  ({ v }) => /^(synology|qnap|netapp|asustor|terramaster)/i.test(v),
  ({ p }) => /\bontap\b|my cloud|terastation|linkstation|powerscale|isilon|data domain|powerstore/i.test(p),
];

const key = (r) => ({ v: r.kev?.vp?.[0] || r.pr?.[0]?.[0] || '', p: r.kev?.vp?.[1] || r.pr?.[0]?.[1] || '' });
// extra: 관리 페이지에서 더한 낱말(소문자). add에 든 낱말이 회사·제품 이름에 있으면 장비로, skip에 있으면 장비가 아닌 것으로 본다. skip이 먼저다.
export function isAppliance(r, extra = {}) {
  const k = key(r);
  const name = `${k.v} ${k.p}`.toLowerCase();
  const has = (words) => (words || []).some((w) => w && name.includes(w));
  if (has(extra.skip)) return false;
  if (has(extra.add)) return true;
  return !NOT_DEVICE.test(k.p) && RULES.some((test) => test(k));
}
