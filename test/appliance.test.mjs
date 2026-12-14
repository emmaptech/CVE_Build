import test from 'node:test';
import assert from 'node:assert/strict';
import { isAppliance } from '../assets/appliance.js';

const is = (vendor, product, kev) => isAppliance({ id: 'x', pr: [[vendor, product]], kev });

test('전용 OS 장비: 네트워크·보안 장비', () => {
  for (const [v, p] of [
    ['Fortinet', 'FortiOS'],
    ['Fortinet', 'FortiManager'],
    ['Palo Alto Networks', 'PAN-OS'],
    ['F5', 'BIG-IP'],
    ['F5', 'BIG-IP APM'],
    ['Citrix', 'NetScaler ADC'],
    ['Citrix NetScaler', 'ADC'],
    ['NetScaler', 'ADC'],
    ['SonicWall', 'SonicOS'],
    ['SonicWall', 'SMA1000'],
    ['Cisco', 'Secure Firewall ASA Software and Cisco Secure FTD Software'],
    ['Cisco', 'IOS XE Software'],
    ['Juniper Networks', 'Session Smart Router'],
    ['Hewlett Packard Enterprise (HPE)', 'Juniper Session Smart Conductor and Session Smart Router'],
    ['Hewlett Packard Enterprise (HPE)', 'Central On-Premises (COP)'],
    ['checkpoint', 'Quantum Security Gateway'],
    ['Check Point', 'Multiple Products'],
    ['Ivanti', 'Connect Secure'],
    ['Ivanti', 'Sentry'],
    ['Barracuda Networks', 'Barracuda Email Security Gateway (ESG)'],
    ['Sophos', 'SG UTM'],
    ['Zyxel', 'GS1900-24E firmware'],
    ['MikroTik', 'RouterOS'],
  ])
    assert.equal(is(v, p), true, `${v} ${p}`);
});

test('전용 OS 장비: NAS·스토리지', () => {
  for (const [v, p] of [
    ['Synology', 'DiskStation Manager (DSM)'],
    ['QNAP Systems Inc.', 'QTS'],
    ['NetApp', 'ONTAP 9'],
    ['Western Digital', 'My Cloud OS 5'],
  ])
    assert.equal(is(v, p), true, `${v} ${p}`);
});

test('전용 OS 장비: 장비 회사의 것이라도 PC·서버에 깔아 쓰는 프로그램은 아니다', () => {
  for (const [v, p] of [
    ['Fortinet', 'FortiClientWindows'],
    ['Cisco', 'Cisco Secure Client'],
    ['Cisco', 'Webex App'],
    ['Cisco', 'BroadWorks'],
    ['SonicWall', 'NetExtender'],
    ['Synology', 'Synology Drive Client'],
    ['Check Point', 'Harmony Endpoint'],
    ['F5', 'NGINX Plus'],
    ['Ivanti', 'Endpoint Manager'],
    ['Citrix', 'Virtual Apps and Desktops'],
    ['Sophos', 'Intercept X'],
  ])
    assert.equal(is(v, p), false, `${v} ${p}`);
});

test('전용 OS 장비: 일반 OS·소프트웨어, 가상화 호스트, 서버 관리 보드는 아니다', () => {
  for (const [v, p] of [
    ['Microsoft', 'Windows Server 2022'],
    ['Microsoft', 'Microsoft Exchange Server Subscription Edition RTM'],
    ['Linux', 'Linux'],
    ['Apache Software Foundation', 'Apache HTTP Server'],
    ['getsentry', 'sentry'],
    ['VMware', 'VMware ESX'],
    ['Broadcom', 'VMware vCenter'],
    ['Dell', 'iDRAC9'],
    ['Mitel', 'MiCollab'],
    ['', ''],
  ])
    assert.equal(is(v, p), false, `${v} ${p}`);
  assert.equal(isAppliance({ id: 'x' }), false); // 제품 정보가 없는 레코드
});

test('전용 OS 장비: CISA 목록의 이름이 있으면 그 이름을 먼저 본다', () => {
  assert.equal(is('n/a', 'n/a', { vp: ['Fortinet', 'FortiOS'] }), true);
  assert.equal(is('Fortinet', 'FortiOS', { vp: ['Microsoft', 'Windows'] }), false);
});
