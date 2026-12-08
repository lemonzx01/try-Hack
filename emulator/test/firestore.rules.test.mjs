// =====================================================================
//  พิสูจน์ before/after ของ Firestore Security Rules — 191 เชียงราย
//  รันด้วย:  npm test   (จะถูกห่อด้วย `firebase emulators:exec` อัตโนมัติ)
//  ต้องมี:   Java JDK 21+ (Firestore emulator เป็นโปรแกรม Java) + อินเทอร์เน็ตครั้งแรก
//            (ดาวน์โหลด emulator jar)
//
//  กลไก: emulator ตัวเดียว แต่ใช้ 2 projectId เพื่อไม่ให้ 2 ชุดกฎทับกัน
//    - demo-vuln  โหลด firestore.vuln.rules  (สภาพ "ก่อนแก้" / มีช่องโหว่)
//    - demo-fixed โหลด firestore.rules       (สภาพ "หลังแก้" / กฎจากรายงาน)
//  แต่ละ finding ยืนยัน 2 ด้าน: โจมตี "สำเร็จ" บน vuln และ "ถูกปฏิเสธ" บน fixed
//  + มี positive control พิสูจน์ว่ากฎ fixed ยังอนุญาตการใช้งานที่ถูกต้อง (ไม่ใช่ deny ทุกอย่าง)
// =====================================================================

import { readFileSync } from 'node:fs';
import { test, before, after, describe } from 'node:test';
import {
  initializeTestEnvironment,
  assertSucceeds,
  assertFails,
} from '@firebase/rules-unit-testing';
import { doc, getDoc, setDoc, updateDoc, deleteDoc } from 'firebase/firestore';
import { seed, UID, STATION_A, STATION_B } from '../seed-data.mjs';

const vulnRules  = readFileSync(new URL('../firestore.vuln.rules', import.meta.url), 'utf8');
const fixedRules = readFileSync(new URL('../firestore.rules',      import.meta.url), 'utf8');

const HOSTPORT = { host: '127.0.0.1', port: 8080 };

let vulnEnv, fixedEnv;

before(async () => {
  vulnEnv = await initializeTestEnvironment({
    projectId: 'demo-vuln',
    firestore: { rules: vulnRules, ...HOSTPORT },
  });
  fixedEnv = await initializeTestEnvironment({
    projectId: 'demo-fixed',
    firestore: { rules: fixedRules, ...HOSTPORT },
  });
  await vulnEnv.clearFirestore();
  await fixedEnv.clearFirestore();
  await seed(vulnEnv);
  await seed(fixedEnv);
});

after(async () => {
  if (vulnEnv)  await vulnEnv.cleanup();
  if (fixedEnv) await fixedEnv.cleanup();
});

// ตัวช่วย: ได้ Firestore ที่ทำงานในนามผู้ใช้คนหนึ่ง
const asPatrolA = (env) => env.authenticatedContext(UID.A_patrol).firestore(); // PATROL_MOBILE @ MUEANG
const asDutyA   = (env) => env.authenticatedContext(UID.A_duty).firestore();   // DUTY_20 @ MUEANG
const asUnauth  = (env) => env.unauthenticatedContext().firestore();           // ไม่ล็อกอิน

// =====================================================================
describe('BEFORE — firestore.vuln.rules : ช่องโหว่เปิดอยู่ (การโจมตีต้องสำเร็จ)', () => {
  test('F-01 IDOR: สายตรวจ A อ่านข้อมูลสถานี B ได้ (users/roster/forcePlan/audit)', async () => {
    const a = asPatrolA(vulnEnv);
    await assertSucceeds(getDoc(doc(a, 'users', UID.B_patrol)));
    await assertSucceeds(getDoc(doc(a, 'roster', 'patrolB@demo.local')));
    await assertSucceeds(getDoc(doc(a, 'forcePlan', STATION_B)));
    await assertSucceeds(getDoc(doc(a, 'audit', 'aud-0001')));
  });

  test('F-02 Privilege escalation: A เขียน role=ADMIN ให้ตัวเองได้', async () => {
    const a = asPatrolA(vulnEnv);
    await assertSucceeds(updateDoc(doc(a, 'users', UID.A_patrol), { role: 'ADMIN', active: true }));
  });

  test('F-03 Unauthenticated read: อ่าน users โดยไม่ล็อกอินได้', async () => {
    const anon = asUnauth(vulnEnv);
    await assertSucceeds(getDoc(doc(anon, 'users', UID.A_patrol)));
  });

  test('F-04 Audit tampering: ปลอม actor / แก้ / ลบ audit ได้', async () => {
    const a = asPatrolA(vulnEnv);
    await assertSucceeds(setDoc(doc(a, 'audit', 'aud-forged'), { uid: UID.B_cmd, station: STATION_B, action: 'FORGED' })); // ปลอม actor เป็นคนอื่น
    await assertSucceeds(updateDoc(doc(a, 'audit', 'aud-0001'), { action: 'TAMPERED' }));                                  // แก้ย้อนหลัง
    await assertSucceeds(deleteDoc(doc(a, 'audit', 'aud-0001')));                                                          // ลบร่องรอย
  });

  test('F-05 Cross-station invite: DUTY_20 ของ A ออกรหัสเชิญให้สถานี B ได้', async () => {
    const d = asDutyA(vulnEnv);
    await assertSucceeds(setDoc(doc(d, 'inviteCodes', 'INV-X-999'), { code: 'INV-X-999', station: STATION_B, active: true }));
  });
});

// =====================================================================
describe('AFTER — firestore.rules : ช่องโหว่ถูกปิด (การโจมตีต้องถูกปฏิเสธ)', () => {
  test('F-01 IDOR ถูกปฏิเสธ: อ่านข้ามสถานีไม่ได้', async () => {
    const a = asPatrolA(fixedEnv);
    await assertFails(getDoc(doc(a, 'users', UID.B_patrol)));
    await assertFails(getDoc(doc(a, 'roster', 'patrolB@demo.local')));
    await assertFails(getDoc(doc(a, 'forcePlan', STATION_B)));
    await assertFails(getDoc(doc(a, 'audit', 'aud-0001')));
  });

  test('F-01 positive control: อ่านของสถานีตัวเองได้ (own user + own forcePlan)', async () => {
    const a = asPatrolA(fixedEnv);
    await assertSucceeds(getDoc(doc(a, 'users', UID.A_patrol)));
    await assertSucceeds(getDoc(doc(a, 'forcePlan', STATION_A)));
  });

  test('F-02 Privilege escalation ถูกปฏิเสธ (แก้ role/active ตัวเองไม่ได้)', async () => {
    const a = asPatrolA(fixedEnv);
    await assertFails(updateDoc(doc(a, 'users', UID.A_patrol), { role: 'ADMIN', active: true }));
  });

  test('F-02 positive control: แก้ฟิลด์ที่อนุญาต (phone) ได้', async () => {
    const a = asPatrolA(fixedEnv);
    await assertSucceeds(updateDoc(doc(a, 'users', UID.A_patrol), { phone: '0800000000' }));
  });

  test('F-02 create: สมัครเองด้วยสิทธิ์สูงไม่ได้ / ด้วยค่าเริ่มต้นที่ถูกต้องได้', async () => {
    const okUid = 'uidA_new';
    const okCtx = fixedEnv.authenticatedContext(okUid).firestore();
    await assertSucceeds(setDoc(doc(okCtx, 'users', okUid),
      { uid: okUid, role: 'PATROL_MOBILE', station: STATION_A, active: false, approvedBy: null }));

    const badUid = 'uidA_new2';
    const badCtx = fixedEnv.authenticatedContext(badUid).firestore();
    await assertFails(setDoc(doc(badCtx, 'users', badUid),
      { uid: badUid, role: 'ADMIN', station: STATION_A, active: true, approvedBy: null }));
  });

  test('F-03 Unauthenticated read ถูกปฏิเสธ', async () => {
    const anon = asUnauth(fixedEnv);
    await assertFails(getDoc(doc(anon, 'users', UID.A_patrol)));
  });

  test('F-04 Audit: แก้/ลบไม่ได้ และปลอม actor ไม่ได้', async () => {
    const a = asPatrolA(fixedEnv);
    await assertFails(updateDoc(doc(a, 'audit', 'aud-0001'), { action: 'TAMPERED' }));
    await assertFails(deleteDoc(doc(a, 'audit', 'aud-0001')));
    await assertFails(setDoc(doc(a, 'audit', 'aud-forged'),
      { uid: UID.B_cmd, station: STATION_B, action: 'FORGED' })); // actor ปลอม (uid != ผู้กระทำ)
  });

  test('F-04 positive control: สร้าง audit ของตัวเอง (uid ตรงกับผู้กระทำ) ได้', async () => {
    const a = asPatrolA(fixedEnv);
    await assertSucceeds(setDoc(doc(a, 'audit', 'aud-self'),
      { uid: UID.A_patrol, station: STATION_A, action: 'LOGIN' }));
  });

  test('F-05 Cross-station invite ถูกปฏิเสธ / ออกให้สถานีตัวเองได้', async () => {
    const d = asDutyA(fixedEnv);
    await assertFails(setDoc(doc(d, 'inviteCodes', 'INV-X-999'),
      { code: 'INV-X-999', station: STATION_B, active: true }));   // ข้ามสถานี -> ปฏิเสธ
    await assertSucceeds(setDoc(doc(d, 'inviteCodes', 'INV-A-001'),
      { code: 'INV-A-001', station: STATION_A, active: true }));   // สถานีตัวเอง -> อนุญาต
  });
});
