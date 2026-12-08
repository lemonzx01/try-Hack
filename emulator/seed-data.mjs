// ชุดข้อมูลจำลอง + ตัวช่วย seed สำหรับการสาธิต 191 เชียงราย (emulator)
// สร้างข้อมูล 2 สถานี: MUEANG (สภ.เมืองเชียงราย) และ MAESAI (สภ.แม่สาย)
// ** เป็นข้อมูลจำลองล้วน ไม่มี PII จริงของบุคคล **
//
// ใช้ร่วมกันโดย: seed.mjs (emulator จริง), attack.mjs, และ test/firestore.rules.test.mjs
// การ seed จะ "ข้าม security rules เสมอ" (withSecurityRulesDisabled) เพื่อให้กฎชุด fixed
// ที่มีเงื่อนไขตอน create ไม่ปฏิเสธรูปแบบข้อมูล seed

import { doc, setDoc } from 'firebase/firestore';

export const STATION_A = 'MUEANG';   // สภ.เมืองเชียงราย  (ฝั่งผู้โจมตี)
export const STATION_B = 'MAESAI';   // สภ.แม่สาย        (ฝั่งเหยื่อ / คนละสถานี)

// uid ใช้เป็นทั้ง doc id ของ users/{uid} และ uid ของ authenticatedContext
export const UID = {
  A_patrol: 'uidA_patrol',  // PATROL_MOBILE @ MUEANG  -> ผู้โจมตีสิทธิ์ต่ำสุด
  A_duty:   'uidA_duty',    // DUTY_20 @ MUEANG        -> ใช้สาธิต F-05 (ออกรหัสเชิญข้ามสถานี)
  B_patrol: 'uidB_patrol',  // PATROL_MOBILE @ MAESAI  -> เหยื่อ
  B_cmd:    'uidB_cmd',     // STATION_CMD @ MAESAI    -> เหยื่อระดับหัวหน้า
};

export const DATASET = {
  users: {
    [UID.A_patrol]: { uid: UID.A_patrol, role: 'PATROL_MOBILE', station: STATION_A, active: true, approvedBy: null,       email: 'patrolA@demo.local', name: 'จนท.สายตรวจ เอ' },
    [UID.A_duty]:   { uid: UID.A_duty,   role: 'DUTY_20',       station: STATION_A, active: true, approvedBy: 'uidA_cmd', email: 'duty20A@demo.local', name: 'ร้อยเวร 20 เอ' },
    [UID.B_patrol]: { uid: UID.B_patrol, role: 'PATROL_MOBILE', station: STATION_B, active: true, approvedBy: null,       email: 'patrolB@demo.local', name: 'จนท.สายตรวจ บี' },
    [UID.B_cmd]:    { uid: UID.B_cmd,    role: 'STATION_CMD',   station: STATION_B, active: true, approvedBy: 'uidB_adm', email: 'cmdB@demo.local',    name: 'หัวหน้า สภ. บี' },
  },
  roster: {
    'patrolB@demo.local': { email: 'patrolB@demo.local', station: STATION_B, name: 'จนท.สายตรวจ บี', rank: 'ส.ต.ท.' },
    'patrolA@demo.local': { email: 'patrolA@demo.local', station: STATION_A, name: 'จนท.สายตรวจ เอ', rank: 'ส.ต.ท.' },
  },
  forcePlan: {
    // doc id = รหัสสถานี (กฎ fixed อ่านด้วย canReadStation(<doc id>))
    [STATION_A]: { station: STATION_A, shift: 'ผลัดเช้า', note: 'แผนกำลังพล สภ.เมือง' },
    [STATION_B]: { station: STATION_B, shift: 'ผลัดเช้า', note: 'แผนกำลังพล สภ.แม่สาย (ลับเฉพาะสถานี)' },
  },
  teamRoster: {
    [STATION_A]: { station: STATION_A, teams: ['ชุด1', 'ชุด2'] },
    [STATION_B]: { station: STATION_B, teams: ['ชุดA', 'ชุดB'] },
  },
  forceMonths: {
    'MAESAI-2569-01': { station: STATION_B, month: '2569-01', total: 42 },
  },
  audit: {
    // ต้องมี field uid (กฎ fixed ผูก create ด้วย uid==request.auth.uid) และ station (ใช้อ่านระดับสถานี)
    'aud-0001': { uid: UID.B_cmd, station: STATION_B, action: 'LOGIN', ts: '2569-10-08T08:00:00+07:00' },
  },
  inviteCodes: {
    'INV-MAESAI-001': { code: 'INV-MAESAI-001', station: STATION_B, active: true },
  },
  config: {
    app: { version: '1.0', name: 'RTM 191 CR (demo)' },
  },
  photos: {
    'ph-0001': { uid: UID.B_cmd, url: 'mock://photo/1' },
  },
};

// seed ทั้งชุดเข้าไปใน RulesTestEnvironment หนึ่ง ๆ โดยข้าม security rules
export async function seed(env) {
  await env.withSecurityRulesDisabled(async (ctx) => {
    const db = ctx.firestore();
    for (const [coll, docs] of Object.entries(DATASET)) {
      for (const [id, data] of Object.entries(docs)) {
        await setDoc(doc(db, coll, id), data);
      }
    }
  });
}
