// seed ข้อมูลจำลองเข้า emulator ที่ "กำลังรันอยู่"
// ขั้นตอน:
//   1) เปิด emulator ก่อน (อีกหน้าต่างเทอร์มินัล):  npm run emu   หรือ   npm run emu:vuln
//   2) รัน:  npm run seed
//   3) เปิด Emulator UI ดูข้อมูล:  http://127.0.0.1:4000/firestore
//
// เชื่อมต่อในนามโปรเจกต์ demo-191 ที่ 127.0.0.1:8080 แล้วเขียนข้อมูลโดยข้าม security rules

import { initializeTestEnvironment } from '@firebase/rules-unit-testing';
import { seed } from './seed-data.mjs';

const env = await initializeTestEnvironment({
  projectId: 'demo-191',
  firestore: { host: '127.0.0.1', port: 8080 },
});

await env.clearFirestore();
await seed(env);
await env.cleanup();

console.log('✅ seed demo-191 เรียบร้อย (2 สถานี: MUEANG / MAESAI)');
console.log('   เปิด Emulator UI:  http://127.0.0.1:4000/firestore');
