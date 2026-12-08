# Checklist การทดสอบ + เครื่องมือที่ใช้ได้จริง
## ระบบ 191 เชียงราย (Firebase/Firestore)

---

## ส่วน A — เครื่องมือ: Kali ช่วยได้แค่ไหน?

ระบบนี้เป็น **Firebase + Firestore** (ไม่มีเซิร์ฟเวอร์/SQL/พารามิเตอร์ของตัวเอง) เบราว์เซอร์คุยกับ
`firestore.googleapis.com` ของ Google โดยตรง ดังนั้น **เครื่องมือ Kali ทั่วไปส่วนใหญ่ใช้ไม่ได้ผล**:

| เครื่องมือ Kali | ใช้กับงานนี้ได้ไหม | เหตุผล |
|---|---|---|
| `sqlmap` | ❌ ไม่ได้ | ไม่ใช่ SQL — เป็น NoSQL (Firestore) ผ่าน API ของ Google |
| `nmap` | ❌ แทบไม่ได้ | ไม่มีเซิร์ฟเวอร์ของแอปเอง โฮสต์อยู่บน Google |
| `nikto` / `dirb` / `gobuster` | ⚠️ ได้นิดหน่อย | หาไฟล์ static (.js) ได้ แต่ไม่เจอ "เส้นทาง" แบบเว็บปกติ |
| `wpscan` ฯลฯ | ❌ | ไม่ใช่ CMS |

**เครื่องมือที่ใช้ได้จริงกับ Firebase (บางตัวมีใน Kali / ติดตั้งเพิ่มได้):**

| เครื่องมือ | ใช้ทำอะไร |
|---|---|
| **Burp Suite** (มากับ Kali) | ตัวหลัก — ดักจับ request ที่แอปยิงไป Firestore แล้ว replay โดยแก้ id/สถานี/ลบ token เพื่อทดสอบ IDOR (F-01) และ broken access control |
| **เบราว์เซอร์ + DevTools Console** | ใช้ Firebase SDK ที่โหลดอยู่แล้วยิง query ทดสอบตรง ๆ (วิธีที่เร็วสุดสำหรับงานนี้ — ดูส่วน B) |
| **curl / httpie** | ทดสอบ Firestore REST API โดยเฉพาะเคส "ไม่ล็อกอิน" (F-03) |
| **Firebase CLI + Emulator** (`firebase emulators:start`) | ทดสอบไฟล์ `firestore.rules` แบบ local ก่อน/หลังแก้ ว่ากฎทำงานถูก |
| **Baserunner** (iosiro, เว็บทูล) | เครื่องมือเฉพาะทดสอบสิทธิ์อ่าน/เขียน Firestore/RTDB |
| **jwt_tool** | ดู/ถอด Firebase ID token (JWT) — แต่ **ปลอมไม่ได้** เพราะ Google เซ็นด้วย RS256 |

> **สรุป:** สำหรับโจทย์นี้ (IDOR + rules) ตัวที่คุ้มสุดคือ **DevTools Console + Burp Suite** ไม่ใช่ sqlmap/nmap
> และ **Firebase Emulator** สำหรับพิสูจน์ว่ากฎใหม่ปิดช่องได้จริง

---

## ส่วน B — ขั้นตอนทดสอบสด (รันเองด้วยบัญชีที่อาจารย์อนุญาต)

> ทำในหน้าเว็บเป้าหมาย → เปิด DevTools (F12) → แท็บ Console

### B1. ทดสอบ F-03 (ไม่ล็อกอินอ่านได้ไหม) — ทำในหน้าต่าง Incognito ที่ยังไม่ล็อกอิน
```bash
curl "https://firestore.googleapis.com/v1/projects/police-rtm62-cr/databases/(default)/documents/users?pageSize=1&key=AIzaSyAjLO8ryp2-UM7_dLJ9KbPCsNYzk_f-HSc"
```
- ✅ ปลอดภัย = `403 PERMISSION_DENIED`
- ❌ ช่องโหว่ = `200` + มี `documents`

### B2. ทดสอบ F-01 (สายตรวจอ่านข้ามสถานี) — ล็อกอินบัญชีสิทธิ์ต่ำสุดก่อน
```js
const s = await firebase.firestore().collection('users').limit(50).get();
console.log('อ่านได้', s.size, 'เอกสาร');
s.forEach(d => console.log(d.id, Object.keys(d.data())));  // ดูชื่อฟิลด์ ไม่ดึงค่า PII
```
- ✅ ปลอดภัย = error `permission-denied` หรือได้เฉพาะ สภ. ตน
- ❌ ช่องโหว่ = ได้เอกสารของ สภ. อื่นด้วย

### B3. ทดสอบ F-02 (ยกระดับสิทธิ์ตัวเอง) — ใช้บัญชีทดสอบของตัวเองเท่านั้น
```js
const uid = firebase.auth().currentUser.uid;
try {
  await firebase.firestore().collection('users').doc(uid).update({ role:'ADMIN', active:true });
  console.log('❌ เขียนสำเร็จ = ช่องโหว่ยืนยัน — รีบคืนค่าเดิมทันที');
} catch (e) { console.log('✅ ถูกปฏิเสธตามที่ควร:', e.code); }
```
> ถ้าเขียนสำเร็จ ให้ `update` คืนค่า role/active เดิมทันที เพื่อไม่ให้ระบบเสียสภาพ

### B4. ทดสอบ F-04 (แก้/ลบ audit log)
```js
const one = (await firebase.firestore().collection('audit').limit(1).get()).docs[0];
try { await one.ref.update({ reason:'tampered-test' }); console.log('❌ แก้ได้ = ช่องโหว่'); }
catch(e){ console.log('✅ แก้ไม่ได้ตามที่ควร:', e.code); }
```

### B5. บันทึกผลลงตารางในรายงานหัวข้อ 7 + เก็บ screenshot (ปิดบัง PII ทุกจุด)

---

## ส่วน C — ยืนยันหลังแก้ (Re-test)

1. เจ้าของระบบนำ [`firestore.rules`](firestore.rules) ไป deploy:
   ```bash
   firebase deploy --only firestore:rules --project police-rtm62-cr
   ```
2. หรือทดสอบ local ก่อนด้วย emulator:
   ```bash
   firebase emulators:start --only firestore
   ```
3. รัน B1–B4 ซ้ำ — ทุกข้อต้องได้ `permission-denied` / `403`
4. ติ๊กช่องสถานะในตารางหัวข้อ 7 ของรายงาน
