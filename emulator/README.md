# Emulator Demo — ระบบสั่งการสายตรวจ 191 เชียงราย (before/after security rules)

สภาพแวดล้อมสาธิต **Firebase Firestore Emulator** สำหรับพิสูจน์ช่องโหว่ F-01..F-05 และการแก้
แบบ **ก่อน/หลัง** โดยไม่แตะระบบจริง — ปลอดภัย รันซ้ำได้ ใช้ข้อมูลจำลองล้วน

> ⚠️ **ข้อมูลทั้งหมดเป็นของจำลอง** (2 สถานี: MUEANG = สภ.เมืองเชียงราย, MAESAI = สภ.แม่สาย)
> `firestore.vuln.rules` คือกฎ "มีช่องโหว่โดยตั้งใจ" — **ห้าม deploy ขึ้น production**

---

## 0) ความต้องการล่วงหน้า (ครั้งเดียว)

| ต้องมี | สถานะเครื่องนี้ | ติดตั้ง |
|---|---|---|
| Node.js ≥ 18 | ✅ v22 | — |
| **Java JDK ≥ 21** (Firestore emulator เป็นโปรแกรม Java) | ❌ **ยังไม่มี** | ดูด้านล่าง |
| อินเทอร์เน็ต (ครั้งแรก ดาวน์โหลด emulator jar) | — | — |

**ติดตั้ง Java (เลือกอย่างใดอย่างหนึ่ง):**

```powershell
# A) winget (ต้องกด Yes ที่หน้าต่าง UAC) — แนะนำ
winget install --id Microsoft.OpenJDK.21 -e
# ปิด–เปิดเทอร์มินัลใหม่ แล้วตรวจ:
java -version        # ต้องขึ้น 21.x
```

```powershell
# B) แบบพกพา ไม่ต้องสิทธิ์ admin — แตกไฟล์ให้ได้ C:\jdk-21\bin\java.exe
#    ดาวน์โหลด: https://aka.ms/download-jdk/microsoft-jdk-21-windows-x64.zip
#    แล้วตั้งค่าเฉพาะตอนรัน (ไม่ถาวร):
$env:JAVA_HOME = "C:\jdk-21"; $env:Path = "$env:JAVA_HOME\bin;$env:Path"
```

> ไม่มี Java → emulator จะไม่บูต และขึ้น `Error: Could not spawn 'java -version'...`

**ติดตั้ง dependency ของโฟลเดอร์นี้:**
```powershell
cd F:\Code\try-Hack\emulator
npm install
```
(firebase-tools ไม่ต้องติดตั้งเอง — สคริปต์เรียกผ่าน `npx -y firebase-tools@15.38.1`)

---

## 1) โหมด A — พิสูจน์อัตโนมัติ (คำสั่งเดียว, ดีสุดสำหรับยืนยันผล)

```powershell
npm test
```
สิ่งที่เกิดขึ้น: boot Firestore emulator → รันชุดทดสอบที่โหลดกฎ **2 ชุดพร้อมกัน**
(`demo-vuln` ใช้ `firestore.vuln.rules`, `demo-fixed` ใช้ `firestore.rules`) → ปิด emulator →
คืน exit code ตามผลเทส

ทุก finding ถูกยืนยัน 2 ด้าน:

| Finding | กฎ vuln (ก่อน) | กฎ fixed (หลัง) |
|---|---|---|
| F-01 IDOR อ่านข้ามสถานี | โจมตี **สำเร็จ** | **permission-denied** |
| F-02 ยกตัวเองเป็น ADMIN | **สำเร็จ** | **denied** (+ แก้ phone ได้ = positive control) |
| F-03 อ่านโดยไม่ล็อกอิน | **สำเร็จ** | **denied** |
| F-04 ปลอม/แก้/ลบ audit | **สำเร็จ** | **denied** (+ สร้าง audit ของตัวเองได้) |
| F-05 ออกรหัสเชิญข้ามสถานี | **สำเร็จ** | **denied** (+ ออกให้สถานีตัวเองได้) |

ผลเทสเขียว = เรื่อง before/after จริงทั้งหมด (กฎ vuln ปล่อย, กฎ fixed ปิด, และ fixed ยังใช้งานปกติได้)

---

## 2) โหมด B — สาธิตสด + ดูข้อมูลใน Emulator UI (เห็นภาพ เหมาะโชว์หน้าชั้น)

เปิด 2 เทอร์มินัล

**เทอร์มินัล 1 — เปิด emulator (เลือกชุดกฎ):**
```powershell
npm run emu:vuln     # โหลดกฎ "ก่อนแก้" (มีช่องโหว่)
#   หรือ
npm run emu          # โหลดกฎ "หลังแก้" (จากรายงาน)
```
เปิด UI: http://127.0.0.1:4000/firestore

**เทอร์มินัล 2 — ยิงผู้โจมตี (สิทธิ์ PATROL_MOBILE สถานี MUEANG):**
```powershell
npm run attack
```
- รันตอนเปิดด้วย `emu:vuln` → เห็น 🔴 อ่าน users สถานี B รั่ว + ยกตัวเองเป็น ADMIN สำเร็จ
- รันตอนเปิดด้วย `emu` → เห็น 🟢 ทุกอย่าง `permission-denied`

สลับ 2 รอบนี้คือภาพ **before → after** ที่ชัดที่สุดสำหรับอาจารย์
(อยากดูข้อมูลเฉย ๆ ใน UI: `npm run seed` แล้วเปิด UI)

---

## 3) ไฟล์ในโฟลเดอร์นี้

| ไฟล์ | หน้าที่ |
|---|---|
| `firestore.rules` | กฎ **หลังแก้** (คัดลอกจาก `report/firestore.rules`) |
| `firestore.vuln.rules` | กฎ **ก่อนแก้** (จำลองช่องโหว่ F-01..F-05) |
| `firebase.json` / `firebase.vuln.json` | config ชี้ไปกฎ fixed / vuln ตามลำดับ |
| `.firebaserc` | ตั้ง project = `demo-191` (ทำงาน offline ไม่ต้องล็อกอิน Google) |
| `seed-data.mjs` | ชุดข้อมูลจำลอง 2 สถานี + ตัวช่วย seed (ข้าม rules) |
| `seed.mjs` | seed เข้า emulator ที่รันอยู่ (สำหรับดูใน UI) |
| `attack.mjs` | ผู้โจมตีสด (F-01, F-02) ยิง emulator |
| `test/firestore.rules.test.mjs` | ชุดพิสูจน์ before/after อัตโนมัติ |

---

## 4) เชื่อมกับคู่มือสาธิต

ใช้คู่กับ [`../report/demo-runbook.md`](../report/demo-runbook.md):
โหมด B (emu:vuln → attack → emu → attack) ใช้แทน "ฉาก 1–2 แล้วตามด้วยฉาก 4–5" ได้ทั้งดุ้น
โดยไม่ต้องแตะแอปจริง — เหมาะเป็นทั้งโหมดสาธิตหลักและแผนสำรองถ้าเน็ต/แอปจริงมีปัญหา

> หมายเหตุสคีมา: ชื่อฟิลด์ tenant ใช้ `station` ตามที่อ่านได้จาก `report/firestore.rules`
> หากแอปจริงใช้ `unitId`/`unitCode` ให้แก้ให้ตรงกันทั้ง `*.rules` และ `seed-data.mjs`
