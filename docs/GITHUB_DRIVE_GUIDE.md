# คู่มือละเอียด: ซิงค์อัปเดตไป GitHub เดิมอัตโนมัติ + ใช้ Google Drive ส่วนตัวเป็นฐานข้อมูลถาวร

คู่มือนี้อธิบายทีละขั้นตอนสำหรับ **FinTrack Cloud** เพื่อให้คุณสามารถ:
1. อัปเดตระบบเวอร์ชันใหม่ไปยัง **GitHub Repository เดิม** ได้ตลอดโดยไม่ต้องสร้างโปรเจกต์ใหม่ และให้ **GitHub Pages** เผยแพร่เว็บอัตโนมัติ
2. เชื่อมต่อ **Google Drive ส่วนตัว** ของคุณเป็นฐานข้อมูลหลัก (อ่าน/เขียน JSON และอัปโหลดรูปใบเสร็จอัตโนมัติผ่าน OAuth Client ID โดยไม่ต้องมี Backend Server)

---

## ส่วนที่ 1: วิธีซิงค์โค้ดอัปเดตไปยัง GitHub Repository เดิม (ไม่ต้องสร้างโปรเจกต์ใหม่)

> **ข้อสำคัญ**: AI Studio จะไม่ดันโค้ดขึ้น GitHub เงียบๆ ในพื้นหลัง แต่เมื่อเชื่อมต่อกับ **Repository เดิม** ครั้งเดียวแล้ว ในครั้งต่อไปเพียงกดปุ่ม GitHub เพื่อซิงค์การเปลี่ยนแปลง ระบบ GitHub Pages จะอัปเดตหน้าเว็บจริงให้อัตโนมัติภายใน ~1–2 นาที

### วิธีที่ A: ซิงค์ผ่านปุ่ม GitHub ใน AI Studio (แนะนำ)
1. กดปุ่ม **GitHub** (ที่แสดงในแชตหรือเมนูด้านบนของโปรเจกต์)
2. ในหน้าต่างเชื่อมต่อ:
   - หาก **เคยเชื่อมแล้ว**: ตรวจสอบว่าชี้ไปที่ **Repository เดิม** และ Branch **`main`**
   - หาก **ยังไม่เคยเชื่อมในเซสชันนี้**: เลือก Repository **เดิมของคุณ** (อย่ากด Create New Repository) และเลือก Branch หลัก (`main`)
3. กรอกข้อความ Commit สั้นๆ เช่น `Add Google Drive auto-sync` แล้วกด **Push / Sync**
4. เปิด GitHub → แท็บ **Actions** จะเห็นเวิร์กโฟลว์ `pages build and deployment` ทำงานอัตโนมัติ
5. รอประมาณ **1–2 นาที** แล้วเปิดลิงก์ GitHub Pages เดิมของคุณ (`https://<username>.github.io/<repo-name>/`) จากนั้นกด **Hard Refresh** (`Ctrl + Shift + R` หรือ `Cmd + Shift + R`) เพื่อรับเวอร์ชันล่าสุด

### วิธีที่ B: อัปเดตผ่าน Git CLI บนเครื่อง (ทางเลือก)
หากคุณ clone repo ลงเครื่องไว้แล้ว:
```bash
git status
git add index.html README.md docs/GITHUB_DRIVE_GUIDE.md .nojekyll
git commit -m "Update FinTrack Cloud with Google Drive auto-sync"
git push origin main
```
> ตรวจสอบว่า **Settings → Pages → Source** ตั้งเป็น **Deploy from a branch** (`main` / `/ (root)`) และเปิด **Enforce HTTPS** ไว้เสมอ

---

## ส่วนที่ 2: สร้าง Google OAuth Client ID เพื่อให้เว็บคุยกับ Google Drive ส่วนตัวได้

การเชื่อมต่อ Google Drive จากเว็บ GitHub Pages แบบไม่มี Backend ใช้มาตรฐาน **Google Identity Services (GIS)** โดยไม่ต้องใช้ Client Secret และใช้สิทธิ์แบบน้อยที่สุดคือ `https://www.googleapis.com/auth/drive.file` (เข้าถึงเฉพาะไฟล์และโฟลเดอร์ที่ FinTrack Cloud สร้างเองเท่านั้น ไม่เห็นไฟล์ส่วนตัวอื่นใน Drive ของคุณ)

### ขั้นตอนที่ 2.1: สร้างโปรเจกต์ใน Google Cloud Console
1. เปิดเบราว์เซอร์ไปที่ [Google Cloud Console](https://console.cloud.google.com/) และล็อกอินด้วยบัญชี Google ที่ต้องการใช้เก็บฐานข้อมูล
2. ด้านบนซ้าย คลิกที่ชื่อโปรเจกต์ → กด **New Project**
3. ตั้งชื่อโปรเจกต์ เช่น `FinTrack-Cloud-Drive` → กด **Create**
4. ตรวจสอบให้แน่ใจว่าแถบด้านบนเลือกโปรเจกต์ `FinTrack-Cloud-Drive` แล้ว

### ขั้นตอนที่ 2.2: เปิดใช้งาน Google Drive API
1. ไปที่เมนูด้านซ้าย **APIs & Services → Library**
2. พิมพ์ค้นหา **`Google Drive API`**
3. คลิกเข้าที่ **Google Drive API** → กดปุ่ม **Enable**

### ขั้นตอนที่ 2.3: ตั้งค่า OAuth Consent Screen
1. ไปที่ **APIs & Services → OAuth consent screen** (หรือ **Google Auth platform → Branding / Audience / Data Access** ใน UI ใหม่)
2. เลือกประเภทผู้ใช้เป็น **External** → กด **Create**
3. กรอกข้อมูลพื้นฐาน:
   - **App name**: `FinTrack Cloud`
   - **User support email**: อีเมล Google ของคุณ
   - **Developer contact information**: อีเมล Google ของคุณ
   - กด **Save and Continue**
4. ในหน้า **Scopes** (หรือ **Data Access**):
   - กด **Add or Remove Scopes**
   - ค้นหาและติ๊กเลือก **`.../auth/drive.file`** (`https://www.googleapis.com/auth/drive.file`)
   - กด **Update** → **Save and Continue**
5. ในหน้า **Test users** (หรือ **Audience → Test users**):
   - **สำคัญมาก!** ขณะแอปอยู่ในสถานะ **Testing** ให้กด **+ ADD USERS**
   - ใส่อีเมล Google ของคุณ (และอีเมลสมาชิกในทีมถ้ามีใช้ร่วมกัน)
   - กด **Save**

> **หมายเหตุ**: สถานะ **Testing** ใช้งานได้ฟรี 100% สำหรับตัวคุณเองและ Test users (สูงสุด 100 บัญชี) โดยไม่ต้องส่งให้ Google ตรวจสอบ

### ขั้นตอนที่ 2.4: สร้าง OAuth 2.0 Client ID (Web application)
1. ไปที่ **APIs & Services → Credentials** (หรือ **Google Auth platform → Clients**)
2. กด **+ Create Credentials → OAuth client ID**
3. ช่อง **Application type** เลือก **Web application**
4. ช่อง **Name** ตั้งชื่อ เช่น `FinTrack GitHub Pages`
5. ภายใต้หัวข้อ **Authorized JavaScript origins** กด **+ ADD URI** แล้วใส่ URL ให้ตรงทุกตัวอักษร:
   - สำหรับ GitHub Pages:
     ```text
     https://<username>.github.io
     ```
     **⚠️ ข้อควรระวังสำคัญ**: ใส่เฉพาะ Origin (`https://ชื่อผู้ใช้.github.io`) **ห้ามใส่เครื่องหมาย `/` ต่อท้าย และห้ามใส่ชื่อ `/<repo-name>` ต่อท้ายเด็ดขาด** (ตัวอย่างที่ถูก: `https://somchai.github.io` | ตัวอย่างที่ผิด: `https://somchai.github.io/fintrack/`)
   - หากต้องการทดสอบบนเครื่องตัวเอง/พรีวิว ให้กด **+ ADD URI** เพิ่มอีกบรรทัด:
     ```text
     http://localhost:3000
     ```
6. ช่อง **Authorized redirect URIs** **ไม่ต้องกรอกอะไร** (ปล่อยว่างไว้ได้สำหรับ GIS Popup Token Flow)
7. กดปุ่ม **Create**
8. คัดลอกค่า **Client ID** ที่ลงท้ายด้วย `.apps.googleusercontent.com` เก็บไว้

> **ความปลอดภัย**: **ห้าม** คัดลอกหรือนำ Client Secret ไปวางใน `index.html` หรือ GitHub Repository เด็ดขาด ระบบ FinTrack Cloud ใช้เฉพาะ **Client ID** ซึ่งปลอดภัยสำหรับฝั่งเบราว์เซอร์

---

## ส่วนที่ 3: เชื่อมต่อ Google Drive ในแอป FinTrack Cloud

1. เปิดเว็บแอป FinTrack Cloud ของคุณ (บน GitHub Pages `https://<username>.github.io/<repo-name>/`)
2. ล็อกอินเข้าใช้งาน → ไปที่แท็บ **สำรอง & ตั้งค่า** (`Backup & Settings`)
3. ด้านบนสุดจะพบแผง **ซิงค์ฐานข้อมูลอัตโนมัติกับ Google Drive ส่วนตัว**
4. วาง **Client ID** (`...apps.googleusercontent.com`) ลงในช่อง **Google OAuth Client ID** → กด **บันทึก Client ID**
5. ตรวจสอบให้แน่ใจว่าติ๊กถูกที่ช่อง **ซิงค์ขึ้น Google Drive อัตโนมัติทุกครั้งที่บันทึก / แก้ไข / ลบ**
6. กดปุ่ม **เชื่อมต่อด้วย Google** → เลือกบัญชี Google ของคุณ → กด **Allow / อนุญาต**
7. หากบน Google Drive ยังไม่มีไฟล์ฐานข้อมูล ระบบจะสร้างโครงสร้างโฟลเดอร์และอัปโหลดข้อมูลปัจจุบันขึ้นให้อัตโนมัติ:
   ```text
   My Drive/
   └── FinTrack_Drive/
       ├── Database/
       │   └── fintrack_cloud_db.json      (ฐานข้อมูลหลัก ไม่รวม Gemini API Key)
       └── Attachments/
           └── YYYY-MM/
               └── receipt_xxx.png         (ไฟล์รูปภาพใบเสร็จจริง)
   ```
8. เมื่อมีข้อมูลทั้งในเครื่องและบน Drive ที่เวลาอัปเดตต่างกัน ระบบจะเปิด **หน้าต่างเปรียบเทียบ** ให้คุณเลือกเองว่าจะ:
   - **ใช้ข้อมูลจาก Google Drive** (ดึงลงมาแทนที่ในเครื่อง)
   - **เขียนทับขึ้น Google Drive** (ส่งข้อมูลเครื่องนี้ขึ้นเป็นหลัก)
   เพื่อป้องกันการเขียนทับข้อมูลโดยไม่ได้ตั้งใจ

---

## ส่วนที่ 4: การทำงานอัตโนมัติ & การใช้งานหลายอุปกรณ์

- **ซิงค์อัตโนมัติเมื่อแก้ไข**: ทุกครั้งที่คุณเพิ่ม/แก้ไข/ลบรายการ แนบใบเสร็จ แก้ตั้งค่า หรือรีเซ็ตรหัสผ่าน ระบบจะบันทึกลง `localStorage` ทันทีและซิงค์ขึ้น `FinTrack_Drive/Database/fintrack_cloud_db.json` อัตโนมัติ (หน่วงเวลา 0.65 วินาทีเพื่อลดการยิง API ถี่เกินไป) พร้อมอัปโหลดไฟล์แนบใหม่ขึ้น `Attachments/YYYY-MM/`
- **เปิดใช้งานบนเครื่องอื่น (เช่น มือถือ / โน้ตบุ๊ก)**:
  1. เปิดลิงก์ GitHub Pages เดิม
  2. ไปที่แท็บ **สำรอง & ตั้งค่า** → วาง Client ID เดิม (หรือเก็บไว้) → กด **เชื่อมต่อด้วย Google**
  3. กด **ใช้ข้อมูลจาก Google Drive** ในหน้าต่างเปรียบเทียบ ข้อมูลและรูปใบเสร็จทั้งหมดจะดึงกลับมาครบ
- **ดูรูปใบเสร็จข้ามเครื่อง**: ใน Modal **หลักฐาน** หากภาพยังไม่ได้ถูกแคชในเครื่องนั้น จะมีปุ่ม **โหลดภาพตัวอย่างจาก Google Drive** และลิงก์ **เปิดไฟล์บน Google Drive**
- **ตัวบ่งชี้สถานะ**: แถบด้านบนขวา (ข้างปุ่มเลือกโทนสี) จะแสดงสถานะ Google Drive ตลอดเวลา:
  - `Drive: ยังไม่เชื่อม` — เก็บเฉพาะในเครื่อง
  - `กำลังซิงค์...` — กำลังรับ/ส่งข้อมูล
  - `Drive: ซิงค์แล้ว` — ข้อมูลล่าสุดตรงกับ Drive แล้ว
  - `Drive: ต้องเชื่อมใหม่` — โทเคนหมดอายุ หรือมีรายการค้างรอซิงค์

---

## ส่วนที่ 5: ความปลอดภัยที่ระบบจัดการให้

- **Access Token อยู่ใน RAM เท่านั้น**: โทเคน OAuth ไม่ถูกบันทึกลง `localStorage` หรือ `sessionStorage` และจะถูกล้างทันทีเมื่อกด **ออกจากระบบ** หรือ **ตัดการเชื่อมต่อ**
- **ไม่ส่ง Gemini API Key ขึ้น Drive**: ก่อนเขียนไฟล์ JSON ขึ้น Drive ระบบล้างค่า `geminiApiKey` ออกเสมอ และเมื่อดึงข้อมูลจาก Drive จะไม่ทับ `geminiApiKey` เดิมในเครื่อง
- **ใช้ Scope แคบที่สุด (`drive.file`)**: แอปเข้าถึงได้เฉพาะไฟล์ที่สร้างเองเท่านั้น
- **Audit Log กรองความลับ**: รหัสผ่าน, Salt, Hash และ API Key ถูกแทนที่ด้วย `[REDACTED]`

---

## ส่วนที่ 6: แก้ปัญหาที่พบบ่อย (Troubleshooting)

| อาการ / ข้อความผิดพลาด | สาเหตุ | วิธีแก้ไข |
| --- | --- | --- |
| `Error 400: origin_mismatch` หรือ `redirect_uri_mismatch` | Origin ใน Google Cloud Console ไม่ตรงกับลิงก์ที่เปิดอยู่ | เข้า **Credentials → OAuth client ID** แล้วตรวจว่าใส่ `https://<username>.github.io` **ไม่มี `/` และไม่มีชื่อ repo ต่อท้าย** (หากเปิดผ่าน `localhost` ให้เพิ่ม `http://localhost:3000`) |
| `Error 403: access_denied` (App has not completed Google verification) | อีเมลที่ใช้ล็อกอินยังไม่ได้เพิ่มเป็น Test User | เข้า **OAuth consent screen / Audience → Test users** แล้วเพิ่มอีเมลนั้น |
| สถานะขึ้น `โทเคนหมดอายุ (~1 ชม.)` | Google GIS กำหนดอายุ Access Token ในเบราว์เซอร์ประมาณ 1 ชั่วโมงเพื่อความปลอดภัย | กดปุ่ม **เชื่อมต่อด้วย Google** อีกครั้ง ระบบจะขอสิทธิ์ใหม่และซิงค์รายการที่ค้างไว้ให้ทันที |
| `โหลด Google Identity Services ไม่สำเร็จ` | ไม่มีอินเทอร์เน็ต หรือส่วนขยาย Ad-blocker บล็อก `accounts.google.com` | ตรวจสอบอินเทอร์เน็ต ปิดตัวบล็อกสคริปต์สำหรับโดเมน `accounts.google.com` แล้วรีเฟรชหน้า (ข้อมูลในเครื่องยังใช้งานได้ปกติ) |
| ป๊อปอัป Google ไม่เปิด | เบราว์เซอร์บล็อก Pop-up | อนุญาต Pop-up สำหรับเว็บ GitHub Pages ของคุณแล้วกดเชื่อมต่ออีกครั้ง |
| เปลี่ยนรหัสผ่านเข้าแอปแล้วข้อมูลจะหายไหม? | ไม่หาย | ใช้ปุ่ม **ลืมรหัสผ่าน? ตั้งรหัสผ่านใหม่ (เก็บข้อมูลไว้ครบ)** หน้า Login จากนั้นเชื่อมต่อ Drive เพื่อซิงค์แฮชรหัสผ่านใหม่ขึ้น Drive ได้เลย |

---

## ส่วนที่ 7: ตั้งค่า Google Maps จริง & การคงสถานะเมื่อกด F5 / Refresh

### 7.1 เปิดใช้งาน Google Maps จริงและค้นหาสถานที่อัตโนมัติบน GitHub Pages
บนหน้าพรีวิว AI Studio แอปจะดึงคีย์จาก Secret `VITE_GOOGLE_MAPS_API_KEY` ให้อัตโนมัติ แต่เมื่อเปิดใช้งานจริงบน **GitHub Pages** (`https://<username>.github.io/...`) ไฟล์ `index.html` แบบ static จะไม่มี Secret ฝั่ง build จึงแนะนำให้สร้างคีย์ของตัวเองและจำกัดโดเมนให้ปลอดภัย:
1. ใน Google Cloud Console โปรเจกต์เดิม ไปที่ **APIs & Services → Library** แล้วกด **Enable** ทั้ง 2 API:
   - **Maps JavaScript API**
   - **Places API (New)**
2. ไปที่ **APIs & Services → Credentials → Create Credentials → API key**
3. กดแก้ไขคีย์ → ตั้ง **Application restrictions** เป็น **Websites** และเพิ่ม:
   ```text
   https://<username>.github.io/*
   ```
   (และเพิ่ม `http://localhost:3000/*` หากต้องการทดสอบในเครื่อง)
4. ตั้ง **API restrictions** ให้เลือกเฉพาะ **Maps JavaScript API** และ **Places API (New)**
5. นำคีย์ไปวางในแอปแท็บ **สำรอง & ตั้งค่า → Google Maps API Key** แล้วกดบันทึก (คีย์นี้จะเก็บเฉพาะในเครื่องของคุณเท่านั้น **ไม่ถูกส่งขึ้น Google Drive** และ **ไม่บันทึกใน Audit Log**)

### 7.2 การคงสถานะเข้าสู่ระบบ & Google Drive เมื่อกด F5 / Refresh
- **เข้าสู่ระบบแอป (`fintrack_session_v1`)**: เมื่อกด F5 หรือ Refresh จะไม่หลุดออกจากระบบ คุณสามารถตั้งค่าระยะเวลาออกจากระบบอัตโนมัติแยกตามแต่ละบัญชีได้ที่แท็บ **บัญชีและสิทธิ์** (`ออกจากระบบเองเท่านั้น`, 15 นาที, 30 นาที, 1 ชม., 8 ชม., 24 ชม., 7 วัน)
- **การเชื่อมต่อ Google Drive (`fintrack_drive_session_v1`)**: ปรับได้ที่แท็บ **สำรอง & ตั้งค่า** โดยมี 3 โหมด:
  - `คงการเชื่อมต่อจนกว่าจะกดตัดการเชื่อมต่อเอง` (ค่าเริ่มต้น — ไม่หลุดเมื่อ F5 หรือออกจากระบบแอป)
  - `คงการเชื่อมต่อไว้ 24 ชม.`
  - `เก็บใน RAM เท่านั้น (หลุดเมื่อปิดหน้าหรือออกระบบ)`
- **ข้อจำกัดสำคัญของ Google OAuth (GIS)**: Google อนุญาตให้ Access Token ในเบราว์เซอร์แบบไม่มี Backend มีอายุประมาณ **1 ชั่วโมง** ต่อครั้ง ระบบจึงช่วยเก็บสถานะไว้ไม่ให้หลุดเมื่อกด F5 และพยายามต่ออายุแบบเงียบ (`prompt: ''`) ให้อัตโนมัติ แต่หาก Google หมดเซสชันจะแสดงปุ่มเชื่อมต่อใหม่ในคลิกเดียว

