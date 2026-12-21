# FinTrack Cloud

เว็บแอปพลิเคชันบันทึกรายรับ–รายจ่ายออนไลน์แบบไฟล์เดียว (`index.html`) ทำงานในเบราว์เซอร์ทั้งหมดโดยไม่ต้องมี Backend Server พร้อมรองรับ 2 ภาษา (ไทย พ.ศ. / อังกฤษ ค.ศ.), ธีมสว่าง/มืด/ตามอุปกรณ์, 6 โทนสี, กราฟวิเคราะห์, ค้นหา AI & OCR, Audit Log, จัดการผู้ใช้ (RBAC) และสำรอง/กู้คืนข้อมูลแบบเข้ารหัสด้วย Web Crypto API (`PBKDF2-SHA256` + `AES-256-GCM`)

---

## ขั้นตอนเปิดใช้งานจากภายนอกผ่าน GitHub Pages (ฟรี)

1. **ซิงก์โค้ดล่าสุดไปยัง GitHub**
   ตรวจสอบให้แน่ใจว่ามีไฟล์ `index.html` และ `.nojekyll` อยู่ที่โฟลเดอร์หลัก (root) ของ Repository
2. **เปิดใช้งาน GitHub Pages**
   - เปิด Repository ของคุณบน GitHub
   - ไปที่แท็บ **Settings** → เมนูด้านซ้ายเลือก **Pages**
   - ภายใต้หัวข้อ **Build and deployment** → ช่อง **Source** เลือก **Deploy from a branch**
   - เลือก Branch เป็น **`main`** (หรือ branch หลักของคุณ) และเลือกโฟลเดอร์เป็น **`/ (root)`**
   - กดปุ่ม **Save**
   - ตรวจสอบให้แน่ใจว่าตัวเลือก **Enforce HTTPS** เปิดอยู่ (จำเป็นสำหรับ Web Crypto API และการดึงพิกัด GPS)
3. **รอเผยแพร่และเปิดใช้งาน**
   - รอประมาณ **1–2 นาที** (สามารถดูความคืบหน้าได้ที่แท็บ **Actions** หรือรีเฟรชหน้า **Settings → Pages**)
   - เมื่อเผยแพร่เสร็จ GitHub จะแสดงลิงก์สาธารณะรูปแบบ:
     ```text
     https://<username>.github.io/<repo-name>/
     ```
   - กดเปิดใช้งานหรือแชร์ลิงก์นี้จากภายนอกได้ทันทีทั้งคอมพิวเตอร์และมือถือ
4. **การอัปเดตเวอร์ชันในอนาคต (ไม่ต้องสร้างโปรเจกต์ใหม่)**
   เชื่อมต่อกับ **Repository เดิม** ของคุณไว้ เมื่อมีการอัปเดตโค้ดใหม่ให้กดปุ่ม **GitHub** เพื่อ Push/Sync ขึ้น branch หลัก (`main`) เดิม ระบบ GitHub Pages จะอัปเดตเว็บไซต์ให้อัตโนมัติภายในประมาณ 1–2 นาที

---

## ซิงค์ฐานข้อมูลอัตโนมัติกับ Google Drive ส่วนตัว

FinTrack Cloud รองรับการอ่าน–เขียนไฟล์ JSON ฐานข้อมูล (`FinTrack_Drive/Database/fintrack_cloud_db.json`) และอัปโหลดรูปภาพใบเสร็จ (`FinTrack_Drive/Attachments/YYYY-MM/`) ขึ้น **Google Drive ของคุณโดยตรง** จากเบราว์เซอร์ผ่าน Google Identity Services (OAuth 2.0 Client ID) และสิทธิ์ `drive.file` โดยไม่ต้องใช้ Backend Server และไม่ส่ง Gemini API Key ขึ้น Drive

- **คู่มือติดตั้งอย่างละเอียดทุกขั้นตอน**: เปิดดูไฟล์ [`docs/GITHUB_DRIVE_GUIDE.md`](docs/GITHUB_DRIVE_GUIDE.md)
- **ตั้งค่าในแอป**: เข้าแท็บ **สำรอง & ตั้งค่า** → วาง Google OAuth Client ID (`...apps.googleusercontent.com`) → กด **เชื่อมต่อด้วย Google**

---

## บัญชีเริ่มต้นสำหรับทดสอบ

| บัญชี | รหัสผ่าน | สิทธิ์การใช้งาน |
| --- | --- | --- |
| `admin` | `admin123` | สิทธิ์เต็ม เพิ่ม/แก้ไข/ลบ จัดการผู้ใช้ และเปิดดูไฟล์แนบได้ |
| `viewer` | `viewer123` | อ่านอย่างเดียว และจำกัดสิทธิ์เปิดดูไฟล์แนบ (`canViewAttachments = false`) |

> **แนะนำ**: เมื่อเปิดใช้งานจริง สามารถสร้างบัญชีผู้ดูแลระบบของคุณเองพร้อมรหัสผ่านที่ปลอดภัยได้จากแท็บ **บัญชีและสิทธิ์** หรือใช้ปุ่มกู้คืนรหัสผ่านหน้า Login โดยข้อมูลเดิมยังอยู่ครบ

---

## ข้อควรทราบด้านข้อมูลและความปลอดภัย

- **การเก็บข้อมูล (`localStorage` + Google Drive)**: โดยเริ่มต้นข้อมูลถูกเก็บในเบราว์เซอร์แยกตามโดเมน (`fintrack_cloud_v1`) และเมื่อเชื่อมต่อ Google Drive ข้อมูลจะซิงค์ขึ้นโฟลเดอร์ `FinTrack_Drive/` อัตโนมัติทุกครั้งที่บันทึก/แก้ไข/ลบ (OAuth Access Token อยู่ในหน่วยความจำชั่วคราวเท่านั้น และล้างออกเมื่อออกจากระบบ)
- **ความเป็นส่วนตัวของ Repository**: หากใช้แพ็กเกจ GitHub ฟรี Repository ที่เปิด GitHub Pages มักต้องเป็นแบบ **Public** ซึ่งทุกคนสามารถเห็นโค้ดต้นฉบับได้ **ห้าม** บันทึกรหัสผ่านจริง, OAuth Client Secret หรือ API Key ลงในไฟล์โค้ดเด็ดขาด (ช่อง Gemini API Key ในหน้าตั้งค่าจะเก็บไว้เฉพาะในเบราว์เซอร์ของผู้ใช้แต่ละคน ไม่ถูกบันทึกลง Audit Log และไม่ถูกอัปโหลดขึ้น Drive)

---

## Quick Start (English)

1. Push/sync this repository (with `index.html` and `.nojekyll` at root) to GitHub.
2. Open **Settings → Pages → Build and deployment**.
3. Set **Source** to **Deploy from a branch**, select **`main`** and **`/ (root)`**, then click **Save**.
4. Wait 1–2 minutes and ensure **Enforce HTTPS** is enabled.
5. Access your app at `https://<username>.github.io/<repo-name>/`.
