# Sistem Inventaris Restoran (Secure Containerized Application)

Aplikasi web manajemen inventaris bahan baku restoran berbasis **Python (Flask)**, **SQLite**, dan **Docker** yang dirancang dengan prinsip **Security Hardening**, **Zero Trust**, dan **Least Privilege**. Seluruh teks antarmuka menggunakan Bahasa Indonesia dan CSS murni tanpa dependensi CDN eksternal sehingga tetap tampil rapi secara offline.

---

## 1. Deskripsi & Arsitektur Aplikasi

Aplikasi ini membantu pengelola restoran memantau stok bahan baku (`Daging`, `Sayur`, `Bumbu`, `Minuman`, `Lainnya`), mendeteksi bahan dengan stok menipis (`stok <= stok minimum`), mencatat transaksi stok masuk/keluar, dan mengaudit seluruh aktivitas keamanan sistem.

### Diagram Arsitektur

```text
+-------------------------------------------------------------------+
|  Browser Pengguna / Klien HTTP                                    |
+---------------------------------+---------------------------------+
                                  | HTTP :5000
                                  v
+-------------------------------------------------------------------+
|  Docker Container (python:3.12-slim | user: appuser / non-root)   |
|  +-------------------------------------------------------------+  |
|  |  Gunicorn WSGI Server (--workers 2, --bind 0.0.0.0:5000)    |  |
|  |  +-------------------------------------------------------+  |  |
|  |  |  Flask Application (app.py)                           |  |  |
|  |  |  - Secret dari Environment Variable (--env-file .env) |  |  |
|  |  |  - Password Hashing (Werkzeug)                        |  |  |
|  |  |  - Session Cookie (HttpOnly, SameSite=Lax)            |  |  |
|  |  |  - Backend RBAC (@login_required, @role_required)     |  |  |
|  |  |  - CSRF Token + HTTP Security Headers                 |  |  |
|  |  |  - Parameterized SQL Query (?)                        |  |  |
|  |  |  - Security Logger -> stdout (docker logs)            |  |  |
|  |  +---------------------------+---------------------------+  |  |
|  +------------------------------|------------------------------+  |
|                                 v                                 |
|  SQLite Database (/app/data/inventory.db, WAL mode)               |
|  Tabel: users | ingredients | stock_transactions | audit_logs     |
+-------------------------------------------------------------------+
```

### Struktur Proyek

```text
resto-inventory/
├── app.py                  # Aplikasi utama Flask, autentikasi, RBAC, CRUD, transaksi & audit log
├── requirements.txt        # Dependensi Python dengan versi ter-pin
├── Dockerfile              # Image minimal python:3.12-slim dengan user non-root (appuser)
├── .dockerignore           # Pengecualian .env, DB lokal, Git, cache & file non-runtime
├── .gitignore              # Pengecualian .env, DB lokal & artifact Python dari Git
├── .env.example            # Template environment variable tanpa kredensial asli
├── README.md               # Dokumentasi instalasi, Docker, dan 5 pengujian keamanan
├── static/
│   └── style.css           # Stylesheet pure CSS responsif (tanpa CDN)
└── templates/
    ├── base.html           # Layout utama, navbar, identitas user & badge role
    ├── login.html          # Halaman autentikasi pengguna
    ├── dashboard.html      # KPI inventaris, pencarian/filter & tabel bahan baku
    ├── item_form.html      # Formulir tambah/edit bahan baku (khusus ADMIN)
    ├── transactions.html   # Riwayat & pencatatan stok masuk/keluar
    ├── admin.html          # Daftar pengguna & Security Audit Logs (khusus ADMIN)
    └── 403.html            # Halaman penolakan akses ACCESS DENIED (403)
```

### Matriks Hak Akses (RBAC)

| Fitur / Endpoint | Belum Login | `USER` (Read-Only) | `ADMIN` (Full Access) |
| --- | :---: | :---: | :---: |
| `GET/POST /login` | Diizinkan | Redirect `/` | Redirect `/` |
| `GET /` (Dashboard & Filter) | Redirect `/login` | Diizinkan | Diizinkan |
| `GET /transactions` (Lihat Riwayat) | Redirect `/login` | Diizinkan | Diizinkan |
| `POST /transactions` (Catat Stok IN/OUT) | Redirect `/login` | **403 Forbidden** | Diizinkan |
| `GET/POST /items/add` | Redirect `/login` | **403 Forbidden** | Diizinkan |
| `GET/POST /items/<id>/edit` | Redirect `/login` | **403 Forbidden** | Diizinkan |
| `POST /items/<id>/delete` | Redirect `/login` | **403 Forbidden** | Diizinkan |
| `GET /admin` (Panel Admin & Audit Logs) | Redirect `/login` | **403 Forbidden** | Diizinkan |

### Kontrol Keamanan yang Diterapkan

- **Autentikasi aman**: Password di-hash menggunakan `werkzeug.security` (`generate_password_hash` dan `check_password_hash`), tidak ada password plaintext di database.
- **Session hardening**: `SESSION_COOKIE_HTTPONLY=True`, `SESSION_COOKIE_SAMESITE='Lax'`, regenerasi sesi saat login untuk mencegah session fixation, serta opsi `SESSION_COOKIE_SECURE=true` bila berjalan di belakang HTTPS.
- **Backend RBAC**: Proteksi diterapkan di sisi server melalui decorator `@login_required` dan `@role_required('ADMIN')`, bukan sekadar menyembunyikan tombol di UI.
- **Zero Hard-Coded Credentials**: `FLASK_SECRET_KEY`, `ADMIN_USERNAME`, `ADMIN_PASSWORD`, `STAFF_USERNAME`, dan `STAFF_PASSWORD` dibaca murni dari environment variable tanpa fallback default. Aplikasi berhenti otomatis dengan pesan error jelas apabila ada variabel wajib yang kosong.
- **Proteksi injeksi & CSRF**: Seluruh query SQLite memakai parameter `?`, pencarian `LIKE` meng-escape karakter wildcard, seluruh form aksi terautentikasi dilindungi token CSRF (`hmac.compare_digest`), dan input log disanitasi dari karakter newline.
- **HTTP Security Headers**: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `Content-Security-Policy` ketat tanpa inline script/style, dan `Cache-Control: no-store` pada halaman aplikasi.
- **Container Security**: Base image minimal `python:3.12-slim`, hanya file runtime yang disalin ke image, `.env` diblokir oleh `.dockerignore`, serta proses Gunicorn berjalan sebagai user non-root `appuser`.

---

## 2. Menyiapkan File `.env` dari `.env.example`

Masuk ke folder `resto-inventory`, lalu salin file template `.env.example` menjadi `.env`:

**Windows (PowerShell):**
```powershell
cd resto-inventory
Copy-Item .env.example .env
```

**Linux / macOS / Git Bash:**
```bash
cd resto-inventory
cp .env.example .env
```

Buat nilai acak yang kuat untuk `FLASK_SECRET_KEY`:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

Buka file `.env` menggunakan editor teks, lalu ganti seluruh nilai placeholder dengan kredensial pilihan Anda (jangan pernah membagikan atau meng-commit file `.env`):

```env
FLASK_SECRET_KEY=<hasil_random_hex_64_karakter>
ADMIN_USERNAME=<username_admin_anda>
ADMIN_PASSWORD=<password_admin_kuat>
STAFF_USERNAME=<username_staff_anda>
STAFF_PASSWORD=<password_staff_kuat>
DATABASE_PATH=data/inventory.db
SESSION_COOKIE_SECURE=false
```

> **Catatan:** Nilai `DATABASE_PATH=data/inventory.db` bekerja baik saat dijalankan lokal maupun di dalam Docker (karena `WORKDIR /app`, path tersebut otomatis mengarah ke `/app/data/inventory.db`). Saat database baru dibuat pertama kali, sistem otomatis membuat 2 akun awal (`ADMIN` dan `USER`), 6 data sampel bahan baku restoran, serta 2 sampel transaksi stok.

---

## 3. Build dan Menjalankan Container dengan Docker

Pastikan **Docker Desktop** sudah berjalan, lalu jalankan perintah berikut dari dalam direktori `resto-inventory`:

### Build Docker Image

```bash
docker build -t resto-inventory .
```

### Jalankan Container

```bash
docker run -d -p 5000:5000 --env-file .env --name resto-inventory-app resto-inventory
```

### Cek Status & Log Aplikasi

```bash
docker ps
docker logs -f resto-inventory-app
```

Akses aplikasi melalui browser di: `http://localhost:5000`

### Perintah Opsional (Stop / Hapus Container / Persistensi Data)

```bash
# Hentikan dan hapus container
docker stop resto-inventory-app
docker rm resto-inventory-app

# Opsional: simpan database SQLite secara persisten memakai Docker named volume
docker run -d -p 5000:5000 --env-file .env -v resto_data:/app/data --name resto-inventory-app resto-inventory
```

### Menjalankan Secara Lokal Tanpa Docker (Opsional Pengembangan)

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate  |  Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

---

## 4. Panduan 5 Pengujian Keamanan Wajib

Gunakan panduan ini untuk verifikasi dan pengambilan tangkapan layar (*screenshot*) laporan keamanan.

### Test 1: Login Berhasil (`ADMIN` dan `USER`)

1. Buka `http://localhost:5000` (browser otomatis diarahkan ke `/login`).
2. Masukkan `ADMIN_USERNAME` dan `ADMIN_PASSWORD` sesuai file `.env`, lalu klik **Masuk ke Sistem**.
3. **Hasil yang diharapkan:**
   - Redirect ke Dashboard (`/`).
   - Header menampilkan username admin dan badge merah tegas **`ADMIN`**.
   - Tombol **+ Tambah Bahan Baku**, **Edit**, **Hapus**, serta menu **Panel Admin** tampil.
   - Kartu ringkasan menampilkan Total Jenis Bahan (`6`), Bahan Stok Menipis (`2`), dan Total Transaksi (`2`).
4. Klik **Keluar**, lalu login ulang menggunakan `STAFF_USERNAME` dan `STAFF_PASSWORD`.
5. **Hasil yang diharapkan:**
   - Header menampilkan username staf dan badge netral **`USER`**.
   - Menu **Panel Admin** serta tombol tambah/edit/hapus tidak ditampilkan, dan muncul label **Akses Baca Saja (Read-Only)**.
6. Cek log di terminal:
   ```bash
   docker logs resto-inventory-app
   ```
   Akan terlihat dua baris `action=LOGIN_SUCCESS` untuk role `ADMIN` dan `USER`.

### Test 2: Login Gagal (Password Salah)

1. Keluar dari akun aktif agar kembali ke halaman `/login`.
2. Masukkan username valid dengan password yang salah, lalu klik **Masuk ke Sistem**.
3. **Hasil yang diharapkan:**
   - Aplikasi tetap berada di halaman `/login` dengan respons HTTP `401 Unauthorized`.
   - Muncul kotak peringatan merah: **"Login Gagal: Username atau password salah. Silakan periksa kembali kredensial Anda."**
4. Verifikasi pencatatan audit:
   - Jalankan `docker logs resto-inventory-app` dan pastikan muncul entri `action=LOGIN_FAILED`.
   - Password yang dimasukkan **tidak pernah** tercetak di log maupun disimpan di tabel `audit_logs`.
   - Login sebagai `ADMIN`, buka `/admin`, dan pastikan event `LOGIN_FAILED` tampil pada tabel **Security Audit Logs**.

### Test 3: `USER` Biasa Mengakses `/admin` &rarr; `ACCESS DENIED (403)`

1. Login menggunakan akun role `USER` (`STAFF_USERNAME` / `STAFF_PASSWORD`).
2. Akses secara langsung URL berikut di address bar browser:
   - `http://localhost:5000/admin`
   - (Opsional uji endpoint CRUD lain): `http://localhost:5000/items/add`
3. **Hasil yang diharapkan:**
   - Server mengembalikan HTTP status **`403 Forbidden`**.
   - Halaman `403.html` tampil tegas bertuliskan **"ACCESS DENIED (403)"**, menampilkan username aktif, role `USER`, endpoint yang diminta, dan keterangan bahwa role `USER` tidak memiliki izin.
4. Verifikasi pencatatan insiden:
   - Jalankan `docker logs resto-inventory-app` dan pastikan tercatat baris `action=ACCESS_DENIED`.
   - Login kembali sebagai `ADMIN`, buka `/admin`, dan pastikan insiden `ACCESS_DENIED` tercatat pada tabel **Security Audit Logs** serta menaikkan angka kartu **Akses Ditolak (403)**.

### Test 4: Bukti Tidak Ada Password / Secret Hard-Code di Source Code

Jalankan pencarian pada seluruh file kode (tanpa membaca file `.env` asli):

**Linux / macOS / Git Bash:**
```bash
grep -rnE "(PASSWORD|SECRET_KEY|API_KEY)\s*=\s*['\"][^'\"]+['\"]" app.py templates/ static/ Dockerfile
grep -rnE "os\.(getenv|environ\.get)\([^)]+,\s*['\"][^'\"]+['\"]\)" app.py
grep -rnE "admin123|123456|password123|secret123" app.py templates/ static/ Dockerfile .env.example
```

**Windows (PowerShell):**
```powershell
Select-String -Path app.py,Dockerfile,templates\*,static\* -Pattern '(PASSWORD|SECRET_KEY|API_KEY)\s*=\s*["''][^"'']+["'']'
Select-String -Path app.py -Pattern 'os\.(getenv|environ\.get)\([^)]+,\s*["''][^"'']+["'']\)'
Select-String -Path app.py,Dockerfile,.env.example,templates\*,static\* -Pattern 'admin123|123456|password123|secret123'
```

**Hasil yang diharapkan:**
- Tidak ada output (0 temuan) pada ketiga perintah di atas.
- Pada `app.py`, pembacaan `FLASK_SECRET_KEY`, `ADMIN_USERNAME`, `ADMIN_PASSWORD`, `STAFF_USERNAME`, dan `STAFF_PASSWORD` dilakukan murni melalui `os.environ.get(var_name)` tanpa nilai default fallback.
- Pastikan file `.env` juga tidak ada di dalam Docker image:
  ```bash
  docker exec resto-inventory-app ls -la /app
  ```
  Tidak boleh ada file `.env` maupun `.env.example` di direktori `/app`.

### Test 5: Bukti Container Berjalan sebagai Non-Root User

Jalankan perintah berikut pada container yang sedang aktif:

```bash
docker exec resto-inventory-app whoami
docker exec resto-inventory-app id
```

**Hasil yang diharapkan:**
- Perintah `whoami` menghasilkan **`appuser`** (bukan `root`).
- Perintah `id` menghasilkan UID/GID non-zero milik `appuser` (misalnya `uid=999(appuser) gid=999(appuser) groups=999(appuser)`), bukan `uid=0(root)`.
- Pastikan file database di `/app/data` dimiliki oleh `appuser` sehingga operasi tulis SQLite berjalan normal:
  ```bash
  docker exec resto-inventory-app ls -la /app/data
  ```
