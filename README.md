# SNIPE スナイプ

Web threat intel sederhana: tempel IP, domain, URL, atau hash, lalu SNIPE ngecek ke beberapa sumber threat intel sekaligus, kasih satu skor dan vonis, plus saran tindakan.

- **Backend:** Flask
- **Frontend:** Bootstrap 5 + CSS sendiri (`public/static/css/snipe.css`)
- **Database:** Neon (PostgreSQL) lewat psycopg 3

## Halaman

| Halaman | Alamat | Isi |
|---|---|---|
| Cek | `/` | Form cek, statistik hari ini, cek terakhir, feed ancaman URLhaus |
| Hasil | `/hasil/<id>` | Skor, vonis, hasil per sumber, langkah selanjutnya, perintah blokir |
| Riwayat | `/riwayat` | Semua pengecekan, filter vonis, pencarian, unduh CSV |

Selain itu ada `/blocklist.txt` (indikator berbahaya 30 hari terakhir) dan `/healthz`.

Alurnya: isi form di halaman Cek → `POST /cek` → hasil disimpan ke database → otomatis pindah ke halaman Hasil.

## Cara menjalankan

### 1. Siapkan database Neon
1. Daftar di [neon.tech](https://neon.tech), buat project baru (pilih region Singapore biar dekat).
2. Di dashboard, klik **Connect**, salin connection string yang ada `sslmode=require`.

### 2. Ambil API key (gratis)
| Variabel | Daftar di |
|---|---|
| `ABUSEIPDB_KEY` | abuseipdb.com → Account → API |
| `VT_KEY` | virustotal.com → profil → API Key |
| `OTX_KEY` | otx.alienvault.com → Settings |
| `ABUSECH_KEY` | auth.abuse.ch (dipakai URLhaus, MalwareBazaar, dan feed) |

Key yang kosong otomatis dilewati, jadi bisa mulai dari VirusTotal saja.

### 3. Install dan jalankan
```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt

cp .env.example .env               # lalu isi SECRET_KEY, DATABASE_URL, dan API key
python -c "import secrets; print(secrets.token_hex(32))"   # buat SECRET_KEY

flask --app app init-db            # buat tabel di Neon (cukup sekali)
flask --app app run --debug        # buka http://127.0.0.1:5000
```

### 4. Gambar karakter (opsional)
Taruh gambar di `public/static/img/karakter.png`, nanti muncul di halaman Cek. Kalau kosong, yang tampil kotak placeholder. Pakai gambar yang memang boleh kamu pakai, apalagi kalau web-nya dipublikasikan.

## Cara skor dihitung

Ada di `scoring.py`:

- Tiap sumber diubah jadi skor 0–100. Contoh: AbuseIPDB pakai confidence score-nya, VirusTotal `jumlah engine berbahaya × 12 + mencurigakan × 5`, URLhaus 100 kalau URL masih online.
- Skor akhir = skor tertinggi dari sumber "kuat" (AbuseIPDB, VirusTotal, URLhaus, MalwareBazaar).
- OTX dianggap sinyal lemah (pulse bisa berisi indikator yang tidak jahat), jadi paling tinggi cuma bikin vonis **mencurigakan**.
- Vonis: ≥ 70 berbahaya, ≥ 25 mencurigakan, di bawahnya aman. Kalau semua sumber gagal atau dilewati: tidak diketahui.

Silakan ubah ambangnya sesuai kebutuhan.

## Keamanan yang sudah dipasang
- CSRF token di form cek (Flask-WTF).
- Batas cek per pengunjung: 10 per menit, 100 per hari (Flask-Limiter), supaya kuota API gratisan nggak dihabiskan orang.
- Cache 24 jam: IOC yang sama nggak memanggil API lagi.
- Input divalidasi dan dinormalisasi (`ioc.py`), termasuk IOC yang di-defang seperti `hxxp://evil[.]com`.
- IP privat atau lokal ditolak.
- Query database pakai parameter (aman dari SQL injection), pencarian meng-escape `%` dan `_`.
- Header keamanan: CSP, `X-Frame-Options`, `nosniff`, `Referrer-Policy`.
- URL di feed ditampilkan versi defang supaya nggak kebuka nggak sengaja.
- CSV dilindungi dari formula injection.
- API key cuma ada di server (`.env`), nggak pernah dikirim ke browser.

## Deploy gratis ke Vercel
Vercel langsung mengenali Flask dari `app.py`, jadi tidak perlu `vercel.json`. File statis ada di `public/static/` karena Vercel menyajikan folder `public/` lewat CDN.

1. Push ke GitHub (pastikan `.env` tidak ikut).
2. Buka vercel.com/new, import repo-nya.
3. Di **Environment Variables**, isi semua isi `.env`, plus `TRUST_PROXY=1` dan `FLASK_ENV_PROD=1`.
4. Klik **Deploy**.
5. Jalankan `flask --app app init-db` sekali dari komputer kamu kalau tabel belum dibuat.

Catatan: batas cek `memory://` dihitung per instance. Untuk batas yang konsisten, pakai Redis (misalnya Upstash), tambah `redis` ke `requirements.txt`, lalu isi `RATELIMIT_STORAGE_URI`.

## Deploy alternatif (Render)
1. Push ke GitHub (pastikan `.env` nggak ikut, sudah ada di `.gitignore`).
2. Di Render: **New → Web Service** → pilih repo.
3. Build command: `pip install -r requirements.txt`
4. Start command: `gunicorn app:app`
5. Isi semua variabel dari `.env` di menu **Environment**, tambah `TRUST_PROXY=1` dan `FLASK_ENV_PROD=1`.
6. Jalankan `flask --app app init-db` sekali dari komputer kamu (pakai `DATABASE_URL` yang sama).

Catatan: batas cek pakai memori. Kalau nanti gunicorn pakai lebih dari satu worker, isi `RATELIMIT_STORAGE_URI` dengan Redis.

## Tes
```bash
pip install pytest
pytest
```

## Struktur
```
app.py          rute dan halaman
ioc.py          deteksi jenis IOC
sources.py      klien API threat intel + feed
scoring.py      skor, vonis, saran tindakan
db.py           akses Neon
schema.sql      tabel
templates/      base, cek, hasil, riwayat, 404
public/static/  css, js, gambar (disajikan CDN di Vercel)
tests/          tes pytest
```
