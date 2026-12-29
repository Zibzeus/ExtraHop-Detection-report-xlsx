# ExtraHop Detection Report — Reveal(x) 360 & Enterprise

Dashboard lokal berbasis **Python HTTPS Proxy + SQLite + HTML** untuk menarik, memfilter, mengedit, dan mengekspor detection dari **ExtraHop Reveal(x) 360 (Cloud / OAuth2)** maupun **Reveal(x) Enterprise (On-Prem / API Key)**.

Tanpa `pip install` tambahan dan tanpa edit `.env` manual — semua koneksi dan cache data dikelola langsung dari UI dan tersimpan di SQLite (`data/extrahop.db`).

---

## 1. Menjalankan Aplikasi

```powershell
python server.py
```

Buka **`https://localhost:8443`** di browser. Karena sertifikat TLS (`certs/localhost.pem`) dibuat otomatis secara lokal (self-signed), klik **Advanced → Proceed to localhost (unsafe)** sekali saja.

---

## 2. Konfigurasi Reveal(x) 360 & Enterprise Lewat UI

Klik tombol **Settings** di kanan atas:
- **Tab Reveal(x) 360**: Isi `API Endpoint`, `Client ID`, `Client Secret` (OAuth2), opsional `Console URL`, dan `Verify SSL`.
- **Tab Reveal(x) Enterprise**: Isi `Enterprise Endpoint`, `API Key` (`Authorization: ExtraHop apikey=...`), opsional `Console URL`, dan `Verify SSL` (matikan untuk sertifikat self-signed on-prem).
- Klik **Test Connection** untuk memverifikasi autentikasi, versi appliance/tenant, dan jumlah Network Localities.
- Klik **Simpan** — profil langsung tersimpan di SQLite dan bisa langsung dipakai tanpa restart server.
- Gunakan switcher **`Reveal(x) 360 | Enterprise | Demo`** di top bar untuk berpindah mode kapan saja.

---

## 3. Persistensi SQLite (`data/extrahop.db`)

- Menyimpan profil koneksi (`360` & `enterprise`), mode aktif, serta snapshot/riwayat detection per mode.
- Saat server di-restart, data terakhir langsung muncul kembali tanpa hilang.
- Klik **Sync ExtraHop** untuk menarik data terbaru dan melakukan *upsert* ke SQLite.
- Saat mengedit detection (single atau bulk), perubahan disinkronkan ke ExtraHop API sekaligus diperbarui di SQLite.

---

## 4. Fitur Utama Dashboard

- **Toggle Bahasa `ID | EN`**: Mengubah seluruh UI, modal, KPI, panduan ExtraHop, dan hasil *Copy Ringkasan Shift*, sementara **header kolom tabel & Export tetap standar English**.
- **Light / Dark Mode**: Tampilan bersih bergaya Apple HIG yang nyaman untuk monitoring harian maupun shift malam.
- **Sorting & Filter Ala Excel**: Klik judul kolom untuk sorting (`▲`/`▼`), klik tombol **`▾`** untuk filter checklist (hijau = aktif), plus filter cepat `Risk Score`, `IP Scope`, dan pencarian global.
- **Offender vs Victim & Internal vs External**: Dipisahkan jelas dengan aksen merah (Offender) / teal (Victim), pill `Internal` / `External`, kolom `IP Scope`, dan panel penjelasan resmi ExtraHop.
- **Bulk Edit**: Centang beberapa detection untuk mengubah `Ack Status`, `Resolution`, `Checker`, `Status AV`, `Response Action`, dan `Notes` (field kosong tidak menimpa data lama; Notes mendukung **Append** default atau **Replace**).
- **Toggle Kolom (Preset 11 vs 14)**: Pilih **Preset 11 (Excel Asli)** atau **Preset 14 (Lengkap)**; **Export Excel (.xlsx)**, **Export CSV**, dan **Copy Tabel (TSV)** otomatis mengikuti kolom yang sedang tampil.
- **Export Excel Multi-Sheet**: File `.xlsx` berisi sheet **`Detections`** (header `#00B0F0`, border tipis, freeze header, AutoFilter) dan sheet **`Summary`** (rekap Severity, IP Scope, Ack Status, dan Top 10 Offender IPs).
- **Copy Ringkasan Shift & Copy TSV**: Siap paste ke WhatsApp/Teams (ikut bahasa `ID`/`EN`) atau langsung `Ctrl+V` ke Excel/Google Sheets.
- **Auto-Refresh**: Pilihan `Off`, `1 min`, `5 min`, `15 min` (otomatis jeda saat modal edit/settings sedang dibuka).
- **Link Console**: Klik `Console ↗` untuk langsung membuka halaman detail detection di ExtraHop Reveal(x) Console.
