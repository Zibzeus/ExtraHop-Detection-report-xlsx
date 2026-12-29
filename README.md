# ExtraHop Detection Report — Reveal(x) 360 & Enterprise

[Bahasa Indonesia](#bahasa-indonesia) | [English](#english)

---

## Bahasa Indonesia

Dashboard lokal berbasis **Python HTTPS Proxy + SQLite + HTML** untuk menarik, memfilter, mengedit, dan mengekspor detection dari **ExtraHop Reveal(x) 360 (Cloud / OAuth2)** maupun **Reveal(x) Enterprise (On-Prem / API Key)**.

Tanpa `pip install` tambahan dan tanpa edit `.env` manual — semua koneksi dan cache data dikelola langsung dari UI dan tersimpan di SQLite (`data/extrahop.db`).

### 1. Menjalankan Aplikasi

```powershell
python server.py
```

Buka **`https://localhost:8443`** di browser. Karena sertifikat TLS (`certs/localhost.pem`) dibuat otomatis secara lokal (self-signed), klik **Advanced → Proceed to localhost (unsafe)** sekali saja.

### 2. Konfigurasi Reveal(x) 360 & Enterprise Lewat UI

Klik tombol **Settings** di kanan atas:
- **Tab Reveal(x) 360**: Isi `API Endpoint`, `Client ID`, `Client Secret` (OAuth2), opsional `Console URL`, dan `Verify SSL`.
- **Tab Reveal(x) Enterprise**: Isi `Enterprise Endpoint`, `API Key` (`Authorization: ExtraHop apikey=...`), opsional `Console URL`, dan `Verify SSL` (matikan untuk sertifikat self-signed on-prem).
- Klik **Test Connection** untuk memverifikasi autentikasi, versi appliance/tenant, dan jumlah Network Localities.
- Klik **Simpan** — profil langsung tersimpan di SQLite dan bisa langsung dipakai tanpa restart server.
- Gunakan switcher **`Reveal(x) 360 | Enterprise | Demo`** di top bar untuk berpindah mode kapan saja.

### 3. Persistensi SQLite & Fetch Manual (`data/extrahop.db`)

- Menyimpan profil koneksi (`360` & `enterprise`), mode aktif, serta snapshot/riwayat detection per mode sehingga tidak hilang saat server di-restart.
- Aplikasi **tidak otomatis fetch data saat dibuka** — atur rentang waktu/limit dulu, lalu klik **Sync ExtraHop** (tarik data live & *upsert* ke SQLite) atau **Muat dari DB** (tampilkan data tersimpan tanpa memanggil API ExtraHop).
- Saat mengedit detection (single atau bulk), perubahan disinkronkan ke ExtraHop API sekaligus diperbarui di SQLite.

### 4. Fitur Utama Dashboard

- **Toggle Bahasa `ID | EN`**: Mengubah seluruh UI, modal, KPI, panduan ExtraHop, dan hasil *Copy Ringkasan Shift*, sementara **header kolom tabel & Export tetap standar English**.
- **Light / Dark Mode**: Tampilan bersih bergaya Apple HIG yang mengikuti preferensi sistem secara default.
- **Sorting & Filter Ala Excel**: Klik judul kolom untuk sorting (`▲`/`▼`), klik tombol **`▾`** untuk filter checklist (hijau = aktif), plus filter cepat `Risk Score`, `IP Scope`, dan pencarian global.
- **Offender vs Victim & Internal vs External**: Dipisahkan jelas dengan aksen merah (Offender) / teal (Victim), pill `Internal` / `External`, kolom `IP Scope`, dan panel penjelasan resmi ExtraHop.
- **Bulk Edit**: Centang beberapa detection untuk mengubah `Ack Status`, `Resolution`, `Checker`, `Status AV`, `Response Action`, dan `Notes` (field kosong tidak menimpa data lama; Notes mendukung **Append** default atau **Replace**).
- **Toggle Kolom (Preset 11 vs 14)**: Pilih **Preset 11 (Excel Asli)** atau **Preset 14 (Lengkap)**; **Export Excel (.xlsx)**, **Export CSV**, dan **Copy Tabel (TSV)** otomatis mengikuti kolom yang sedang tampil.
- **Dedup (1 Jam / Same Hour)**: Toggle non-destruktif untuk menggabungkan detection berulang dengan **`Title + Offender + Victim`** yang sama **di jam yang sama** (menampilkan badge `×N` + `risk_score` tertinggi, dan kejadian di jam berbeda tetap terpisah). Edit/centang pada baris grup otomatis memperbarui seluruh ID dalam grup tersebut.
- **Export Excel Multi-Sheet**: File `.xlsx` berisi sheet **`Detections`** (header `#00B0F0`, border tipis, freeze header, AutoFilter) dan sheet **`Summary`** (rekap Severity, IP Scope, Ack Status, dan Top 10 Offender IPs).
- **Copy Ringkasan Shift & Copy TSV**: Siap paste ke WhatsApp/Teams (ikut bahasa `ID`/`EN`) atau langsung `Ctrl+V` ke Excel/Google Sheets.
- **Auto-Refresh**: Pilihan `Off`, `1 min`, `5 min`, `15 min` (default `Off`, otomatis jeda saat modal edit/settings sedang dibuka).
- **Link Console**: Klik `Console ↗` untuk langsung membuka halaman detail detection di ExtraHop Reveal(x) Console.

---

## English

A local **Python HTTPS Proxy + SQLite + HTML** dashboard for pulling, filtering, editing, and exporting detections from **ExtraHop Reveal(x) 360 (Cloud / OAuth2)** and **Reveal(x) Enterprise (On-Prem / API Key)**.

No extra `pip install` and no manual `.env` editing required — connection profiles and cached detections are managed directly in the UI and persisted in SQLite (`data/extrahop.db`).

### 1. Run the App

```powershell
python server.py
```

Open **`https://localhost:8443`** in your browser. Because the local TLS certificate (`certs/localhost.pem`) is auto-generated and self-signed, click **Advanced → Proceed to localhost (unsafe)** once.

### 2. Configure Reveal(x) 360 & Enterprise in the UI

Click **Settings** in the top-right corner:
- **Reveal(x) 360 tab**: Enter `API Endpoint`, `Client ID`, `Client Secret` (OAuth2), optional `Console URL`, and `Verify SSL`.
- **Reveal(x) Enterprise tab**: Enter `Enterprise Endpoint`, `API Key` (`Authorization: ExtraHop apikey=...`), optional `Console URL`, and `Verify SSL` (disable for self-signed on-prem certs).
- Click **Test Connection** to verify authentication, appliance/tenant version, and Network Localities count.
- Click **Save** — profiles are stored in SQLite and take effect immediately without restarting the server.
- Use the **`Reveal(x) 360 | Enterprise | Demo`** switcher in the top bar to change modes anytime.

### 3. SQLite Persistence & Manual Fetch (`data/extrahop.db`)

- Stores connection profiles (`360` & `enterprise`), the active mode, and detection snapshots per mode so data survives server restarts.
- The app **does not auto-fetch on open** — choose your time range/limit first, then click **Sync ExtraHop** (fetch live & upsert to SQLite) or **Load from DB** (show cached records without calling the ExtraHop API).
- Single and bulk edits sync back to the ExtraHop API and update SQLite together.

### 4. Key Dashboard Features

- **`ID | EN` Language Toggle**: Translates UI labels, modals, KPIs, ExtraHop reference legend, and *Copy Shift Summary*, while keeping **table column headers and exports in standard English**.
- **Light / Dark Mode**: Clean Apple HIG-inspired interface respecting your system theme by default.
- **Excel-Style Sorting & Filtering**: Click column headers to sort (`▲`/`▼`), click **`▾`** for checklist filters (green = active), plus quick `Risk Score`, `IP Scope`, and global search filters.
- **Offender vs Victim & Internal vs External**: Clearly separated with red (Offender) / teal (Victim) accents, `Internal` / `External` pills, an `IP Scope` column, and an inline ExtraHop definitions panel.
- **Bulk Edit**: Select multiple detections to update `Ack Status`, `Resolution`, `Checker`, `Status AV`, `Response Action`, and `Notes` (blank fields keep existing values; Notes default to **Append** with a **Replace** option).
- **Column Presets (11 vs 14)**: Toggle **Preset 11 (Original Excel)** or **Preset 14 (Full)**; **Export Excel (.xlsx)**, **Export CSV**, and **Copy Table (TSV)** follow the visible columns.
- **Same-Hour Deduplication**: Non-destructive toggle that collapses repeat detections sharing the same **`Title + Offender + Victim`** within the **same local clock hour** (shows a `×N` badge and max `risk_score`, while repeats in different hours stay separate). Selecting or editing a grouped row updates every Detection ID in that group.
- **Multi-Sheet Excel Export**: Generates `.xlsx` with a **`Detections`** sheet (`#00B0F0` header, thin borders, frozen header, AutoFilter) and a **`Summary`** sheet (Severity, IP Scope, Ack Status, and Top 10 Offender IPs).
- **Copy Shift Summary & Copy TSV**: Ready to paste into WhatsApp/Teams (follows `ID`/`EN`) or directly into Excel/Google Sheets.
- **Auto-Refresh**: `Off`, `1 min`, `5 min`, or `15 min` (defaults to `Off`, automatically pauses while any dialog is open).
- **Console Link**: Click `Console ↗` to open the detection detail page directly in ExtraHop Reveal(x) Console.
