# ExtraHop Reveal(x) 360 — Detection Report (Local HTTPS)

Aplikasi web lokal sederhana (Python + HTML) untuk menarik **100% data detection langsung dari ExtraHop Reveal(x) 360 REST API** menggunakan **OAuth2 Client Credentials**, menampilkannya dalam tabel 14 kolom bergaya Excel dengan pembeda **Internal vs External** serta **Offender vs Victim**, filter per kolom, export `.xlsx` / `.csv`, dan edit langsung yang tersimpan kembali ke ExtraHop.

Tidak butuh `pip install` tambahan — cukup Python dengan `flask`, `requests`, dan `cryptography` yang sudah terpasang.

---

## 1. Kenapa Pakai Server Proxy HTTPS Lokal?

ExtraHop Reveal(x) 360 memakai **API Endpoint + Client ID + Client Secret** (OAuth2 `POST /oauth2/token`). Kalau dibuka langsung sebagai file `file://...html`:
- Browser mengirim `Origin: null` (opaque) dan diblokir CORS.
- `Client ID` dan `Client Secret` akan terekspos di source HTML / DevTools.

Dengan menjalankan `server.py`:
- Request ke ExtraHop dilakukan **server-to-server over HTTPS** dengan auto-refresh Bearer token.
- Kredensial hanya disimpan di file `.env` lokal (di-ignore oleh `.gitignore`).
- Halaman HTML disajikan dari origin HTTPS lokal (`https://localhost:8443`).

---

## 2. Konfigurasi `.env`

1. Salin `.env.example` menjadi `.env`.
2. Isi 3 kredensial ExtraHop Reveal(x) 360 Anda:

```env
EXTRAHOP_API_ENDPOINT=https://<tenant>.api.cloud.extrahop.com
EXTRAHOP_CLIENT_ID=<client_id_anda>
EXTRAHOP_CLIENT_SECRET=<client_secret_anda>
EXTRAHOP_VERIFY_SSL=true
DEFAULT_CHECKER=Extrahop
HOST=127.0.0.1
PORT=8443
USE_HTTPS=true
```

> **Catatan:** Jika `.env` belum diisi atau belum dibuat, aplikasi otomatis berjalan dalam **mode DEMO** berisi 6 contoh detection (termasuk contoh `Data Exfiltration Activity`) agar Anda bisa langsung mencoba UI, filter, edit, dan export Excel.

---

## 3. Menjalankan Server

```powershell
python server.py
```

Lalu buka di browser:

```
https://localhost:8443
```

Saat pertama kali dibuka, browser akan menampilkan peringatan sertifikat karena sertifikat TLS (`certs/localhost.pem`) dibuat otomatis secara lokal (self-signed, berlaku 365 hari). Klik **Advanced → Proceed to localhost (unsafe)** sekali saja.

Untuk menjalankan tanpa HTTPS (opsional, misalnya untuk testing internal):

```powershell
python server.py --http
```

---

## 4. Pemetaan 14 Kolom (100% dari ExtraHop Reveal(x) 360)

Tidak ada file mapping CIDR/AV lokal yang dipakai. Semua kolom ditarik langsung dari ExtraHop API:

| Kolom | Sumber di ExtraHop Reveal(x) 360 |
|---|---|
| **Description/Category** | `POST /api/v1/detections/search` → `title` |
| **Severity** | `risk_score` (`≥80` High, `31–79` Medium, `1–30` Low, lainnya Info) |
| **IP Scope** | Arah komunikasi antara Offender & Victim (`Internal → External`, `External → Internal`, `Internal → Internal`, `External → External`, `Internal Only`, `External Only`) |
| **Offender** | Participant dengan `role: "offender"` beserta label `Internal`/`External`, IP, dan hostname |
| **Victim** | Participant dengan `role: "victim"` beserta label `Internal`/`External`, IP, dan hostname |
| **IP/Hostname** | Aset internal utama (prioritas: Internal Offender → Internal Victim → Offender pertama → Participant pertama) |
| **Subnet** | Longest-prefix match dari `GET /api/v1/networklocalities` (fallback tag `subnet:` / `vlan:` / `locality:`, atau `External` untuk IP eksternal) |
| **Device Type** | `GET /api/v1/devices/{id}` → `role` / `auto_role` / `device_class` |
| **Check Status** | `start_time` + `description` (markdown dibersihkan) + `Dst: <victim IPs>` |
| **Status AV** | Header `[Status AV: ...]` di Detection Notes, atau Device Tags (`status_av:`, `av:`, `edr:`, atau keyword seperti `BYOD`, `Managed`, `Unmanaged`, `CrowdStrike`, `Defender`, dll.) |
| **Response Action** | Header `[Response Action: ...]` di Detection Notes, atau field `resolution`, atau Device Tags (`response:` / `action:`) |
| **Ack Status** | Field `status` (`closed` → `Done`, `acknowledged` → `Acknowledged`, `in_progress` → `In Progress`, `null`/`new` → `Open`) |
| **Checker** | Field `assignee` (jika kosong memakai `DEFAULT_CHECKER`, default `Extrahop`) |
| **Notes** | `GET /api/v1/detections/{id}/notes` (menampilkan `> Hostname: ...` + catatan analis) |

---

## 5. Penjelasan Offender vs Victim & Internal vs External (ExtraHop Reveal(x))

- **Offender (Merah)**: Participant yang umumnya **memulai aktivitas atau vektor serangan** yang memicu detection (mis. brute force, port scan, exploit, atau data exfiltration). Pada kasus tertentu seperti *command-and-control* (C&C), perangkat internal yang terkompromi tetap diklasifikasikan berdasarkan logika ancaman ExtraHop.
- **Victim (Teal)**: Participant yang menjadi **target** atau terdampak risiko keamanan/performa (mis. server tujuan exploit atau workstation penerima malware). Beberapa detection hanya memiliki Offender tanpa Victim (`-`).
- **Internal (`external: false`)**: Endpoint yang berada di **dalam jaringan lokal/enterprise** dan dipantau sensor ExtraHop (terpetakan ke *Device Overview* dan *Network Localities* internal).
- **External (`external: true`)**: Endpoint yang berada di **luar jaringan enterprise** (IP publik internet, layanan cloud eksternal, penyerang eksternal), umumnya dilacak lewat alamat IP publik dan Whois/geolocation.
- **Urutan klasifikasi Internal vs External di aplikasi**:
  1. Field native `external` (`true`/`false`) pada participant ExtraHop (prioritas tertinggi).
  2. Flag `external` pada **Network Localities** (`/api/v1/networklocalities`, longest-prefix match).
  3. Fallback rentang IP privat (`RFC1918` / loopback / link-local → `Internal`, selainnya → `External`).
- **Gateway / Load Balancer**: Jika traffic melewati proxy, gateway, atau load balancer, ExtraHop menandai *origin endpoint* sebagai participant utama.

---

## 6. Edit & Simpan Balik ke ExtraHop

Klik baris mana pun (atau tombol **Edit**) untuk membuka modal edit:
- **Ack Status**, **Resolution**, dan **Checker/Assignee** disimpan lewat `PATCH /api/v1/detections/{id}`.
  - Sesuai aturan ExtraHop API, `resolution` hanya dikirim ketika `Ack Status = Done` (`status: "closed"`).
- **Status AV**, **Response Action**, dan **Notes** disimpan lewat `PUT /api/v1/detections/{id}/notes` dengan format header yang tetap rapi dibaca manusia di UI ExtraHop:

```text
[Status AV: BYOD]
[Response Action: Manual]
> Hostname: Arcadius-s-S24-Ultra
> Already add to block by Firewall
```

---

## 7. Filter & Export

- Klik tombol **`▾`** di setiap header kolom untuk membuka filter checklist ala Excel (lengkap dengan pencarian nilai, `Select All`, `Clear`, dan jumlah item). Kolom yang aktif difilter ditandai warna **hijau**.
- **Export Excel (.xlsx)** membuat file `.xlsx` asli (tanpa dependensi eksternal) lengkap dengan header biru `#00B0F0`, border tipis, freeze header, dan AutoFilter sesuai baris yang sedang tampil.
- **Export CSV** menghasilkan file CSV ber-encoding UTF-8 BOM agar karakter rapi saat dibuka di Microsoft Excel.
