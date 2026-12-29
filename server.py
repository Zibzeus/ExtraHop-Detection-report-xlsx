"""Local HTTPS proxy and Flask backend for ExtraHop Reveal(x) 360 & Enterprise Detection Report."""

from __future__ import annotations

import base64
import copy
import datetime as dt
import ipaddress
import os
import re
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import requests
import urllib3
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from flask import Flask, Response, jsonify, request, send_from_directory

import db
from xlsx_export import build_xlsx

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
CERT_DIR = BASE_DIR / "certs"
DB_PATH = BASE_DIR / "data" / "extrahop.db"


def load_dotenv_file(env_path: Path) -> None:
    """Minimal .env parser; does not overwrite existing OS environment variables."""
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if key and key not in os.environ:
            os.environ[key] = value


load_dotenv_file(BASE_DIR / ".env")


def _parse_bool(value: str | None, default: bool) -> bool:
    if value is None or value == "":
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


def ensure_tls_cert(cert_dir: Path) -> tuple[Path, Path]:
    """Generate a self-signed localhost TLS certificate (valid 365 days) if missing."""
    cert_dir.mkdir(parents=True, exist_ok=True)
    cert_path = cert_dir / "localhost.pem"
    key_path = cert_dir / "localhost.key"

    if cert_path.is_file() and key_path.is_file():
        return cert_path, key_path

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "ExtraHop Local Proxy"),
        ]
    )
    now = dt.datetime.now(dt.timezone.utc)
    san = x509.SubjectAlternativeName(
        [
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
            x509.IPAddress(ipaddress.IPv6Address("::1")),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=365))
        .add_extension(san, critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(private_key, hashes.SHA256())
    )

    key_path.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return cert_path, key_path


# Pure mapping helpers

_MD_LINK_RE = re.compile(r"\[([^\]]+)\]\([^)]+\)")
_NOTE_AV_RE = re.compile(r"^\s*\[Status AV:\s*([^\]]+?)\s*\]\s*$", re.IGNORECASE)
_NOTE_ACTION_RE = re.compile(r"^\s*\[Response Action:\s*([^\]]+?)\s*\]\s*$", re.IGNORECASE)
_HOSTNAME_LINE_RE = re.compile(r"^\s*>\s*Hostname:\s*(.+?)\s*$", re.IGNORECASE | re.MULTILINE)

_ROLE_LABELS: dict[str, str] = {
    "mobile_device": "Mobile",
    "mobile": "Mobile",
    "phone": "Mobile",
    "workstation": "Workstation",
    "pc": "Workstation",
    "laptop": "Laptop",
    "desktop": "Desktop",
    "server": "Server",
    "http_server": "HTTP Server",
    "db_server": "DB Server",
    "file_server": "File Server",
    "mail_server": "Mail Server",
    "dns_server": "DNS Server",
    "dhcp_server": "DHCP Server",
    "domain_controller": "Domain Controller",
    "firewall": "Firewall",
    "gateway": "Gateway",
    "router": "Router",
    "switch": "Switch",
    "load_balancer": "Load Balancer",
    "proxy": "Proxy",
    "printer": "Printer",
    "voip_phone": "VoIP Phone",
    "iot": "IoT",
    "iot_device": "IoT",
    "camera": "Camera",
    "medical_device": "Medical Device",
    "node": "Node",
    "wireless_ap": "Wireless AP",
    "wireless_controller": "Wireless Controller",
}

_AV_TAG_PREFIXES = ("status_av:", "av:", "edr:")
_AV_KEYWORDS = (
    "byod",
    "managed",
    "unmanaged",
    "crowdstrike",
    "defender",
    "sentinelone",
    "cortex",
    "sophos",
    "kaspersky",
    "trellix",
    "carbonblack",
    "edr",
    "av",
)
_ACTION_TAG_PREFIXES = ("response:", "action:")
_SUBNET_TAG_PREFIXES = ("subnet:", "vlan:", "locality:")

_RESOLUTION_LABELS: dict[str, str] = {
    "action_taken": "Action Taken",
    "no_action_taken": "No Action Taken",
    "false_positive": "False Positive",
    "malicious_true_positive": "Malicious TP",
    "benign_true_positive": "Benign TP",
}

_ACK_TO_API_STATUS: dict[str, str | None] = {
    "done": "closed",
    "closed": "closed",
    "acknowledged": "acknowledged",
    "in progress": "in_progress",
    "in_progress": "in_progress",
    "open": None,
    "new": None,
    "": None,
}

_API_TO_ACK_STATUS: dict[str, str] = {
    "closed": "Done",
    "acknowledged": "Acknowledged",
    "in_progress": "In Progress",
    "new": "Open",
    "": "Open",
}


def map_severity(risk_score: Any) -> str:
    try:
        score = int(risk_score)
    except (TypeError, ValueError):
        return "Info"
    if score >= 80:
        return "High"
    if score >= 31:
        return "Medium"
    if score >= 1:
        return "Low"
    return "Info"


def clean_extrahop_markdown(text: str | None) -> str:
    if not text:
        return ""
    cleaned = _MD_LINK_RE.sub(r"\1", text)
    lines = [re.sub(r"[ \t]{2,}", " ", line).strip() for line in cleaned.replace("\r\n", "\n").split("\n")]
    return "\n".join(line for line in lines if line).strip()


def humanize_device_type(device: dict[str, Any] | None) -> str:
    if not device:
        return "-"
    for key in ("role", "auto_role", "device_class"):
        raw = str(device.get(key) or "").strip()
        if not raw:
            continue
        low = raw.lower()
        if low in _ROLE_LABELS:
            return _ROLE_LABELS[low]
        return raw.replace("_", " ").replace("-", " ").title()
    return "-"


def parse_note_metadata(raw_note: str | None) -> tuple[str, str, str]:
    """Extract optional [Status AV: ...] and [Response Action: ...] header lines from a note."""
    if not raw_note:
        return "", "", ""
    status_av = ""
    response_action = ""
    body_lines: list[str] = []
    for line in raw_note.replace("\r\n", "\n").split("\n"):
        av_match = _NOTE_AV_RE.match(line)
        if av_match and not status_av:
            status_av = av_match.group(1).strip()
            continue
        action_match = _NOTE_ACTION_RE.match(line)
        if action_match and not response_action:
            response_action = action_match.group(1).strip()
            continue
        body_lines.append(line)
    body = "\n".join(body_lines).strip()
    return status_av, response_action, body


def compose_note_text(status_av: str | None, response_action: str | None, body_text: str | None) -> str:
    """Serialize Status AV, Response Action, and body text back to a human-readable ExtraHop note."""
    lines: list[str] = []
    av = (status_av or "").strip()
    action = (response_action or "").strip()
    body = (body_text or "").replace("\r\n", "\n").strip()
    if av and av != "-":
        lines.append(f"[Status AV: {av}]")
    if action and action != "-":
        lines.append(f"[Response Action: {action}]")
    if body:
        lines.append(body)
    return "\n".join(lines).strip()


def _normalize_tag_names(device_tags: list[Any] | None) -> list[str]:
    names: list[str] = []
    for tag in device_tags or []:
        if isinstance(tag, dict):
            name = str(tag.get("name") or "").strip()
        else:
            name = str(tag or "").strip()
        if name:
            names.append(name)
    return names


def infer_status_av(note_av: str, device_tags: list[Any] | None) -> str:
    if note_av and note_av.strip() and note_av.strip() != "-":
        return note_av.strip()
    names = _normalize_tag_names(device_tags)
    for name in names:
        low = name.lower()
        for prefix in _AV_TAG_PREFIXES:
            if low.startswith(prefix):
                val = name[len(prefix):].strip()
                if val:
                    return val
    for name in names:
        low = name.lower()
        if any(re.search(rf"(?<![a-z0-9]){re.escape(kw)}(?![a-z0-9])", low) for kw in _AV_KEYWORDS):
            return name
    return "-"


def infer_response_action(note_action: str, resolution: str | None, device_tags: list[Any] | None) -> str:
    if note_action and note_action.strip() and note_action.strip() != "-":
        return note_action.strip()
    res_key = str(resolution or "").strip().lower()
    if res_key in _RESOLUTION_LABELS:
        return _RESOLUTION_LABELS[res_key]
    for name in _normalize_tag_names(device_tags):
        low = name.lower()
        for prefix in _ACTION_TAG_PREFIXES:
            if low.startswith(prefix):
                val = name[len(prefix):].strip()
                if val:
                    return val
    return "-"


def resolve_subnet(
    ip_str: str | None,
    localities: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str, bool]],
    device_tags: list[Any] | None = None,
) -> str:
    if ip_str:
        try:
            ip_obj = ipaddress.ip_address(ip_str.strip())
            for network, name, _is_ext in localities:
                if ip_obj.version == network.version and ip_obj in network:
                    return name
        except ValueError:
            pass
    for name in _normalize_tag_names(device_tags):
        low = name.lower()
        for prefix in _SUBNET_TAG_PREFIXES:
            if low.startswith(prefix):
                val = name[len(prefix):].strip()
                if val:
                    return val
    return "-"


def classify_ip_locality(
    ip_str: str | None,
    participant_external: bool | None,
    localities: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str, bool]],
) -> str:
    """Classify an endpoint IP as Internal or External per ExtraHop semantics."""
    if participant_external is True:
        return "External"
    if participant_external is False:
        return "Internal"
    if ip_str:
        try:
            ip_obj = ipaddress.ip_address(ip_str.strip())
            for network, _name, is_ext in localities:
                if ip_obj.version == network.version and ip_obj in network:
                    return "External" if is_ext else "Internal"
            if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
                return "Internal"
            return "External"
        except ValueError:
            pass
    return "Unknown"


def summarize_locality(participants: list[dict[str, Any]]) -> str:
    locs = {
        str(p.get("locality") or "").strip()
        for p in participants
        if str(p.get("locality") or "").strip() in ("Internal", "External")
    }
    if not locs:
        return "-"
    if locs == {"Internal"}:
        return "Internal"
    if locs == {"External"}:
        return "External"
    return "Internal & External"


def compute_ip_scope(offender_locality: str, victim_locality: str) -> str:
    off = offender_locality or "-"
    vic = victim_locality or "-"
    if vic == "-":
        if off in ("Internal", "External"):
            return f"{off} Only"
        return off if off != "-" else "-"
    if off == "-":
        if vic in ("Internal", "External"):
            return f"{vic} Only"
        return vic
    return f"{off} → {vic}"


def format_participants_display(participants: list[dict[str, Any]]) -> str:
    if not participants:
        return "-"
    lines: list[str] = []
    for p in participants:
        loc = str(p.get("locality") or "Unknown").strip()
        ip = str(p.get("ip") or "").strip()
        host = str(p.get("hostname") or "").strip()
        if ip and host and host != ip:
            target = f"{ip} ({host})"
        else:
            target = ip or host or "-"
        lines.append(f"[{loc}] {target}")
    return "\n".join(lines)


def map_ack_status(raw_status: str | None) -> str:
    key = str(raw_status or "").strip().lower()
    return _API_TO_ACK_STATUS.get(key, key.replace("_", " ").title() if key else "Open")


def reverse_ack_status(ack_label: str | None) -> str | None:
    key = str(ack_label or "").strip().lower()
    return _ACK_TO_API_STATUS.get(key, None)


def build_detection_patch_payload(
    ack_status: str | None,
    resolution: str | None,
    checker: str | None,
) -> dict[str, Any]:
    """Build payload for PATCH /api/v1/detections/{id}.

    ExtraHop rule: only include `resolution` when `status == "closed"`.
    """
    api_status = reverse_ack_status(ack_status)
    payload: dict[str, Any] = {"status": api_status}
    if api_status == "closed":
        res_val = (resolution or "").strip().lower()
        if res_val in _RESOLUTION_LABELS:
            payload["resolution"] = res_val
        elif res_val == "":
            payload["resolution"] = None
    if checker is not None:
        cleaned_checker = checker.strip()
        payload["assignee"] = cleaned_checker if cleaned_checker else None
    return payload


def format_start_time(start_time_ms: Any) -> str:
    if start_time_ms is None:
        return ""
    try:
        ts = float(start_time_ms) / 1000.0
        local_dt = dt.datetime.fromtimestamp(ts)
        hour_12 = local_dt.hour % 12 or 12
        ampm = "AM" if local_dt.hour < 12 else "PM"
        return f"{local_dt.month:02d}/{local_dt.day:02d}/{local_dt.year} {hour_12}:{local_dt.minute:02d}:{local_dt.second:02d} {ampm}"
    except (TypeError, ValueError, OSError):
        return ""


def format_notes_display(hostname: str, note_body: str) -> str:
    body = (note_body or "").strip()
    host = (hostname or "").strip()
    lines: list[str] = []
    if host and not _HOSTNAME_LINE_RE.search(body):
        lines.append(f"> Hostname: {host}")
    if body:
        lines.append(body)
    return "\n".join(lines).strip()


def format_check_status(start_time_ms: Any, description: str | None, victim_ips: list[str]) -> str:
    parts: list[str] = []
    ts_str = format_start_time(start_time_ms)
    if ts_str:
        parts.append(ts_str)
    desc_clean = clean_extrahop_markdown(description)
    if desc_clean:
        parts.append(desc_clean)
    if victim_ips:
        dst_line = f"Dst: {', '.join(victim_ips)}"
        if parts:
            parts[-1] = f"{parts[-1]} {dst_line}"
        else:
            parts.append(dst_line)
    return "\n".join(parts)


def build_locality_index(
    raw_localities: list[dict[str, Any]],
) -> list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str, bool]]:
    entries: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str, bool]] = []
    for item in raw_localities or []:
        name = str(item.get("name") or "").strip()
        if not name:
            continue
        is_external = bool(item.get("external", False))
        for cidr in item.get("networks") or []:
            try:
                net = ipaddress.ip_network(str(cidr).strip(), strict=False)
                entries.append((net, name, is_external))
            except ValueError:
                continue
    entries.sort(key=lambda pair: pair[0].prefixlen, reverse=True)
    return entries


# Unified ExtraHop API Client (Reveal(x) 360 OAuth2 & Enterprise API Key)


class ExtraHopClient:
    """Thread-safe REST client supporting Reveal(x) 360 (OAuth2) and Enterprise (API Key)."""

    def __init__(
        self,
        mode: str = "360",
        api_endpoint: str = "",
        client_id: str = "",
        client_secret: str = "",
        api_key: str = "",
        verify_ssl: bool = True,
        default_checker: str = "Extrahop",
        console_url: str = "",
    ) -> None:
        self.mode = mode if mode in ("360", "enterprise") else "360"
        self.api_endpoint = (api_endpoint or "").strip().rstrip("/")
        self.client_id = (client_id or "").strip()
        self.client_secret = (client_secret or "").strip()
        self.api_key = (api_key or "").strip()
        self.verify_ssl = bool(verify_ssl)
        self.default_checker = (default_checker or "Extrahop").strip() or "Extrahop"
        self.console_url = (console_url or "").strip().rstrip("/")

        if not self.verify_ssl:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

        self._token_lock = threading.Lock()
        self._access_token: str | None = None
        self._token_expires_at: float = 0.0

        self._cache_lock = threading.Lock()
        self._localities_cache: tuple[float, list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str, bool]]] | None = None
        self._device_cache: dict[int, tuple[float, dict[str, Any]]] = {}
        self._device_tags_cache: dict[int, tuple[float, list[Any]]] = {}

    def is_configured(self) -> bool:
        if not self.api_endpoint:
            return False
        if self.mode == "360":
            if not self.client_id or not self.client_secret:
                return False
            if "your-tenant" in self.api_endpoint.lower():
                return False
            return True
        return bool(self.api_key)

    def masked_endpoint(self) -> str:
        if not self.api_endpoint:
            return ""
        parsed = urlparse(self.api_endpoint)
        return parsed.netloc or self.api_endpoint

    def derive_console_url(self) -> str:
        if self.console_url:
            return self.console_url
        if not self.api_endpoint:
            return ""
        if self.mode == "360":
            return self.api_endpoint.replace(".api.cloud.extrahop.com", ".cloud.extrahop.com")
        return self.api_endpoint

    def detection_url(self, detection_id: Any) -> str:
        base = self.derive_console_url()
        if not base or detection_id is None:
            return ""
        return f"{base}/extrahop/#/detections/detail/{detection_id}"

    def _build_auth_header(self, force_refresh: bool = False) -> str:
        if self.mode == "enterprise":
            return f"ExtraHop apikey={self.api_key}"
        token = self._get_token(force_refresh=force_refresh)
        return f"Bearer {token}"

    def _fetch_token(self) -> str:
        basic_raw = f"{self.client_id}:{self.client_secret}".encode("utf-8")
        basic_b64 = base64.b64encode(basic_raw).decode("ascii")
        resp = requests.post(
            f"{self.api_endpoint}/oauth2/token",
            headers={
                "Authorization": f"Basic {basic_b64}",
                "Content-Type": "application/x-www-form-urlencoded",
            },
            data={"grant_type": "client_credentials"},
            verify=self.verify_ssl,
            timeout=20,
        )
        resp.raise_for_status()
        data = resp.json()
        token = data.get("access_token")
        if not token:
            raise RuntimeError("OAuth2 response did not include access_token.")
        expires_in = float(data.get("expires_in", 900))
        self._access_token = token
        self._token_expires_at = time.time() + max(30.0, expires_in - 60.0)
        return token

    def _get_token(self, force_refresh: bool = False) -> str:
        with self._token_lock:
            if not force_refresh and self._access_token and time.time() < self._token_expires_at:
                return self._access_token
            return self._fetch_token()

    def request(
        self,
        method: str,
        path: str,
        *,
        json_body: Any = None,
        allow_404: bool = False,
        timeout: int = 25,
    ) -> requests.Response:
        url = f"{self.api_endpoint}{path}"
        max_attempts = 2 if self.mode == "360" else 1
        for attempt in range(max_attempts):
            headers = {
                "Authorization": self._build_auth_header(force_refresh=(attempt > 0)),
                "Accept": "application/json",
            }
            if json_body is not None:
                headers["Content-Type"] = "application/json"
            resp = requests.request(
                method,
                url,
                headers=headers,
                json=json_body,
                verify=self.verify_ssl,
                timeout=timeout,
            )
            if self.mode == "360" and resp.status_code == 401 and attempt == 0:
                continue
            if allow_404 and resp.status_code == 404:
                return resp
            resp.raise_for_status()
            return resp
        raise RuntimeError("Unexpected authentication retry exit.")

    def test_connection(self) -> dict[str, Any]:
        if not self.is_configured():
            raise ValueError(
                "Endpoint, Client ID, dan Client Secret wajib diisi untuk Reveal(x) 360."
                if self.mode == "360"
                else "Endpoint dan API Key wajib diisi untuk Reveal(x) Enterprise."
            )
        version = ""
        try:
            eh_resp = self.request("GET", "/api/v1/extrahop", allow_404=True, timeout=15)
            if eh_resp.status_code == 200 and eh_resp.content:
                eh_data = eh_resp.json()
                if isinstance(eh_data, dict):
                    version = str(eh_data.get("version") or eh_data.get("edition") or "").strip()
        except requests.RequestException:
            version = ""

        loc_count = 0
        loc_resp = self.request("GET", "/api/v1/networklocalities", allow_404=True, timeout=15)
        if loc_resp.status_code == 200 and loc_resp.content:
            loc_data = loc_resp.json()
            if isinstance(loc_data, list):
                loc_count = len(loc_data)

        det_resp = self.request(
            "POST",
            "/api/v1/detections/search",
            json_body={"from": -86_400_000, "limit": 1},
            timeout=15,
        )
        det_data = det_resp.json() if det_resp.content else []
        det_ok = isinstance(det_data, list)

        return {
            "ok": True,
            "mode": self.mode,
            "endpoint": self.masked_endpoint(),
            "console_url": self.derive_console_url(),
            "version": version or "-",
            "localities_count": loc_count,
            "detections_readable": det_ok,
        }

    def get_network_localities(self) -> list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str, bool]]:
        now = time.time()
        with self._cache_lock:
            if self._localities_cache and now - self._localities_cache[0] < 300.0:
                return self._localities_cache[1]
        try:
            resp = self.request("GET", "/api/v1/networklocalities", allow_404=True)
            data = resp.json() if resp.status_code == 200 and resp.content else []
            index = build_locality_index(data if isinstance(data, list) else [])
        except requests.RequestException:
            index = []
        with self._cache_lock:
            self._localities_cache = (now, index)
        return index

    def get_device(self, device_id: int) -> dict[str, Any]:
        now = time.time()
        with self._cache_lock:
            cached = self._device_cache.get(device_id)
            if cached and now - cached[0] < 120.0:
                return cached[1]
        try:
            resp = self.request("GET", f"/api/v1/devices/{device_id}", allow_404=True)
            data = resp.json() if resp.status_code == 200 and resp.content else {}
            if not isinstance(data, dict):
                data = {}
        except requests.RequestException:
            data = {}
        with self._cache_lock:
            self._device_cache[device_id] = (now, data)
        return data

    def get_device_tags(self, device_id: int) -> list[Any]:
        now = time.time()
        with self._cache_lock:
            cached = self._device_tags_cache.get(device_id)
            if cached and now - cached[0] < 120.0:
                return cached[1]
        try:
            resp = self.request("GET", f"/api/v1/devices/{device_id}/tags", allow_404=True)
            data = resp.json() if resp.status_code == 200 and resp.content else []
            if not isinstance(data, list):
                data = []
        except requests.RequestException:
            data = []
        with self._cache_lock:
            self._device_tags_cache[device_id] = (now, data)
        return data

    def get_detection_note(self, detection_id: int) -> str:
        try:
            resp = self.request("GET", f"/api/v1/detections/{detection_id}/notes", allow_404=True)
            if resp.status_code != 200 or not resp.content:
                return ""
            data = resp.json()
            if isinstance(data, dict):
                return str(data.get("note") or "")
            return ""
        except (requests.RequestException, ValueError):
            return ""

    def search_detections(
        self,
        from_ms: int,
        until_ms: int | None = None,
        limit: int = 200,
        risk_score_min: int | None = None,
        statuses: list[str] | None = None,
    ) -> list[dict[str, Any]]:
        body: dict[str, Any] = {
            "from": from_ms,
            "limit": max(1, min(int(limit), 1000)),
            "sort": [{"direction": "desc", "field": "start_time"}],
        }
        if until_ms is not None:
            body["until"] = until_ms
        if risk_score_min is not None and risk_score_min > 0:
            body["risk_score_min"] = int(risk_score_min)
        if statuses:
            mapped_statuses = []
            for st in statuses:
                low = st.strip().lower()
                if low in ("open", ".none"):
                    mapped_statuses.append(".none")
                elif low in ("new", "in_progress", "closed", "acknowledged"):
                    mapped_statuses.append(low)
            if mapped_statuses:
                body["status"] = list(dict.fromkeys(mapped_statuses))

        resp = self.request("POST", "/api/v1/detections/search", json_body=body, timeout=30)
        data = resp.json()
        return data if isinstance(data, list) else []

    def fetch_enriched_rows(
        self,
        from_ms: int,
        until_ms: int | None = None,
        limit: int = 200,
        risk_score_min: int | None = None,
        statuses: list[str] | None = None,
    ) -> list[dict[str, Any]]:
        detections = self.search_detections(
            from_ms=from_ms,
            until_ms=until_ms,
            limit=limit,
            risk_score_min=risk_score_min,
            statuses=statuses,
        )
        localities = self.get_network_localities()

        device_ids: set[int] = set()
        detection_ids: list[int] = []
        for det in detections:
            det_id = det.get("id")
            if isinstance(det_id, int):
                detection_ids.append(det_id)
            for p in det.get("participants") or []:
                if p.get("object_type") == "device" and isinstance(p.get("object_id"), int):
                    device_ids.add(p["object_id"])

        devices_map: dict[int, dict[str, Any]] = {}
        tags_map: dict[int, list[Any]] = {}
        notes_map: dict[int, str] = {}

        with ThreadPoolExecutor(max_workers=8) as pool:
            futures: dict[Any, tuple[str, int]] = {}
            for dev_id in device_ids:
                futures[pool.submit(self.get_device, dev_id)] = ("device", dev_id)
                futures[pool.submit(self.get_device_tags, dev_id)] = ("tags", dev_id)
            for det_id in detection_ids:
                futures[pool.submit(self.get_detection_note, det_id)] = ("note", det_id)

            for fut in as_completed(futures):
                kind, obj_id = futures[fut]
                try:
                    val = fut.result()
                except (requests.RequestException, ValueError, RuntimeError):
                    val = {} if kind == "device" else ([] if kind == "tags" else "")
                if kind == "device":
                    devices_map[obj_id] = val
                elif kind == "tags":
                    tags_map[obj_id] = val
                else:
                    notes_map[obj_id] = val

        rows: list[dict[str, Any]] = []
        for det in detections:
            det_id = det.get("id")
            participants = det.get("participants") or []

            def _build_participant_entry(p: dict[str, Any]) -> tuple[dict[str, Any], list[Any]]:
                dev_id = p.get("object_id") if p.get("object_type") == "device" else None
                dev = devices_map.get(dev_id, {}) if isinstance(dev_id, int) else {}
                tags = tags_map.get(dev_id, []) if isinstance(dev_id, int) else []
                ip = str(p.get("object_value") or dev.get("ipaddr4") or dev.get("ipaddr6") or "").strip()
                host = str(
                    dev.get("display_name")
                    or dev.get("dhcp_name")
                    or dev.get("dns_name")
                    or ""
                ).strip()
                if host == ip:
                    host = str(dev.get("dhcp_name") or dev.get("dns_name") or "").strip()
                ext_flag = p.get("external") if isinstance(p.get("external"), bool) else None
                locality = classify_ip_locality(ip, ext_flag, localities)
                subnet_val = resolve_subnet(ip, localities, tags)
                if locality == "External" and subnet_val == "-":
                    subnet_val = "External"
                entry = {
                    "ip": ip,
                    "hostname": host,
                    "locality": locality,
                    "subnet": subnet_val,
                    "device_type": humanize_device_type(dev),
                }
                return entry, tags

            offender_pairs: list[tuple[dict[str, Any], list[Any]]] = []
            victim_pairs: list[tuple[dict[str, Any], list[Any]]] = []
            other_pairs: list[tuple[dict[str, Any], list[Any]]] = []

            for p in participants:
                pair = _build_participant_entry(p)
                role = str(p.get("role") or "").lower()
                if role == "offender":
                    offender_pairs.append(pair)
                elif role == "victim":
                    victim_pairs.append(pair)
                else:
                    other_pairs.append(pair)

            def _dedup_pairs(pairs: list[tuple[dict[str, Any], list[Any]]]) -> list[tuple[dict[str, Any], list[Any]]]:
                seen: set[tuple[str, str, str]] = set()
                unique: list[tuple[dict[str, Any], list[Any]]] = []
                for entry, tags in pairs:
                    key = (entry["ip"], entry["hostname"], entry["locality"])
                    if key not in seen:
                        seen.add(key)
                        unique.append((entry, tags))
                return unique

            offender_pairs = _dedup_pairs(offender_pairs)
            victim_pairs = _dedup_pairs(victim_pairs)
            offender_entries = [pair[0] for pair in offender_pairs]
            victim_entries = [pair[0] for pair in victim_pairs]

            internal_offenders = [pair for pair in offender_pairs if pair[0]["locality"] == "Internal"]
            internal_victims = [pair for pair in victim_pairs if pair[0]["locality"] == "Internal"]
            if internal_offenders:
                primary_entry, primary_tags = internal_offenders[0]
            elif internal_victims:
                primary_entry, primary_tags = internal_victims[0]
            elif offender_pairs:
                primary_entry, primary_tags = offender_pairs[0]
            elif victim_pairs:
                primary_entry, primary_tags = victim_pairs[0]
            elif other_pairs:
                primary_entry, primary_tags = other_pairs[0]
            else:
                primary_entry, primary_tags = (
                    {"ip": "", "hostname": "", "locality": "Unknown", "subnet": "-", "device_type": "-"},
                    [],
                )

            victim_ips: list[str] = []
            for v in victim_entries:
                vip = str(v.get("ip") or "").strip()
                if vip and vip not in victim_ips:
                    victim_ips.append(vip)

            offender_locality = summarize_locality(offender_entries)
            victim_locality = summarize_locality(victim_entries)
            ip_scope = compute_ip_scope(offender_locality, victim_locality)

            raw_note = notes_map.get(det_id, "") if isinstance(det_id, int) else ""
            note_av, note_action, note_body = parse_note_metadata(raw_note)

            status_av = infer_status_av(note_av, primary_tags)
            response_action = infer_response_action(note_action, det.get("resolution"), primary_tags)
            subnet = primary_entry.get("subnet") or "-"
            device_type = primary_entry.get("device_type") or "-"
            hostname = primary_entry.get("hostname") or ""
            raw_status = det.get("status")
            ack_status = map_ack_status(raw_status)
            assignee = str(det.get("assignee") or "").strip()
            checker = assignee if assignee else self.default_checker
            ip_hostname = primary_entry.get("ip") or hostname or "-"

            rows.append(
                {
                    "id": det_id,
                    "title": str(det.get("title") or "-"),
                    "description_category": str(det.get("title") or "-"),
                    "risk_score": det.get("risk_score"),
                    "severity": map_severity(det.get("risk_score")),
                    "ip_scope": ip_scope,
                    "offender_locality": offender_locality,
                    "victim_locality": victim_locality,
                    "offenders": offender_entries,
                    "victims": victim_entries,
                    "offender_display": format_participants_display(offender_entries),
                    "victim_display": format_participants_display(victim_entries),
                    "ip_hostname": ip_hostname,
                    "hostname": hostname,
                    "subnet": subnet,
                    "device_type": device_type,
                    "check_status": format_check_status(det.get("start_time"), det.get("description"), victim_ips),
                    "status_av": status_av,
                    "response_action": response_action,
                    "ack_status": ack_status,
                    "raw_status": raw_status or "",
                    "resolution": str(det.get("resolution") or ""),
                    "checker": checker,
                    "notes": format_notes_display(hostname, note_body),
                    "note_body": note_body,
                    "start_time": det.get("start_time"),
                    "categories": det.get("categories") or [],
                    "extrahop_tags": _normalize_tag_names(primary_tags),
                    "extrahop_url": self.detection_url(det_id),
                }
            )
        return rows

    def update_detection(
        self,
        detection_id: int,
        ack_status: str | None = None,
        resolution: str | None = None,
        checker: str | None = None,
        status_av: str | None = None,
        response_action: str | None = None,
        note_body: str | None = None,
        update_meta: bool = True,
        update_note: bool = False,
    ) -> dict[str, Any]:
        if update_meta:
            patch_payload = build_detection_patch_payload(ack_status, resolution, checker)
            self.request("PATCH", f"/api/v1/detections/{detection_id}", json_body=patch_payload)

        if update_note:
            composed = compose_note_text(status_av, response_action, note_body)
            self.request(
                "PUT",
                f"/api/v1/detections/{detection_id}/notes",
                json_body={"note": composed},
            )

        det_resp = self.request("GET", f"/api/v1/detections/{detection_id}")
        det = det_resp.json() if det_resp.content else {}
        return det if isinstance(det, dict) else {}


# Demo dataset (seeded into SQLite only if demo table is empty)


def _build_initial_demo_rows() -> list[dict[str, Any]]:
    now_ms = int(time.time() * 1000)
    hour_ms = 3_600_000
    base_hour_dt = dt.datetime.now().replace(minute=0, second=0, microsecond=0) - dt.timedelta(hours=1)
    base_hour_ms = int(base_hour_dt.timestamp() * 1000)
    t_1001 = base_hour_ms + 40 * 60_000
    t_1007 = base_hour_ms + 12 * 60_000
    t_1008 = base_hour_ms - 2 * hour_ms + 25 * 60_000
    rows = [
        {
            "id": 1001,
            "title": "Data Exfiltration Activity",
            "description_category": "Data Exfiltration Activity",
            "risk_score": 88,
            "severity": "High",
            "offenders": [
                {
                    "ip": "10.2.48.2",
                    "hostname": "Arcadius-s-S24-Ultra",
                    "locality": "Internal",
                    "subnet": "Wifi Office",
                    "device_type": "Mobile",
                }
            ],
            "victims": [
                {
                    "ip": "57.144.69.54",
                    "hostname": "",
                    "locality": "External",
                    "subnet": "External",
                    "device_type": "-",
                }
            ],
            "ip_hostname": "10.2.48.2",
            "hostname": "Arcadius-s-S24-Ultra",
            "subnet": "Wifi Office",
            "device_type": "Mobile",
            "check_status": (
                f"{format_start_time(t_1001)}\n"
                "Arcadius-s-S24-Ultra sent data to one or more external endpoints. "
                "The total amount of transferred bytes was unusual when compared to typical "
                "outbound data transfers for this device. Check if the bulk transferred data "
                "included sensitive files that should not leave the network. Dst: 57.144.69.54"
            ),
            "status_av": "BYOD",
            "response_action": "Manual",
            "ack_status": "Done",
            "raw_status": "closed",
            "resolution": "action_taken",
            "checker": "Extrahop",
            "notes": "> Hostname: Arcadius-s-S24-Ultra\n> Already add to block by Firewall",
            "note_body": "> Hostname: Arcadius-s-S24-Ultra\n> Already add to block by Firewall",
            "start_time": t_1001,
            "categories": ["sec.exfil"],
            "extrahop_tags": ["BYOD"],
            "extrahop_url": "",
        },
        {
            "id": 1002,
            "title": "CVE-2024-38077 Windows RRAS Exploit Attempt",
            "description_category": "CVE-2024-38077 Windows RRAS Exploit Attempt",
            "risk_score": 92,
            "severity": "High",
            "offenders": [
                {
                    "ip": "185.220.101.45",
                    "hostname": "",
                    "locality": "External",
                    "subnet": "External",
                    "device_type": "-",
                }
            ],
            "victims": [
                {
                    "ip": "10.10.12.45",
                    "hostname": "SRV-WIN-EDGE02",
                    "locality": "Internal",
                    "subnet": "Server DMZ",
                    "device_type": "Server",
                }
            ],
            "ip_hostname": "10.10.12.45",
            "hostname": "SRV-WIN-EDGE02",
            "subnet": "Server DMZ",
            "device_type": "Server",
            "check_status": (
                f"{format_start_time(now_ms - 2 * hour_ms)}\n"
                "SRV-WIN-EDGE02 received malformed RPC requests targeting the Windows RRAS service. "
                "Investigate the source IP and verify patch status immediately. Dst: 10.10.12.45"
            ),
            "status_av": "Defender EDR",
            "response_action": "Isolated",
            "ack_status": "In Progress",
            "raw_status": "in_progress",
            "resolution": "",
            "checker": "Extrahop",
            "notes": "> Hostname: SRV-WIN-EDGE02\n> Patching scheduled with Infra team",
            "note_body": "> Hostname: SRV-WIN-EDGE02\n> Patching scheduled with Infra team",
            "start_time": now_ms - 2 * hour_ms,
            "categories": ["sec.exploit"],
            "extrahop_tags": ["edr:Defender EDR"],
            "extrahop_url": "",
        },
        {
            "id": 1003,
            "title": "SMB Brute Force Attempt",
            "description_category": "SMB Brute Force Attempt",
            "risk_score": 68,
            "severity": "Medium",
            "offenders": [
                {
                    "ip": "10.2.15.88",
                    "hostname": "LT-FIN-088",
                    "locality": "Internal",
                    "subnet": "LAN Finance",
                    "device_type": "Workstation",
                }
            ],
            "victims": [
                {
                    "ip": "10.10.5.20",
                    "hostname": "FS-CORP-01",
                    "locality": "Internal",
                    "subnet": "Server Core",
                    "device_type": "File Server",
                },
                {
                    "ip": "10.10.5.21",
                    "hostname": "FS-CORP-02",
                    "locality": "Internal",
                    "subnet": "Server Core",
                    "device_type": "File Server",
                },
            ],
            "ip_hostname": "10.2.15.88",
            "hostname": "LT-FIN-088",
            "subnet": "LAN Finance",
            "device_type": "Workstation",
            "check_status": (
                f"{format_start_time(now_ms - 4 * hour_ms)}\n"
                "LT-FIN-088 sent an unusually high number of failed NTLM authentication attempts "
                "over SMB to internal file servers. Dst: 10.10.5.20, 10.10.5.21"
            ),
            "status_av": "CrowdStrike",
            "response_action": "Monitoring",
            "ack_status": "Open",
            "raw_status": "",
            "resolution": "",
            "checker": "Extrahop",
            "notes": "> Hostname: LT-FIN-088\n> Pending confirmation from user",
            "note_body": "> Hostname: LT-FIN-088\n> Pending confirmation from user",
            "start_time": now_ms - 4 * hour_ms,
            "categories": ["sec.lateral"],
            "extrahop_tags": ["av:CrowdStrike"],
            "extrahop_url": "",
        },
        {
            "id": 1004,
            "title": "Suspicious DNS Tunneling Query",
            "description_category": "Suspicious DNS Tunneling Query",
            "risk_score": 74,
            "severity": "Medium",
            "offenders": [
                {
                    "ip": "10.2.48.77",
                    "hostname": "iPhone-Guest-77",
                    "locality": "Internal",
                    "subnet": "Wifi Office",
                    "device_type": "Mobile",
                }
            ],
            "victims": [
                {
                    "ip": "198.51.100.42",
                    "hostname": "",
                    "locality": "External",
                    "subnet": "External",
                    "device_type": "-",
                }
            ],
            "ip_hostname": "10.2.48.77",
            "hostname": "iPhone-Guest-77",
            "subnet": "Wifi Office",
            "device_type": "Mobile",
            "check_status": (
                f"{format_start_time(now_ms - 7 * hour_ms)}\n"
                "iPhone-Guest-77 issued high-entropy TXT DNS queries to an uncommon external domain. "
                "Verify whether this traffic is from an authorized app or tunneling tool. Dst: 198.51.100.42"
            ),
            "status_av": "BYOD",
            "response_action": "Firewall Blocked",
            "ack_status": "Acknowledged",
            "raw_status": "acknowledged",
            "resolution": "",
            "checker": "SOC-L1",
            "notes": "> Hostname: iPhone-Guest-77\n> Domain added to DNS sinkhole",
            "note_body": "> Hostname: iPhone-Guest-77\n> Domain added to DNS sinkhole",
            "start_time": now_ms - 7 * hour_ms,
            "categories": ["sec.c2"],
            "extrahop_tags": ["BYOD"],
            "extrahop_url": "",
        },
        {
            "id": 1005,
            "title": "Outbound Port Scan Activity",
            "description_category": "Outbound Port Scan Activity",
            "risk_score": 25,
            "severity": "Low",
            "offenders": [
                {
                    "ip": "10.2.20.14",
                    "hostname": "WS-DEV-014",
                    "locality": "Internal",
                    "subnet": "LAN Engineering",
                    "device_type": "Workstation",
                }
            ],
            "victims": [
                {
                    "ip": "10.10.20.10",
                    "hostname": "",
                    "locality": "Internal",
                    "subnet": "Server Lab",
                    "device_type": "Server",
                },
                {
                    "ip": "10.10.20.11",
                    "hostname": "",
                    "locality": "Internal",
                    "subnet": "Server Lab",
                    "device_type": "Server",
                },
            ],
            "ip_hostname": "10.2.20.14",
            "hostname": "WS-DEV-014",
            "subnet": "LAN Engineering",
            "device_type": "Workstation",
            "check_status": (
                f"{format_start_time(now_ms - 12 * hour_ms)}\n"
                "WS-DEV-014 initiated TCP connections to many ports across multiple internal subnets. "
                "Confirm if authorized network scanning is running. Dst: 10.10.20.10, 10.10.20.11"
            ),
            "status_av": "Managed",
            "response_action": "No Action Taken",
            "ack_status": "Done",
            "raw_status": "closed",
            "resolution": "benign_true_positive",
            "checker": "SOC-L2",
            "notes": "> Hostname: WS-DEV-014\n> Authorized internal vulnerability scan",
            "note_body": "> Hostname: WS-DEV-014\n> Authorized internal vulnerability scan",
            "start_time": now_ms - 12 * hour_ms,
            "categories": ["sec.recon"],
            "extrahop_tags": ["Managed"],
            "extrahop_url": "",
        },
        {
            "id": 1006,
            "title": "Expired TLS Certificate Traffic",
            "description_category": "Expired TLS Certificate Traffic",
            "risk_score": 18,
            "severity": "Low",
            "offenders": [
                {
                    "ip": "10.10.30.10",
                    "hostname": "PRN-FLOOR3-01",
                    "locality": "Internal",
                    "subnet": "IoT VLAN",
                    "device_type": "Printer",
                }
            ],
            "victims": [],
            "ip_hostname": "10.10.30.10",
            "hostname": "PRN-FLOOR3-01",
            "subnet": "IoT VLAN",
            "device_type": "Printer",
            "check_status": (
                f"{format_start_time(now_ms - 20 * hour_ms)}\n"
                "PRN-FLOOR3-01 negotiated TLS sessions using an expired self-signed certificate. "
                "Renew the certificate to maintain encrypted management traffic."
            ),
            "status_av": "Unmanaged",
            "response_action": "Manual",
            "ack_status": "Open",
            "raw_status": "",
            "resolution": "",
            "checker": "Extrahop",
            "notes": "> Hostname: PRN-FLOOR3-01\n> Ticket opened for IT Support",
            "note_body": "> Hostname: PRN-FLOOR3-01\n> Ticket opened for IT Support",
            "start_time": now_ms - 20 * hour_ms,
            "categories": ["sec.hardening"],
            "extrahop_tags": ["Unmanaged"],
            "extrahop_url": "",
        },
        {
            "id": 1007,
            "title": "Data Exfiltration Activity",
            "description_category": "Data Exfiltration Activity",
            "risk_score": 84,
            "severity": "High",
            "offenders": [
                {
                    "ip": "10.2.48.2",
                    "hostname": "Arcadius-s-S24-Ultra",
                    "locality": "Internal",
                    "subnet": "Wifi Office",
                    "device_type": "Mobile",
                }
            ],
            "victims": [
                {
                    "ip": "57.144.69.54",
                    "hostname": "",
                    "locality": "External",
                    "subnet": "External",
                    "device_type": "-",
                }
            ],
            "ip_hostname": "10.2.48.2",
            "hostname": "Arcadius-s-S24-Ultra",
            "subnet": "Wifi Office",
            "device_type": "Mobile",
            "check_status": (
                f"{format_start_time(t_1007)}\n"
                "Arcadius-s-S24-Ultra sent data to one or more external endpoints (repeat event in same hour). "
                "Dst: 57.144.69.54"
            ),
            "status_av": "BYOD",
            "response_action": "Manual",
            "ack_status": "Done",
            "raw_status": "closed",
            "resolution": "action_taken",
            "checker": "Extrahop",
            "notes": "> Hostname: Arcadius-s-S24-Ultra\n> Same-hour repeat event",
            "note_body": "> Hostname: Arcadius-s-S24-Ultra\n> Same-hour repeat event",
            "start_time": t_1007,
            "categories": ["sec.exfil"],
            "extrahop_tags": ["BYOD"],
            "extrahop_url": "",
        },
        {
            "id": 1008,
            "title": "Data Exfiltration Activity",
            "description_category": "Data Exfiltration Activity",
            "risk_score": 82,
            "severity": "High",
            "offenders": [
                {
                    "ip": "10.2.48.2",
                    "hostname": "Arcadius-s-S24-Ultra",
                    "locality": "Internal",
                    "subnet": "Wifi Office",
                    "device_type": "Mobile",
                }
            ],
            "victims": [
                {
                    "ip": "57.144.69.54",
                    "hostname": "",
                    "locality": "External",
                    "subnet": "External",
                    "device_type": "-",
                }
            ],
            "ip_hostname": "10.2.48.2",
            "hostname": "Arcadius-s-S24-Ultra",
            "subnet": "Wifi Office",
            "device_type": "Mobile",
            "check_status": (
                f"{format_start_time(t_1008)}\n"
                "Arcadius-s-S24-Ultra sent data to one or more external endpoints (different hour event). "
                "Dst: 57.144.69.54"
            ),
            "status_av": "BYOD",
            "response_action": "Manual",
            "ack_status": "Open",
            "raw_status": "",
            "resolution": "",
            "checker": "Extrahop",
            "notes": "> Hostname: Arcadius-s-S24-Ultra\n> Earlier hour activity — keep separate",
            "note_body": "> Hostname: Arcadius-s-S24-Ultra\n> Earlier hour activity — keep separate",
            "start_time": t_1008,
            "categories": ["sec.exfil"],
            "extrahop_tags": ["BYOD"],
            "extrahop_url": "",
        },
    ]
    for row in rows:
        off_loc = summarize_locality(row["offenders"])
        vic_loc = summarize_locality(row["victims"])
        row["offender_locality"] = off_loc
        row["victim_locality"] = vic_loc
        row["ip_scope"] = compute_ip_scope(off_loc, vic_loc)
        row["offender_display"] = format_participants_display(row["offenders"])
        row["victim_display"] = format_participants_display(row["victims"])
    return rows


# Database initialization & client cache

_ENV_DEFAULTS = {
    "endpoint_360": os.environ.get("EXTRAHOP_API_ENDPOINT", ""),
    "client_id": os.environ.get("EXTRAHOP_CLIENT_ID", ""),
    "client_secret": os.environ.get("EXTRAHOP_CLIENT_SECRET", ""),
    "verify_ssl_360": _parse_bool(os.environ.get("EXTRAHOP_VERIFY_SSL"), default=True),
    "console_url_360": os.environ.get("EXTRAHOP_CONSOLE_URL", ""),
    "endpoint_ent": os.environ.get("EXTRAHOP_ENTERPRISE_ENDPOINT", ""),
    "api_key": os.environ.get("EXTRAHOP_ENTERPRISE_API_KEY", ""),
    "verify_ssl_ent": _parse_bool(os.environ.get("EXTRAHOP_ENTERPRISE_VERIFY_SSL"), default=False),
    "console_url_ent": os.environ.get("EXTRAHOP_ENTERPRISE_CONSOLE_URL", ""),
    "default_checker": os.environ.get("DEFAULT_CHECKER", "Extrahop"),
}

db.init_db(DB_PATH, env_defaults=_ENV_DEFAULTS, initial_demo_rows=_build_initial_demo_rows())

_CLIENT_LOCK = threading.Lock()
_CLIENT_CACHE: dict[str, ExtraHopClient] = {}


def invalidate_client_cache(mode: str | None = None) -> None:
    with _CLIENT_LOCK:
        if mode:
            _CLIENT_CACHE.pop(mode, None)
        else:
            _CLIENT_CACHE.clear()


def build_client_for_mode(mode: str) -> ExtraHopClient:
    if mode not in ("360", "enterprise"):
        raise ValueError(f"Unsupported live mode: {mode}")
    with _CLIENT_LOCK:
        if mode in _CLIENT_CACHE:
            return _CLIENT_CACHE[mode]
        prof = db.get_profile(mode, masked=False)
        cli = ExtraHopClient(
            mode=mode,
            api_endpoint=prof.get("endpoint", ""),
            client_id=prof.get("client_id", ""),
            client_secret=prof.get("client_secret", ""),
            api_key=prof.get("api_key", ""),
            verify_ssl=bool(prof.get("verify_ssl", mode == "360")),
            default_checker=prof.get("default_checker", "Extrahop"),
            console_url=prof.get("console_url", ""),
        )
        _CLIENT_CACHE[mode] = cli
        return cli


def _active_mode() -> str:
    mode = db.get_state("active_mode", "demo")
    return mode if mode in db.VALID_MODES else "demo"


def _resolve_request_mode(explicit: str | None) -> str:
    raw = (explicit or "").strip().lower()
    if raw in db.VALID_MODES:
        return raw
    return _active_mode()


def _masked_config_payload() -> dict[str, Any]:
    profiles = db.get_all_profiles(masked=True)
    mode = _active_mode()
    return {
        "active_mode": mode,
        "profiles": profiles,
        "use_https": USE_HTTPS,
        "db_path": str(db.get_db_path() or DB_PATH),
        "last_sync": {
            "360": db.get_state("last_sync_360", ""),
            "enterprise": db.get_state("last_sync_enterprise", ""),
            "demo": db.get_state("last_sync_demo", ""),
        },
        "db_counts": {
            "360": db.count_detections("360"),
            "enterprise": db.count_detections("enterprise"),
            "demo": db.count_detections("demo"),
        },
    }


def _http_error_message(exc: requests.HTTPError, prefix: str = "ExtraHop API error") -> str:
    detail = ""
    status_label = "HTTP"
    if exc.response is not None:
        status_label = str(exc.response.status_code)
        try:
            detail = exc.response.text[:400]
        except (AttributeError, UnicodeDecodeError):
            detail = str(exc)
    return f"{prefix} ({status_label}): {detail or str(exc)}"


# Flask app

app = Flask(__name__, static_folder=str(STATIC_DIR), static_url_path="/static")

USE_HTTPS = _parse_bool(os.environ.get("USE_HTTPS"), default=True)
if "--http" in sys.argv:
    USE_HTTPS = False


@app.get("/")
def index() -> Response:
    return send_from_directory(STATIC_DIR, "index.html")


@app.get("/api/health")
def api_health() -> Response:
    profiles = db.get_all_profiles(masked=True)
    return jsonify(
        {
            "ok": True,
            "active_mode": _active_mode(),
            "configured_360": bool(profiles.get("360", {}).get("configured")),
            "configured_enterprise": bool(profiles.get("enterprise", {}).get("configured")),
            "https": USE_HTTPS,
            "db_path": str(db.get_db_path() or DB_PATH),
        }
    )


@app.get("/api/config")
def api_config() -> Response:
    return jsonify(_masked_config_payload())


@app.post("/api/mode")
def api_set_mode() -> Response:
    payload = request.get_json(silent=True) or {}
    mode = str(payload.get("mode") or "").strip().lower()
    if mode not in db.VALID_MODES:
        return jsonify({"error": f"Mode tidak valid: {mode}"}), 400
    db.set_state("active_mode", mode)
    return jsonify(_masked_config_payload())


@app.get("/api/settings")
def api_get_settings() -> Response:
    return jsonify(_masked_config_payload())


@app.put("/api/settings")
def api_save_settings() -> Response:
    payload = request.get_json(silent=True) or {}
    updated_modes: list[str] = []

    try:
        if "profiles" in payload and isinstance(payload["profiles"], dict):
            for mode in db.PROFILE_MODES:
                if mode in payload["profiles"] and isinstance(payload["profiles"][mode], dict):
                    db.save_profile(mode, payload["profiles"][mode])
                    invalidate_client_cache(mode)
                    updated_modes.append(mode)
        elif payload.get("mode") in db.PROFILE_MODES:
            mode = str(payload["mode"])
            db.save_profile(mode, payload)
            invalidate_client_cache(mode)
            updated_modes.append(mode)
        else:
            return jsonify({"error": "Payload settings harus berisi 'mode' ('360'/'enterprise') atau 'profiles'."}), 400
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    res = _masked_config_payload()
    res["updated_modes"] = updated_modes
    return jsonify(res)


@app.post("/api/settings/test")
def api_test_settings() -> Response:
    payload = request.get_json(silent=True) or {}
    mode = str(payload.get("mode") or "").strip().lower()
    if mode not in db.PROFILE_MODES:
        return jsonify({"error": "Mode harus '360' atau 'enterprise'."}), 400

    saved = db.get_profile(mode, masked=False)
    endpoint = str(payload.get("endpoint") if "endpoint" in payload else saved["endpoint"]).strip()
    console_url = str(payload.get("console_url") if "console_url" in payload else saved["console_url"]).strip()
    client_id = str(payload.get("client_id") if "client_id" in payload else saved["client_id"]).strip()
    client_secret = str(payload.get("client_secret") or "").strip() or saved["client_secret"]
    api_key = str(payload.get("api_key") or "").strip() or saved["api_key"]
    verify_ssl = bool(payload["verify_ssl"]) if "verify_ssl" in payload else bool(saved["verify_ssl"])
    default_checker = str(payload.get("default_checker") or saved["default_checker"]).strip() or "Extrahop"

    temp_client = ExtraHopClient(
        mode=mode,
        api_endpoint=endpoint,
        client_id=client_id,
        client_secret=client_secret,
        api_key=api_key,
        verify_ssl=verify_ssl,
        default_checker=default_checker,
        console_url=console_url,
    )
    try:
        result = temp_client.test_connection()
        return jsonify(result)
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    except requests.HTTPError as exc:
        return jsonify({"ok": False, "error": _http_error_message(exc, "Gagal autentikasi / API")}), 502
    except requests.RequestException as exc:
        return jsonify({"ok": False, "error": f"Gagal terhubung ke ExtraHop: {exc}"}), 502
    except Exception as exc:
        return jsonify({"ok": False, "error": str(exc)}), 500


@app.post("/api/cache/clear")
def api_clear_cache() -> Response:
    payload = request.get_json(silent=True) or {}
    mode = _resolve_request_mode(payload.get("mode"))
    reseed = _build_initial_demo_rows() if mode == "demo" else None
    deleted = db.clear_detections(mode, reseed_demo_rows=reseed)
    res = _masked_config_payload()
    res["cleared_mode"] = mode
    res["deleted"] = deleted
    return jsonify(res)


@app.get("/api/detections")
def api_detections() -> Response:
    demo_param = request.args.get("demo", "").strip().lower() in ("1", "true", "yes")
    mode = "demo" if demo_param else _resolve_request_mode(request.args.get("mode"))
    sync_param = request.args.get("sync", "").strip().lower() in ("1", "true", "yes")

    now_ms = int(time.time() * 1000)
    hours_raw = request.args.get("hours")
    from_raw = request.args.get("from_ms")
    until_raw = request.args.get("until_ms")
    limit_raw = request.args.get("limit", "200")
    risk_min_raw = request.args.get("risk_score_min")
    status_raw = request.args.get("status", "")

    try:
        limit = max(1, min(int(limit_raw), 1000))
    except ValueError:
        limit = 200

    from_ms: int | None = None
    until_ms: int | None = None
    if from_raw:
        try:
            from_ms = int(from_raw)
        except ValueError:
            from_ms = None
    if until_raw:
        try:
            until_ms = int(until_raw)
        except ValueError:
            until_ms = None
    if from_ms is None:
        if hours_raw:
            try:
                hours = max(1, int(hours_raw))
                from_ms = now_ms - hours * 3_600_000
            except ValueError:
                from_ms = now_ms - 24 * 3_600_000
        elif mode != "demo":
            from_ms = now_ms - 24 * 3_600_000

    risk_score_min: int | None = None
    if risk_min_raw:
        try:
            risk_score_min = int(risk_min_raw)
        except ValueError:
            risk_score_min = None

    statuses = [s.strip() for s in status_raw.split(",") if s.strip()] if status_raw else None

    if mode == "demo":
        rows = db.list_detections(
            "demo",
            from_ms=from_ms if (from_raw or hours_raw) else None,
            until_ms=until_ms,
            risk_score_min=risk_score_min,
            limit=limit,
        )
        if not rows and not status_raw and not risk_min_raw and not from_raw and not hours_raw:
            rows = db.list_detections("demo", limit=limit)
        if statuses:
            allowed = set()
            for st in statuses:
                low = st.lower()
                if low in ("open", ".none"):
                    allowed.update(("", "new"))
                else:
                    allowed.add(low)
            rows = [r for r in rows if str(r.get("raw_status") or "").lower() in allowed]
        last_sync = db.get_state("last_sync_demo", "")
        return jsonify(
            {
                "mode": "demo",
                "source": "db",
                "configured": True,
                "count": len(rows),
                "db_total": db.count_detections("demo"),
                "rows": rows,
                "fetched_at": last_sync or dt.datetime.now(dt.timezone.utc).astimezone().isoformat(timespec="seconds"),
                "warning": None,
            }
        )

    cli = build_client_for_mode(mode)
    if not cli.is_configured():
        return jsonify(
            {
                "mode": mode,
                "source": "none",
                "configured": False,
                "count": 0,
                "db_total": db.count_detections(mode),
                "rows": [],
                "fetched_at": "",
                "warning": f"Profil {mode.upper()} belum dikonfigurasi. Buka Settings di kanan atas untuk mengisi kredensial dan Test Connection.",
            }
        )

    cached_count = db.count_detections(mode)
    should_sync = sync_param

    if not should_sync:
        rows = db.list_detections(
            mode,
            from_ms=from_ms,
            until_ms=until_ms,
            risk_score_min=risk_score_min,
            limit=limit,
        )
        return jsonify(
            {
                "mode": mode,
                "source": "cache",
                "configured": True,
                "count": len(rows),
                "db_total": cached_count,
                "rows": rows,
                "fetched_at": db.get_state(f"last_sync_{mode}", ""),
            }
        )

    try:
        fresh_rows = cli.fetch_enriched_rows(
            from_ms=from_ms if from_ms is not None else now_ms - 24 * 3_600_000,
            until_ms=until_ms,
            limit=limit,
            risk_score_min=risk_score_min,
            statuses=statuses,
        )
        db.upsert_detections(mode, fresh_rows)
        synced_at = dt.datetime.now(dt.timezone.utc).astimezone().isoformat(timespec="seconds")
        db.set_state(f"last_sync_{mode}", synced_at)
        return jsonify(
            {
                "mode": mode,
                "source": "live",
                "configured": True,
                "count": len(fresh_rows),
                "db_total": db.count_detections(mode),
                "rows": fresh_rows,
                "fetched_at": synced_at,
            }
        )
    except requests.HTTPError as exc:
        return jsonify({"error": _http_error_message(exc)}), 502
    except requests.RequestException as exc:
        return jsonify({"error": f"Gagal terhubung ke ExtraHop API: {exc}"}), 502
    except Exception as exc:
        return jsonify({"error": f"Internal error: {exc}"}), 500


@app.patch("/api/detections/<int:detection_id>")
def api_update_detection(detection_id: int) -> Response:
    payload = request.get_json(silent=True) or {}
    demo_param = request.args.get("demo", "").strip().lower() in ("1", "true", "yes")
    mode = "demo" if demo_param else _resolve_request_mode(payload.get("mode") or request.args.get("mode"))

    ack_status = payload.get("ack_status")
    resolution = payload.get("resolution")
    checker = payload.get("checker")
    status_av = payload.get("status_av")
    response_action = payload.get("response_action")
    note_body = payload.get("note_body")
    hostname = str(payload.get("hostname") or "").strip()

    update_note = any(k in payload for k in ("status_av", "response_action", "note_body"))
    existing = db.get_detection(mode, detection_id)

    if mode == "demo":
        if existing is None:
            return jsonify({"error": f"Detection {detection_id} tidak ditemukan (demo)."}), 404
        patch_body = build_detection_patch_payload(ack_status, resolution, checker)
        new_raw_status = patch_body.get("status")
        existing["raw_status"] = new_raw_status or ""
        existing["ack_status"] = map_ack_status(new_raw_status)
        existing["resolution"] = (patch_body.get("resolution") or "") if new_raw_status == "closed" else ""
        if checker is not None:
            existing["checker"] = checker.strip() or "Extrahop"
        if status_av is not None:
            existing["status_av"] = status_av.strip() or "-"
        if response_action is not None:
            existing["response_action"] = response_action.strip() or "-"
        if note_body is not None:
            existing["note_body"] = note_body.strip()
            existing["notes"] = format_notes_display(existing.get("hostname", ""), existing["note_body"])
        db.upsert_detection("demo", existing)
        return jsonify({"mode": "demo", "row": existing})

    cli = build_client_for_mode(mode)
    if not cli.is_configured():
        return jsonify({"error": f"Profil {mode.upper()} belum dikonfigurasi."}), 400

    try:
        updated_det = cli.update_detection(
            detection_id=detection_id,
            ack_status=ack_status,
            resolution=resolution,
            checker=checker,
            status_av=status_av,
            response_action=response_action,
            note_body=note_body,
            update_meta=True,
            update_note=update_note,
        )
        new_raw_status = updated_det.get("status")
        new_resolution = updated_det.get("resolution") or ""
        new_assignee = str(updated_det.get("assignee") or "").strip()
        final_note_body = (note_body or "").strip()

        merged = copy.deepcopy(existing) if existing else {"id": detection_id}
        final_hostname = hostname or str(merged.get("hostname") or "")
        merged.update(
            {
                "id": detection_id,
                "raw_status": new_raw_status or "",
                "ack_status": map_ack_status(new_raw_status),
                "resolution": new_resolution,
                "checker": new_assignee if new_assignee else cli.default_checker,
                "status_av": (status_av or "").strip() or "-",
                "response_action": (response_action or "").strip() or infer_response_action("", new_resolution, None),
                "note_body": final_note_body,
                "notes": format_notes_display(final_hostname, final_note_body),
            }
        )
        if existing is not None:
            db.upsert_detection(mode, merged)
        return jsonify({"mode": mode, "row": merged})
    except requests.HTTPError as exc:
        return jsonify({"error": _http_error_message(exc, "Gagal update ExtraHop API")}), 502
    except requests.RequestException as exc:
        return jsonify({"error": f"Gagal terhubung ke ExtraHop API: {exc}"}), 502


@app.post("/api/detections/bulk")
def api_bulk_update_detections() -> Response:
    payload = request.get_json(silent=True) or {}
    mode = _resolve_request_mode(payload.get("mode"))
    ids_raw = payload.get("ids")
    if not isinstance(ids_raw, list) or not ids_raw:
        return jsonify({"error": "Pilih minimal satu detection."}), 400

    try:
        ids = list(dict.fromkeys(int(x) for x in ids_raw))
    except (TypeError, ValueError):
        return jsonify({"error": "Daftar ID tidak valid."}), 400

    new_ack = str(payload.get("ack_status") or "").strip()
    new_res = str(payload.get("resolution") or "").strip()
    new_checker = str(payload.get("checker") or "").strip()
    new_av = str(payload.get("status_av") or "").strip()
    new_action = str(payload.get("response_action") or "").strip()
    new_note = str(payload.get("note_body") or "").strip()
    note_mode = str(payload.get("note_mode") or "append").strip().lower()
    if note_mode not in ("append", "replace"):
        note_mode = "append"

    has_meta_change = bool(new_ack or new_checker)
    has_note_change = bool(new_av or new_action or new_note)
    if not has_meta_change and not has_note_change:
        return jsonify({"error": "Isi minimal satu field untuk diubah."}), 400

    cli: ExtraHopClient | None = None
    if mode != "demo":
        cli = build_client_for_mode(mode)
        if not cli.is_configured():
            return jsonify({"error": f"Profil {mode.upper()} belum dikonfigurasi."}), 400

    def _merge_row(existing: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
        row = copy.deepcopy(existing)
        eff_ack = new_ack if new_ack else str(row.get("ack_status") or "Open")
        eff_res = (new_res if new_res else str(row.get("resolution") or "")) if eff_ack == "Done" else ""
        eff_checker = new_checker if new_checker else str(row.get("checker") or "")
        eff_av = new_av if new_av else str(row.get("status_av") or "")
        eff_action = new_action if new_action else str(row.get("response_action") or "")

        old_note = str(row.get("note_body") or "").strip()
        if new_note:
            eff_note = f"{old_note}\n{new_note}".strip() if (note_mode == "append" and old_note) else new_note
        else:
            eff_note = old_note

        row["ack_status"] = eff_ack
        row["raw_status"] = reverse_ack_status(eff_ack) or ""
        row["resolution"] = eff_res if eff_ack == "Done" else ""
        if eff_checker:
            row["checker"] = eff_checker
        if eff_av:
            row["status_av"] = eff_av
        if eff_action:
            row["response_action"] = eff_action
        row["note_body"] = eff_note
        row["notes"] = format_notes_display(str(row.get("hostname") or ""), eff_note)

        args = {
            "ack_status": eff_ack,
            "resolution": eff_res,
            "checker": eff_checker,
            "status_av": eff_av,
            "response_action": eff_action,
            "note_body": eff_note,
        }
        return row, args

    updated: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []

    if mode == "demo":
        for det_id in ids:
            existing = db.get_detection("demo", det_id)
            if existing is None:
                failed.append({"id": det_id, "error": "Not found"})
                continue
            merged, _ = _merge_row(existing)
            db.upsert_detection("demo", merged)
            updated.append(merged)
        return jsonify({"mode": "demo", "updated": updated, "failed": failed})

    assert cli is not None

    def _apply_one(det_id: int) -> dict[str, Any]:
        existing = db.get_detection(mode, det_id) or {"id": det_id}
        merged, args = _merge_row(existing)
        det = cli.update_detection(
            detection_id=det_id,
            ack_status=args["ack_status"],
            resolution=args["resolution"],
            checker=args["checker"],
            status_av=args["status_av"],
            response_action=args["response_action"],
            note_body=args["note_body"],
            update_meta=has_meta_change,
            update_note=has_note_change,
        )
        if det:
            raw_st = det.get("status")
            merged["raw_status"] = raw_st or ""
            merged["ack_status"] = map_ack_status(raw_st)
            merged["resolution"] = str(det.get("resolution") or "")
            assignee = str(det.get("assignee") or "").strip()
            if assignee:
                merged["checker"] = assignee
        db.upsert_detection(mode, merged)
        return merged

    with ThreadPoolExecutor(max_workers=6) as pool:
        future_map = {pool.submit(_apply_one, det_id): det_id for det_id in ids}
        for fut in as_completed(future_map):
            det_id = future_map[fut]
            try:
                updated.append(fut.result())
            except requests.HTTPError as exc:
                failed.append({"id": det_id, "error": _http_error_message(exc)})
            except Exception as exc:
                failed.append({"id": det_id, "error": str(exc)})

    return jsonify({"mode": mode, "updated": updated, "failed": failed})


@app.post("/api/export/xlsx")
def api_export_xlsx() -> Response:
    payload = request.get_json(silent=True) or {}
    rows = payload.get("rows")
    if not isinstance(rows, list):
        return jsonify({"error": "Body harus berisi array 'rows'."}), 400
    visible_columns = payload.get("columns")
    if not isinstance(visible_columns, list):
        visible_columns = None
    meta = payload.get("meta") if isinstance(payload.get("meta"), dict) else {}
    if "mode" not in meta:
        meta["mode"] = _active_mode().upper()
    xlsx_bytes = build_xlsx(rows, visible_columns=visible_columns, meta=meta)
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    filename = f"extrahop-detections-{stamp}.xlsx"
    return Response(
        xlsx_bytes,
        mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def main() -> None:
    host = os.environ.get("HOST", "127.0.0.1").strip() or "127.0.0.1"
    try:
        port = int(os.environ.get("PORT", "8443"))
    except ValueError:
        port = 8443

    ssl_context: tuple[str, str] | None = None
    scheme = "http"
    if USE_HTTPS:
        cert_path, key_path = ensure_tls_cert(CERT_DIR)
        ssl_context = (str(cert_path), str(key_path))
        scheme = "https"

    active = _active_mode()
    print(f"ExtraHop Detection Report running at {scheme}://{host}:{port}  [also {scheme}://localhost:{port}]")
    print(f"Active Mode: {active.upper()} | SQLite DB: {DB_PATH}")
    if USE_HTTPS:
        print("Catatan: Sertifikat TLS bersifat self-signed lokal; klik Advanced -> Proceed sekali di browser.")

    app.run(host=host, port=port, ssl_context=ssl_context, debug=False, threaded=True)


if __name__ == "__main__":
    main()
