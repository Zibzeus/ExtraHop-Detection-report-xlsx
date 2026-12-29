"""Local HTTPS proxy and Flask backend for ExtraHop Reveal(x) 360 Detection Report."""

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
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from flask import Flask, Response, jsonify, request, send_from_directory

from xlsx_export import build_xlsx

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
CERT_DIR = BASE_DIR / "certs"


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


# ---------------------------------------------------------------------------
# Pure mapping helpers
# ---------------------------------------------------------------------------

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


# ---------------------------------------------------------------------------
# ExtraHop Reveal(x) 360 OAuth2 API Client
# ---------------------------------------------------------------------------


class ExtraHop360Client:
    """Thread-safe OAuth2 Client Credentials client for ExtraHop Reveal(x) 360."""

    def __init__(
        self,
        api_endpoint: str,
        client_id: str,
        client_secret: str,
        verify_ssl: bool = True,
        default_checker: str = "Extrahop",
    ) -> None:
        self.api_endpoint = (api_endpoint or "").strip().rstrip("/")
        self.client_id = (client_id or "").strip()
        self.client_secret = (client_secret or "").strip()
        self.verify_ssl = verify_ssl
        self.default_checker = (default_checker or "Extrahop").strip() or "Extrahop"

        self._token_lock = threading.Lock()
        self._access_token: str | None = None
        self._token_expires_at: float = 0.0

        self._cache_lock = threading.Lock()
        self._localities_cache: tuple[float, list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str, bool]]] | None = None
        self._device_cache: dict[int, tuple[float, dict[str, Any]]] = {}
        self._device_tags_cache: dict[int, tuple[float, list[Any]]] = {}

    def is_configured(self) -> bool:
        if not self.api_endpoint or not self.client_id or not self.client_secret:
            return False
        if "your-tenant" in self.api_endpoint.lower():
            return False
        return True

    def masked_endpoint(self) -> str:
        if not self.api_endpoint:
            return ""
        parsed = urlparse(self.api_endpoint)
        return parsed.netloc or self.api_endpoint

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
        token = self._get_token()
        for attempt in range(2):
            headers = {
                "Authorization": f"Bearer {token}",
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
            if resp.status_code == 401 and attempt == 0:
                token = self._get_token(force_refresh=True)
                continue
            if allow_404 and resp.status_code == 404:
                return resp
            resp.raise_for_status()
            return resp
        raise RuntimeError("Unexpected authentication retry exit.")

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
                except Exception:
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

            offender_entries = [pair[0] for pair in offender_pairs]
            victim_entries = [pair[0] for pair in victim_pairs]

            # Smart primary internal asset selection:
            # 1) first Internal offender, 2) first Internal victim, 3) first offender, 4) first participant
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
        update_note: bool = False,
    ) -> dict[str, Any]:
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


# ---------------------------------------------------------------------------
# Demo dataset (includes exact row from user's screenshot)
# ---------------------------------------------------------------------------


def _build_initial_demo_rows() -> list[dict[str, Any]]:
    now_ms = int(time.time() * 1000)
    hour_ms = 3_600_000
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
                "12/29/2026 9:10:03 AM\n"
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
            "start_time": now_ms - hour_ms,
            "categories": ["sec.exfil"],
            "extrahop_tags": ["BYOD"],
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


_DEMO_LOCK = threading.Lock()
_DEMO_ROWS: list[dict[str, Any]] = _build_initial_demo_rows()


# ---------------------------------------------------------------------------
# Flask app
# ---------------------------------------------------------------------------

app = Flask(__name__, static_folder=str(STATIC_DIR), static_url_path="/static")

USE_HTTPS = _parse_bool(os.environ.get("USE_HTTPS"), default=True)
if "--http" in sys.argv:
    USE_HTTPS = False

client = ExtraHop360Client(
    api_endpoint=os.environ.get("EXTRAHOP_API_ENDPOINT", ""),
    client_id=os.environ.get("EXTRAHOP_CLIENT_ID", ""),
    client_secret=os.environ.get("EXTRAHOP_CLIENT_SECRET", ""),
    verify_ssl=_parse_bool(os.environ.get("EXTRAHOP_VERIFY_SSL"), default=True),
    default_checker=os.environ.get("DEFAULT_CHECKER", "Extrahop"),
)


@app.get("/")
def index() -> Response:
    return send_from_directory(STATIC_DIR, "index.html")


@app.get("/api/health")
def api_health() -> Response:
    return jsonify(
        {
            "ok": True,
            "configured": client.is_configured(),
            "https": USE_HTTPS,
        }
    )


@app.get("/api/config")
def api_config() -> Response:
    return jsonify(
        {
            "configured": client.is_configured(),
            "endpoint": client.masked_endpoint(),
            "default_checker": client.default_checker,
            "use_https": USE_HTTPS,
        }
    )


def _filter_demo_rows(
    rows: list[dict[str, Any]],
    from_ms: int | None,
    until_ms: int | None,
    risk_score_min: int | None,
    statuses: list[str] | None,
    limit: int,
) -> list[dict[str, Any]]:
    filtered: list[dict[str, Any]] = []
    allowed_statuses = set()
    if statuses:
        for st in statuses:
            low = st.strip().lower()
            if low in ("open", ".none"):
                allowed_statuses.add("")
                allowed_statuses.add("new")
            else:
                allowed_statuses.add(low)

    for row in rows:
        st_ms = row.get("start_time")
        if from_ms is not None and isinstance(st_ms, (int, float)) and st_ms < from_ms:
            continue
        if until_ms is not None and isinstance(st_ms, (int, float)) and st_ms > until_ms:
            continue
        if risk_score_min is not None and (row.get("risk_score") or 0) < risk_score_min:
            continue
        if allowed_statuses and str(row.get("raw_status") or "").lower() not in allowed_statuses:
            continue
        filtered.append(copy.deepcopy(row))
    return filtered[:limit]


@app.get("/api/detections")
def api_detections() -> Response:
    demo_param = request.args.get("demo", "").strip().lower() in ("1", "true", "yes")
    use_demo = demo_param or not client.is_configured()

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
        else:
            from_ms = now_ms - 24 * 3_600_000

    risk_score_min: int | None = None
    if risk_min_raw:
        try:
            risk_score_min = int(risk_min_raw)
        except ValueError:
            risk_score_min = None

    statuses = [s.strip() for s in status_raw.split(",") if s.strip()] if status_raw else None
    fetched_at = dt.datetime.now(dt.timezone.utc).astimezone().isoformat(timespec="seconds")

    if use_demo:
        with _DEMO_LOCK:
            rows = _filter_demo_rows(
                _DEMO_ROWS,
                from_ms=None if demo_param and not hours_raw and not from_raw else from_ms,
                until_ms=until_ms,
                risk_score_min=risk_score_min,
                statuses=statuses,
                limit=limit,
            )
            if not rows and not status_raw and not risk_min_raw and not from_raw:
                rows = copy.deepcopy(_DEMO_ROWS)[:limit]
        warning = None
        if not client.is_configured():
            warning = (
                "Kredensial ExtraHop belum diisi di .env — menampilkan data Demo. "
                "Salin .env.example menjadi .env lalu restart server untuk mode Live."
            )
        return jsonify(
            {
                "mode": "demo",
                "count": len(rows),
                "rows": rows,
                "fetched_at": fetched_at,
                "warning": warning,
            }
        )

    try:
        rows = client.fetch_enriched_rows(
            from_ms=from_ms,
            until_ms=until_ms,
            limit=limit,
            risk_score_min=risk_score_min,
            statuses=statuses,
        )
        return jsonify(
            {
                "mode": "live",
                "count": len(rows),
                "rows": rows,
                "fetched_at": fetched_at,
            }
        )
    except requests.HTTPError as exc:
        detail = ""
        if exc.response is not None:
            try:
                detail = exc.response.text[:400]
            except Exception:
                detail = str(exc)
        return (
            jsonify(
                {
                    "error": f"ExtraHop API error ({exc.response.status_code if exc.response is not None else 'HTTP'}): {detail or str(exc)}"
                }
            ),
            502,
        )
    except requests.RequestException as exc:
        return jsonify({"error": f"Gagal terhubung ke ExtraHop API: {exc}"}), 502
    except Exception as exc:
        return jsonify({"error": f"Internal error: {exc}"}), 500


@app.patch("/api/detections/<int:detection_id>")
def api_update_detection(detection_id: int) -> Response:
    payload = request.get_json(silent=True) or {}
    demo_param = request.args.get("demo", "").strip().lower() in ("1", "true", "yes")
    use_demo = demo_param or not client.is_configured()

    ack_status = payload.get("ack_status")
    resolution = payload.get("resolution")
    checker = payload.get("checker")
    status_av = payload.get("status_av")
    response_action = payload.get("response_action")
    note_body = payload.get("note_body")
    hostname = str(payload.get("hostname") or "").strip()

    update_note = any(k in payload for k in ("status_av", "response_action", "note_body"))

    if use_demo:
        with _DEMO_LOCK:
            target = next((r for r in _DEMO_ROWS if r.get("id") == detection_id), None)
            if target is None:
                return jsonify({"error": f"Detection {detection_id} tidak ditemukan (demo)."}), 404
            patch_body = build_detection_patch_payload(ack_status, resolution, checker)
            new_raw_status = patch_body.get("status")
            target["raw_status"] = new_raw_status or ""
            target["ack_status"] = map_ack_status(new_raw_status)
            if new_raw_status == "closed":
                target["resolution"] = patch_body.get("resolution") or ""
            else:
                target["resolution"] = ""
            if checker is not None:
                target["checker"] = checker.strip() or client.default_checker
            if status_av is not None:
                target["status_av"] = status_av.strip() or "-"
            if response_action is not None:
                target["response_action"] = response_action.strip() or "-"
            if note_body is not None:
                target["note_body"] = note_body.strip()
                target["notes"] = format_notes_display(target.get("hostname", ""), target["note_body"])
            return jsonify({"mode": "demo", "row": copy.deepcopy(target)})

    try:
        updated_det = client.update_detection(
            detection_id=detection_id,
            ack_status=ack_status,
            resolution=resolution,
            checker=checker,
            status_av=status_av,
            response_action=response_action,
            note_body=note_body,
            update_note=update_note,
        )
        new_raw_status = updated_det.get("status")
        new_resolution = updated_det.get("resolution") or ""
        new_assignee = str(updated_det.get("assignee") or "").strip()
        final_note_body = (note_body or "").strip()
        return jsonify(
            {
                "mode": "live",
                "row": {
                    "id": detection_id,
                    "raw_status": new_raw_status or "",
                    "ack_status": map_ack_status(new_raw_status),
                    "resolution": new_resolution,
                    "checker": new_assignee if new_assignee else client.default_checker,
                    "status_av": (status_av or "").strip() or "-",
                    "response_action": (response_action or "").strip() or infer_response_action("", new_resolution, None),
                    "note_body": final_note_body,
                    "notes": format_notes_display(hostname, final_note_body),
                },
            }
        )
    except requests.HTTPError as exc:
        detail = ""
        if exc.response is not None:
            try:
                detail = exc.response.text[:400]
            except Exception:
                detail = str(exc)
        return (
            jsonify(
                {
                    "error": f"Gagal update ExtraHop API ({exc.response.status_code if exc.response is not None else 'HTTP'}): {detail or str(exc)}"
                }
            ),
            502,
        )
    except requests.RequestException as exc:
        return jsonify({"error": f"Gagal terhubung ke ExtraHop API: {exc}"}), 502


@app.post("/api/export/xlsx")
def api_export_xlsx() -> Response:
    payload = request.get_json(silent=True) or {}
    rows = payload.get("rows")
    if not isinstance(rows, list):
        return jsonify({"error": "Body harus berisi array 'rows'."}), 400
    xlsx_bytes = build_xlsx(rows)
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

    mode_label = "LIVE (Reveal(x) 360)" if client.is_configured() else "DEMO (.env belum diisi)"
    print(f"ExtraHop Detection Report running at {scheme}://{host}:{port}  [also {scheme}://localhost:{port}]")
    print(f"Mode: {mode_label}")
    if USE_HTTPS:
        print("Catatan: Sertifikat TLS bersifat self-signed lokal; klik Advanced -> Proceed sekali di browser.")

    app.run(host=host, port=port, ssl_context=ssl_context, debug=False, threaded=True)


if __name__ == "__main__":
    main()
