"""SQLite persistence layer for ExtraHop Detection Report (stdlib only)."""

from __future__ import annotations

import datetime as dt
import json
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

VALID_MODES = ("360", "enterprise", "demo")
PROFILE_MODES = ("360", "enterprise")

_LOCK = threading.RLock()
_DB_PATH: Path | None = None


def _now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).astimezone().isoformat(timespec="seconds")


@contextmanager
def _connect() -> Iterator[sqlite3.Connection]:
    if _DB_PATH is None:
        raise RuntimeError("Database not initialized. Call init_db() first.")
    conn = sqlite3.connect(str(_DB_PATH), timeout=15.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(
    db_path: Path,
    env_defaults: dict[str, Any] | None = None,
    initial_demo_rows: list[dict[str, Any]] | None = None,
) -> None:
    """Create schema and seed initial profiles/demo rows if absent."""
    global _DB_PATH
    env_defaults = env_defaults or {}
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with _LOCK:
        _DB_PATH = db_path
        with _connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS app_state (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS profiles (
                    mode TEXT PRIMARY KEY,
                    endpoint TEXT NOT NULL DEFAULT '',
                    console_url TEXT NOT NULL DEFAULT '',
                    client_id TEXT NOT NULL DEFAULT '',
                    client_secret TEXT NOT NULL DEFAULT '',
                    api_key TEXT NOT NULL DEFAULT '',
                    verify_ssl INTEGER NOT NULL DEFAULT 1,
                    default_checker TEXT NOT NULL DEFAULT 'Extrahop',
                    updated_at TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS detections (
                    mode TEXT NOT NULL,
                    id INTEGER NOT NULL,
                    start_time INTEGER,
                    risk_score INTEGER,
                    payload_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (mode, id)
                );

                CREATE INDEX IF NOT EXISTS idx_detections_mode_start
                    ON detections (mode, start_time DESC, id DESC);
                """
            )

            now = _now_iso()
            existing_profiles = {
                row["mode"] for row in conn.execute("SELECT mode FROM profiles").fetchall()
            }

            if "360" not in existing_profiles:
                endpoint_360 = str(env_defaults.get("endpoint_360") or "").strip()
                client_id = str(env_defaults.get("client_id") or "").strip()
                client_secret = str(env_defaults.get("client_secret") or "").strip()
                verify_360 = 1 if env_defaults.get("verify_ssl_360", True) else 0
                checker_360 = str(env_defaults.get("default_checker") or "Extrahop").strip() or "Extrahop"
                console_360 = str(env_defaults.get("console_url_360") or "").strip()
                conn.execute(
                    """
                    INSERT INTO profiles
                        (mode, endpoint, console_url, client_id, client_secret, api_key, verify_ssl, default_checker, updated_at)
                    VALUES (?, ?, ?, ?, ?, '', ?, ?, ?)
                    """,
                    ("360", endpoint_360, console_360, client_id, client_secret, verify_360, checker_360, now),
                )

            if "enterprise" not in existing_profiles:
                endpoint_ent = str(env_defaults.get("endpoint_ent") or "").strip()
                api_key = str(env_defaults.get("api_key") or "").strip()
                verify_ent = 1 if env_defaults.get("verify_ssl_ent", False) else 0
                checker_ent = str(env_defaults.get("default_checker") or "Extrahop").strip() or "Extrahop"
                console_ent = str(env_defaults.get("console_url_ent") or "").strip()
                conn.execute(
                    """
                    INSERT INTO profiles
                        (mode, endpoint, console_url, client_id, client_secret, api_key, verify_ssl, default_checker, updated_at)
                    VALUES (?, ?, ?, '', '', ?, ?, ?, ?)
                    """,
                    ("enterprise", endpoint_ent, console_ent, api_key, verify_ent, checker_ent, now),
                )

            active_row = conn.execute(
                "SELECT value FROM app_state WHERE key = 'active_mode'"
            ).fetchone()
            if active_row is None:
                p360 = conn.execute("SELECT endpoint, client_id, client_secret FROM profiles WHERE mode = '360'").fetchone()
                is_360_ready = bool(
                    p360
                    and p360["endpoint"]
                    and p360["client_id"]
                    and p360["client_secret"]
                    and "your-tenant" not in p360["endpoint"].lower()
                )
                initial_mode = "360" if is_360_ready else "demo"
                conn.execute(
                    "INSERT INTO app_state (key, value) VALUES ('active_mode', ?)",
                    (initial_mode,),
                )

            demo_count = conn.execute(
                "SELECT COUNT(*) AS cnt FROM detections WHERE mode = 'demo'"
            ).fetchone()["cnt"]
            if demo_count == 0 and initial_demo_rows:
                _upsert_rows_tx(conn, "demo", initial_demo_rows)
                conn.execute(
                    "INSERT OR REPLACE INTO app_state (key, value) VALUES ('last_sync_demo', ?)",
                    (now,),
                )


def get_db_path() -> Path | None:
    return _DB_PATH


def get_state(key: str, default: str = "") -> str:
    with _LOCK:
        with _connect() as conn:
            row = conn.execute("SELECT value FROM app_state WHERE key = ?", (key,)).fetchone()
            return str(row["value"]) if row is not None else default


def set_state(key: str, value: str) -> None:
    with _LOCK:
        with _connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO app_state (key, value) VALUES (?, ?)",
                (key, str(value)),
            )


def _profile_row_to_dict(row: sqlite3.Row, masked: bool) -> dict[str, Any]:
    endpoint = str(row["endpoint"] or "").strip()
    console_url = str(row["console_url"] or "").strip()
    client_id = str(row["client_id"] or "").strip()
    client_secret = str(row["client_secret"] or "").strip()
    api_key = str(row["api_key"] or "").strip()
    verify_ssl = bool(row["verify_ssl"])
    default_checker = str(row["default_checker"] or "Extrahop").strip() or "Extrahop"
    mode = str(row["mode"])

    if mode == "360":
        configured = bool(endpoint and client_id and client_secret and "your-tenant" not in endpoint.lower())
    else:
        configured = bool(endpoint and api_key)

    result: dict[str, Any] = {
        "mode": mode,
        "endpoint": endpoint,
        "console_url": console_url,
        "client_id": client_id,
        "verify_ssl": verify_ssl,
        "default_checker": default_checker,
        "configured": configured,
        "has_client_secret": bool(client_secret),
        "has_api_key": bool(api_key),
        "updated_at": str(row["updated_at"] or ""),
    }
    if not masked:
        result["client_secret"] = client_secret
        result["api_key"] = api_key
    return result


def get_profile(mode: str, masked: bool = False) -> dict[str, Any]:
    if mode not in PROFILE_MODES:
        raise ValueError(f"Unsupported profile mode: {mode}")
    with _LOCK:
        with _connect() as conn:
            row = conn.execute("SELECT * FROM profiles WHERE mode = ?", (mode,)).fetchone()
            if row is None:
                raise KeyError(f"Profile not found: {mode}")
            return _profile_row_to_dict(row, masked=masked)


def get_all_profiles(masked: bool = True) -> dict[str, dict[str, Any]]:
    with _LOCK:
        with _connect() as conn:
            rows = conn.execute("SELECT * FROM profiles").fetchall()
            return {str(row["mode"]): _profile_row_to_dict(row, masked=masked) for row in rows}


def _validate_http_url(value: str, field_name: str) -> str:
    cleaned = value.strip().rstrip("/")
    if cleaned and not cleaned.lower().startswith(("http://", "https://")):
        raise ValueError(f"{field_name} harus diawali http:// atau https://")
    return cleaned


def save_profile(mode: str, data: dict[str, Any]) -> dict[str, Any]:
    """Update a connection profile while preserving existing secrets if omitted/empty."""
    if mode not in PROFILE_MODES:
        raise ValueError(f"Unsupported profile mode: {mode}")
    with _LOCK:
        with _connect() as conn:
            current = conn.execute("SELECT * FROM profiles WHERE mode = ?", (mode,)).fetchone()
            if current is None:
                raise KeyError(f"Profile not found: {mode}")

            raw_endpoint = str(data.get("endpoint") if "endpoint" in data else current["endpoint"])
            raw_console_url = str(data.get("console_url") if "console_url" in data else current["console_url"])
            endpoint = _validate_http_url(raw_endpoint, "Endpoint")
            console_url = _validate_http_url(raw_console_url, "Console URL")
            client_id = str(data.get("client_id") if "client_id" in data else current["client_id"]).strip()
            default_checker = str(
                data.get("default_checker") if "default_checker" in data else current["default_checker"]
            ).strip() or "Extrahop"
            verify_ssl_raw = data.get("verify_ssl") if "verify_ssl" in data else bool(current["verify_ssl"])
            verify_ssl = 1 if bool(verify_ssl_raw) else 0

            clear_secret = bool(data.get("clear_secret", False))
            if clear_secret:
                client_secret = "" if mode == "360" else str(current["client_secret"] or "")
                api_key = "" if mode == "enterprise" else str(current["api_key"] or "")
            else:
                new_secret = str(data.get("client_secret") or "").strip()
                client_secret = new_secret if new_secret else str(current["client_secret"] or "")
                new_api_key = str(data.get("api_key") or "").strip()
                api_key = new_api_key if new_api_key else str(current["api_key"] or "")

            now = _now_iso()
            conn.execute(
                """
                UPDATE profiles
                   SET endpoint = ?,
                       console_url = ?,
                       client_id = ?,
                       client_secret = ?,
                       api_key = ?,
                       verify_ssl = ?,
                       default_checker = ?,
                       updated_at = ?
                 WHERE mode = ?
                """,
                (endpoint, console_url, client_id, client_secret, api_key, verify_ssl, default_checker, now, mode),
            )
            updated = conn.execute("SELECT * FROM profiles WHERE mode = ?", (mode,)).fetchone()
            return _profile_row_to_dict(updated, masked=True)


def _upsert_rows_tx(conn: sqlite3.Connection, mode: str, rows: list[dict[str, Any]]) -> None:
    now = _now_iso()
    params = []
    for row in rows:
        det_id = row.get("id")
        if det_id is None:
            continue
        start_time = row.get("start_time")
        try:
            start_int = int(start_time) if start_time is not None else None
        except (TypeError, ValueError):
            start_int = None
        risk_score = row.get("risk_score")
        try:
            risk_int = int(risk_score) if risk_score is not None else None
        except (TypeError, ValueError):
            risk_int = None
        params.append(
            (mode, int(det_id), start_int, risk_int, json.dumps(row, ensure_ascii=False), now)
        )
    if params:
        conn.executemany(
            """
            INSERT INTO detections (mode, id, start_time, risk_score, payload_json, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(mode, id) DO UPDATE SET
                start_time = excluded.start_time,
                risk_score = excluded.risk_score,
                payload_json = excluded.payload_json,
                updated_at = excluded.updated_at
            """,
            params,
        )


def upsert_detections(mode: str, rows: list[dict[str, Any]]) -> None:
    with _LOCK:
        with _connect() as conn:
            _upsert_rows_tx(conn, mode, rows)


def upsert_detection(mode: str, row: dict[str, Any]) -> None:
    upsert_detections(mode, [row])


def count_detections(mode: str) -> int:
    with _LOCK:
        with _connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM detections WHERE mode = ?", (mode,)).fetchone()
            return int(row["cnt"]) if row is not None else 0


def get_detection(mode: str, detection_id: int) -> dict[str, Any] | None:
    with _LOCK:
        with _connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM detections WHERE mode = ? AND id = ?",
                (mode, int(detection_id)),
            ).fetchone()
            if row is None:
                return None
            return json.loads(row["payload_json"])


def list_detections(
    mode: str,
    from_ms: int | None = None,
    until_ms: int | None = None,
    risk_score_min: int | None = None,
    limit: int = 500,
) -> list[dict[str, Any]]:
    clauses = ["mode = ?"]
    args: list[Any] = [mode]
    if from_ms is not None:
        clauses.append("(start_time IS NULL OR start_time >= ?)")
        args.append(int(from_ms))
    if until_ms is not None:
        clauses.append("(start_time IS NULL OR start_time <= ?)")
        args.append(int(until_ms))
    if risk_score_min is not None:
        clauses.append("COALESCE(risk_score, 0) >= ?")
        args.append(int(risk_score_min))

    sql = (
        f"SELECT payload_json FROM detections WHERE {' AND '.join(clauses)} "
        f"ORDER BY COALESCE(start_time, 0) DESC, id DESC LIMIT ?"
    )
    args.append(max(1, min(int(limit), 5000)))

    with _LOCK:
        with _connect() as conn:
            rows = conn.execute(sql, args).fetchall()
            return [json.loads(r["payload_json"]) for r in rows]


def clear_detections(mode: str, reseed_demo_rows: list[dict[str, Any]] | None = None) -> int:
    with _LOCK:
        with _connect() as conn:
            cur = conn.execute("DELETE FROM detections WHERE mode = ?", (mode,))
            deleted = cur.rowcount or 0
            if mode == "demo" and reseed_demo_rows:
                _upsert_rows_tx(conn, "demo", reseed_demo_rows)
                conn.execute(
                    "INSERT OR REPLACE INTO app_state (key, value) VALUES ('last_sync_demo', ?)",
                    (_now_iso(),),
                )
            else:
                conn.execute("DELETE FROM app_state WHERE key = ?", (f"last_sync_{mode}",))
            return deleted
