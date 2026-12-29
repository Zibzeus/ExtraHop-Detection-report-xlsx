"""Zero-dependency multi-sheet OpenXML (.xlsx) exporter for ExtraHop Detection Report."""

from __future__ import annotations

import datetime as dt
import io
import re
import zipfile
from collections import Counter
from typing import Any
from xml.sax.saxutils import escape

COLUMNS: list[tuple[str, str, int, int]] = [
    # (header_label, field_key, col_width, body_style_index)
    # style 2 = centered body, style 3 = left-aligned body
    ("Description/Category", "description_category", 28, 3),
    ("Severity", "severity", 12, 2),
    ("IP Scope", "ip_scope", 20, 2),
    ("Offender", "offender_display", 28, 3),
    ("Victim", "victim_display", 28, 3),
    ("IP/Hostname", "ip_hostname", 18, 3),
    ("Subnet", "subnet", 18, 2),
    ("Device Type", "device_type", 15, 2),
    ("Check Status", "check_status", 52, 3),
    ("Status AV", "status_av", 15, 2),
    ("Response Action", "response_action", 18, 2),
    ("Ack Status", "ack_status", 14, 2),
    ("Checker", "checker", 14, 2),
    ("Notes", "notes", 34, 3),
]

_ILLEGAL_XML_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def _sanitize_xml_text(value: object) -> str:
    if value is None:
        return ""
    text = str(value).replace("\r\n", "\n").replace("\r", "\n")
    return _ILLEGAL_XML_RE.sub("", text)


def _col_letter(index_zero_based: int) -> str:
    result = ""
    n = index_zero_based + 1
    while n > 0:
        n, rem = divmod(n - 1, 26)
        result = chr(65 + rem) + result
    return result


def _estimate_row_height(row_values: list[str], cols: list[tuple[str, str, int, int]]) -> float:
    max_lines = 1
    for idx, val in enumerate(row_values):
        col_width = cols[idx][2]
        chars_per_line = max(10, int(col_width * 1.15))
        lines = 0
        for part in val.split("\n"):
            lines += max(1, (len(part) + chars_per_line - 1) // chars_per_line)
        if lines > max_lines:
            max_lines = lines
    return min(409.0, max(22.0, max_lines * 15.0 + 6.0))


def _inline_string_cell(ref: str, value: str, style_idx: int) -> str:
    escaped = escape(value)
    preserve = ' xml:space="preserve"' if (
        value.startswith(" ") or value.endswith(" ") or "\n" in value or "\t" in value
    ) else ""
    return (
        f'<c r="{ref}" s="{style_idx}" t="inlineStr">'
        f"<is><t{preserve}>{escaped}</t></is>"
        f"</c>"
    )


def _number_cell(ref: str, value: int | float, style_idx: int) -> str:
    return f'<c r="{ref}" s="{style_idx}"><v>{value}</v></c>'


def _build_content_types() -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/worksheets/sheet1.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        '<Override PartName="/xl/worksheets/sheet2.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        '<Override PartName="/xl/styles.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
        "</Types>"
    )


def _build_root_rels() -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="xl/workbook.xml"/>'
        "</Relationships>"
    )


def _build_workbook_rels() -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
        'Target="worksheets/sheet1.xml"/>'
        '<Relationship Id="rId2" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
        'Target="worksheets/sheet2.xml"/>'
        '<Relationship Id="rId3" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" '
        'Target="styles.xml"/>'
        "</Relationships>"
    )


def _build_workbook() -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        "<sheets>"
        '<sheet name="Detections" sheetId="1" r:id="rId1"/>'
        '<sheet name="Summary" sheetId="2" r:id="rId2"/>'
        "</sheets>"
        "</workbook>"
    )


def _build_styles() -> str:
    # Style 0: default
    # Style 1: header (#00B0F0 fill, bold black, centered, wrapped, thin borders)
    # Style 2: body centered (wrapped, thin borders)
    # Style 3: body left-aligned (wrapped, thin borders)
    # Style 4: section title (light gray fill, bold black, left-aligned, thin borders)
    # Style 5: bold left-aligned body (thin borders)
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<fonts count="2">'
        '<font><sz val="10"/><color rgb="FF000000"/><name val="Calibri"/></font>'
        '<font><b/><sz val="10"/><color rgb="FF000000"/><name val="Calibri"/></font>'
        "</fonts>"
        '<fills count="4">'
        '<fill><patternFill patternType="none"/></fill>'
        '<fill><patternFill patternType="gray125"/></fill>'
        '<fill><patternFill patternType="solid">'
        '<fgColor rgb="FF00B0F0"/><bgColor indexed="64"/>'
        "</patternFill></fill>"
        '<fill><patternFill patternType="solid">'
        '<fgColor rgb="FFE5E7EB"/><bgColor indexed="64"/>'
        "</patternFill></fill>"
        "</fills>"
        '<borders count="2">'
        "<border><left/><right/><top/><bottom/><diagonal/></border>"
        "<border>"
        '<left style="thin"><color rgb="FF000000"/></left>'
        '<right style="thin"><color rgb="FF000000"/></right>'
        '<top style="thin"><color rgb="FF000000"/></top>'
        '<bottom style="thin"><color rgb="FF000000"/></bottom>'
        "<diagonal/>"
        "</border>"
        "</borders>"
        '<cellStyleXfs count="1">'
        '<xf numFmtId="0" fontId="0" fillId="0" borderId="0"/>'
        "</cellStyleXfs>"
        '<cellXfs count="6">'
        '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
        '<xf numFmtId="0" fontId="1" fillId="2" borderId="1" xfId="0" '
        'applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1">'
        '<alignment horizontal="center" vertical="center" wrapText="1"/>'
        "</xf>"
        '<xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" '
        'applyFont="1" applyBorder="1" applyAlignment="1">'
        '<alignment horizontal="center" vertical="center" wrapText="1"/>'
        "</xf>"
        '<xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" '
        'applyFont="1" applyBorder="1" applyAlignment="1">'
        '<alignment horizontal="left" vertical="center" wrapText="1"/>'
        "</xf>"
        '<xf numFmtId="0" fontId="1" fillId="3" borderId="1" xfId="0" '
        'applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1">'
        '<alignment horizontal="left" vertical="center" wrapText="1"/>'
        "</xf>"
        '<xf numFmtId="0" fontId="1" fillId="0" borderId="1" xfId="0" '
        'applyFont="1" applyBorder="1" applyAlignment="1">'
        '<alignment horizontal="left" vertical="center" wrapText="1"/>'
        "</xf>"
        "</cellXfs>"
        '<cellStyles count="1">'
        '<cellStyle name="Normal" xfId="0" builtinId="0"/>'
        "</cellStyles>"
        "</styleSheet>"
    )


def _select_columns(visible_columns: list[str] | None) -> list[tuple[str, str, int, int]]:
    if not visible_columns:
        return list(COLUMNS)
    wanted = {str(k).strip() for k in visible_columns if str(k).strip()}
    selected = [col for col in COLUMNS if col[1] in wanted]
    return selected if selected else list(COLUMNS)


def _build_detections_sheet(rows: list[dict[str, Any]], cols: list[tuple[str, str, int, int]]) -> str:
    last_col = _col_letter(len(cols) - 1)
    last_row = max(1, len(rows) + 1)

    cols_xml = "".join(
        f'<col min="{i + 1}" max="{i + 1}" width="{width}" customWidth="1"/>'
        for i, (_, _, width, _) in enumerate(cols)
    )

    sheet_rows: list[str] = []
    header_cells = "".join(
        _inline_string_cell(f"{_col_letter(i)}1", label, 1)
        for i, (label, _, _, _) in enumerate(cols)
    )
    sheet_rows.append(f'<row r="1" ht="30" customHeight="1">{header_cells}</row>')

    for r_idx, row in enumerate(rows, start=2):
        values = [_sanitize_xml_text(row.get(key, "")) for _, key, _, _ in cols]
        ht = _estimate_row_height(values, cols)
        cells = "".join(
            _inline_string_cell(f"{_col_letter(c_idx)}{r_idx}", val, cols[c_idx][3])
            for c_idx, val in enumerate(values)
        )
        sheet_rows.append(f'<row r="{r_idx}" ht="{ht:.1f}" customHeight="1">{cells}</row>')

    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        "<sheetViews>"
        '<sheetView workbookViewId="0">'
        '<pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/>'
        "</sheetView>"
        "</sheetViews>"
        f"<cols>{cols_xml}</cols>"
        f'<sheetData>{"".join(sheet_rows)}</sheetData>'
        f'<autoFilter ref="A1:{last_col}{last_row}"/>'
        "</worksheet>"
    )


def _extract_offender_ip(row: dict[str, Any]) -> str:
    offenders = row.get("offenders")
    if isinstance(offenders, list) and offenders:
        first = offenders[0]
        if isinstance(first, dict):
            ip = str(first.get("ip") or first.get("hostname") or "").strip()
            if ip:
                return ip
    return str(row.get("ip_hostname") or "-").strip() or "-"


def _build_summary_sheet(rows: list[dict[str, Any]], meta: dict[str, Any] | None = None) -> str:
    meta = meta or {}
    generated_at = _sanitize_xml_text(
        meta.get("generated_at") or dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    )
    mode_label = _sanitize_xml_text(meta.get("mode") or "-")

    sev_counts = Counter(str(r.get("severity") or "Info") for r in rows)
    scope_counts = Counter(str(r.get("ip_scope") or "-") for r in rows)
    ack_counts = Counter(str(r.get("ack_status") or "Open") for r in rows)
    offender_counts = Counter(_extract_offender_ip(r) for r in rows)

    sheet_rows: list[str] = []
    r = 1

    def add_row(cells_xml: str, height: float = 20.0) -> None:
        nonlocal r
        sheet_rows.append(f'<row r="{r}" ht="{height:.1f}" customHeight="1">{cells_xml}</row>')
        r += 1

    def add_kv_section(title: str, col_a: str, col_b: str, items: list[tuple[str, int | str]]) -> None:
        add_row(
            _inline_string_cell(f"A{r}", title, 1) + _inline_string_cell(f"B{r}", "", 1),
            height=24.0,
        )
        add_row(
            _inline_string_cell(f"A{r}", col_a, 4) + _inline_string_cell(f"B{r}", col_b, 4),
            height=20.0,
        )
        if not items:
            add_row(
                _inline_string_cell(f"A{r}", "-", 3) + _inline_string_cell(f"B{r}", "0", 2)
            )
        else:
            for k, v in items:
                val_cell = _number_cell(f"B{r}", v, 2) if isinstance(v, (int, float)) else _inline_string_cell(f"B{r}", _sanitize_xml_text(v), 3)
                add_row(_inline_string_cell(f"A{r}", _sanitize_xml_text(k), 3) + val_cell)
        add_row("", height=12.0)

    add_kv_section(
        "Report Overview",
        "Metric",
        "Value",
        [
            ("Generated At", generated_at),
            ("Mode", mode_label),
            ("Total Detections", len(rows)),
        ],
    )

    sev_order = ["High", "Medium", "Low", "Info"]
    sev_items: list[tuple[str, int]] = [(k, sev_counts.get(k, 0)) for k in sev_order]
    for k, v in sorted(sev_counts.items()):
        if k not in sev_order:
            sev_items.append((k, v))
    add_kv_section("Severity Breakdown", "Severity", "Count", sev_items)

    scope_items = sorted(scope_counts.items(), key=lambda kv: (-kv[1], kv[0]))
    add_kv_section("IP Scope Breakdown", "IP Scope", "Count", scope_items)

    ack_order = ["Open", "In Progress", "Acknowledged", "Done"]
    ack_items: list[tuple[str, int]] = [(k, ack_counts.get(k, 0)) for k in ack_order if ack_counts.get(k, 0) > 0 or k in ("Open", "Done")]
    for k, v in sorted(ack_counts.items()):
        if k not in ack_order:
            ack_items.append((k, v))
    add_kv_section("Ack Status Breakdown", "Ack Status", "Count", ack_items)

    top_offenders = offender_counts.most_common(10)
    add_kv_section("Top 10 Offender IPs", "IP / Hostname", "Count", top_offenders)

    cols_xml = (
        '<col min="1" max="1" width="34" customWidth="1"/>'
        '<col min="2" max="2" width="24" customWidth="1"/>'
    )
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f"<cols>{cols_xml}</cols>"
        f'<sheetData>{"".join(sheet_rows)}</sheetData>'
        "</worksheet>"
    )


def build_xlsx(
    rows: list[dict[str, Any]],
    visible_columns: list[str] | None = None,
    meta: dict[str, Any] | None = None,
) -> bytes:
    """Build an in-memory multi-sheet .xlsx workbook (Detections + Summary)."""
    selected_cols = _select_columns(visible_columns)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", _build_content_types().encode("utf-8"))
        zf.writestr("_rels/.rels", _build_root_rels().encode("utf-8"))
        zf.writestr("xl/workbook.xml", _build_workbook().encode("utf-8"))
        zf.writestr("xl/_rels/workbook.xml.rels", _build_workbook_rels().encode("utf-8"))
        zf.writestr("xl/styles.xml", _build_styles().encode("utf-8"))
        zf.writestr("xl/worksheets/sheet1.xml", _build_detections_sheet(rows, selected_cols).encode("utf-8"))
        zf.writestr("xl/worksheets/sheet2.xml", _build_summary_sheet(rows, meta).encode("utf-8"))
    return buf.getvalue()
