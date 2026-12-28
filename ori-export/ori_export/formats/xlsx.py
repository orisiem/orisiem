"""XLSX mínimo gerado apenas com zipfile + XML da stdlib."""
from __future__ import annotations

import io
import zipfile
from typing import Any, Dict, List, Sequence, Tuple
from xml.sax.saxutils import escape

from .common import cell_text

MAIN_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
REL_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
PKG_REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships"
CT_NS = "http://schemas.openxmlformats.org/package/2006/content-types"

CONTENT_TYPES = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="{CT_NS}">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
<Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>
<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>
<Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/>
</Types>"""

ROOT_RELS = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="{PKG_REL_NS}">
<Relationship Id="rId1" Type="{REL_NS}/officeDocument" Target="xl/workbook.xml"/>
<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>
<Relationship Id="rId3" Type="{REL_NS}/extended-properties" Target="docProps/app.xml"/>
</Relationships>"""

WORKBOOK_RELS = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="{PKG_REL_NS}">
<Relationship Id="rId1" Type="{REL_NS}/worksheet" Target="worksheets/sheet1.xml"/>
<Relationship Id="rId2" Type="{REL_NS}/worksheet" Target="worksheets/sheet2.xml"/>
<Relationship Id="rId3" Type="{REL_NS}/styles" Target="styles.xml"/>
</Relationships>"""

STYLES = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="{MAIN_NS}">
<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts>
<fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills>
<borders count="1"><border/></borders>
<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>
<cellXfs count="2"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/></cellXfs>
</styleSheet>"""


def _col_letter(index: int) -> str:
    letters = ""
    while index > 0:
        index, rem = divmod(index - 1, 26)
        letters = chr(65 + rem) + letters
    return letters


def _cell_xml(ref: str, value: Any, style: int = 0) -> str:
    if value is None or value == "":
        return f'<c r="{ref}" s="{style}"/>'
    if isinstance(value, bool):
        return f'<c r="{ref}" s="{style}" t="b"><v>{1 if value else 0}</v></c>'
    if isinstance(value, (int, float)):
        return f'<c r="{ref}" s="{style}"><v>{value}</v></c>'
    text = escape(cell_text(value))
    return (f'<c r="{ref}" s="{style}" t="inlineStr">'
            f'<is><t xml:space="preserve">{text}</t></is></c>')


def _sheet_xml(rows: List[List[Tuple[Any, int]]], widths: Sequence[int] = (),
               freeze_header: bool = False, autofilter: str = "") -> str:
    out = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
           f'<worksheet xmlns="{MAIN_NS}" xmlns:r="{REL_NS}">']
    if freeze_header:
        out.append('<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" '
                   'activePane="bottomLeft" state="frozen"/><selection pane="bottomLeft" '
                   'activeCell="A2" sqref="A2"/></sheetView></sheetViews>')
    else:
        out.append('<sheetViews><sheetView workbookViewId="0"/></sheetViews>')
    if widths:
        cols = "".join(f'<col min="{i + 1}" max="{i + 1}" width="{w}" customWidth="1"/>'
                       for i, w in enumerate(widths))
        out.append(f"<cols>{cols}</cols>")
    out.append("<sheetData>")
    for r_index, row in enumerate(rows, start=1):
        cells = "".join(_cell_xml(f"{_col_letter(c_index)}{r_index}", value, style)
                        for c_index, (value, style) in enumerate(row, start=1))
        out.append(f'<row r="{r_index}">{cells}</row>')
    out.append("</sheetData>")
    if autofilter:
        out.append(f'<autoFilter ref="{autofilter}"/>')
    out.append("</worksheet>")
    return "".join(out)


def _workbook_xml() -> str:
    return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<workbook xmlns="{MAIN_NS}" xmlns:r="{REL_NS}"><sheets>'
            '<sheet name="Dados" sheetId="1" r:id="rId1"/>'
            '<sheet name="Proveniencia" sheetId="2" r:id="rId2"/>'
            '</sheets></workbook>')


def _core_xml(title: str, creator: str, created: str) -> str:
    return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<cp:coreProperties '
            'xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/" '
            'xmlns:dcterms="http://purl.org/dc/terms/" '
            'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
            f"<dc:title>{escape(title)}</dc:title>"
            f"<dc:creator>{escape(creator)}</dc:creator>"
            "<cp:keywords>ORI SIEM; export</cp:keywords>"
            f'<dcterms:created xsi:type="dcterms:W3CDTF">{escape(created)}</dcterms:created>'
            "</cp:coreProperties>")


APP_XML = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
           '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">'
           "<Application>ORI SIEM ori_export</Application></Properties>")


def render_xlsx(columns, rows, meta: Dict[str, Any]) -> bytes:
    provenance = meta.get("provenance") or {}
    title = meta.get("title") or "Exportação ORI SIEM"

    data_rows: List[List[Tuple[Any, int]]] = [[(col.label, 1) for col in columns]]
    for row in rows:
        data_rows.append([(row.get(col.name), 0) for col in columns])

    widths = []
    for col in columns:
        longest = len(col.label)
        for row in rows[:500]:
            longest = max(longest, len(cell_text(row.get(col.name))))
        widths.append(max(10, min(60, longest + 2)))

    last_col = _col_letter(len(columns))
    autofilter = f"A1:{last_col}{len(data_rows)}"
    sheet1 = _sheet_xml(data_rows, widths=widths, freeze_header=True, autofilter=autofilter)

    prov_rows: List[List[Tuple[Any, int]]] = [[("Campo", 1), ("Valor", 1)]]
    for key in sorted(provenance):
        value = provenance[key]
        if isinstance(value, (list, dict)):
            value = str(value)
        prov_rows.append([(key, 0), (value, 0)])
    sheet2 = _sheet_xml(prov_rows, widths=[26, 90])

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", CONTENT_TYPES)
        zf.writestr("_rels/.rels", ROOT_RELS)
        zf.writestr("xl/workbook.xml", _workbook_xml())
        zf.writestr("xl/_rels/workbook.xml.rels", WORKBOOK_RELS)
        zf.writestr("xl/worksheets/sheet1.xml", sheet1)
        zf.writestr("xl/worksheets/sheet2.xml", sheet2)
        zf.writestr("xl/styles.xml", STYLES)
        zf.writestr("docProps/core.xml", _core_xml(title, str(provenance.get("actor_id", "ORI")),
                                                   str(provenance.get("generated_at", ""))))
        zf.writestr("docProps/app.xml", APP_XML)
    return buffer.getvalue()