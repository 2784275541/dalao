"""把项目文档的 Markdown 转成 .docx。

不依赖 python-docx：.docx 就是一个 ZIP 里放几份 OOXML，
用标准库 zipfile + 手写 WordprocessingML 即可。

支持的 Markdown 子集（正好是本项目文档用到的）：
    # / ## / ### / ####   标题（映射到 Heading1-4，Word 导航窗格可见）
    - / *                 无序列表
    1.                    有序列表（编号保留为文本）
    | a | b |             表格（第一行 + 分隔行 = 表头）
    ```                    代码块（等宽 + 浅灰底）
    >                     引用
    **粗体**  `行内代码`
    ---                   分隔线（忽略）

用法：
    python scripts/build_docx.py docs/项目全景说明.md
"""

from __future__ import annotations

import re
import sys
import zipfile
from pathlib import Path
from xml.sax.saxutils import escape

W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"

TOKEN_RE = re.compile(r"(\*\*.+?\*\*|`[^`]+`)")
NUM_RE = re.compile(r"^(\d+)\.\s+(.*)$")
SEP_RE = re.compile(r"^\|?[\s:\-|]+\|?$")


# --------------------------------------------------------------------------
# 解析
# --------------------------------------------------------------------------

def parse_table(rows: list[str]) -> dict:
    cells = [[c.strip() for c in row.strip().strip("|").split("|")] for row in rows]
    header: list[str] | None = None
    body = cells
    if len(cells) >= 2 and all(
        SEP_RE.match(cell) and "-" in cell for cell in cells[1] if cell
    ):
        header = cells[0]
        body = cells[2:]
    cols = max((len(row) for row in cells), default=1)
    return {"type": "table", "header": header, "rows": body, "cols": cols}


def parse_blocks(markdown: str) -> list[dict]:
    lines = markdown.splitlines()
    blocks: list[dict] = []
    index = 0
    while index < len(lines):
        raw = lines[index]
        line = raw.strip()

        if not line:
            index += 1
            continue

        if line.startswith("```"):
            index += 1
            buffer: list[str] = []
            while index < len(lines) and not lines[index].strip().startswith("```"):
                buffer.append(lines[index])
                index += 1
            index += 1
            blocks.append({"type": "code", "lines": buffer})
            continue

        if line.startswith("|"):
            table_rows: list[str] = []
            while index < len(lines) and lines[index].strip().startswith("|"):
                table_rows.append(lines[index].strip())
                index += 1
            blocks.append(parse_table(table_rows))
            continue

        if line.startswith("#"):
            level = len(line) - len(line.lstrip("#"))
            blocks.append(
                {"type": "h", "level": min(level, 4), "text": line.lstrip("#").strip()}
            )
            index += 1
            continue

        if line.startswith(">"):
            blocks.append({"type": "quote", "text": line.lstrip(">").strip()})
            index += 1
            continue

        if line.startswith(("- ", "* ")):
            blocks.append({"type": "bullet", "text": line[2:].strip()})
            index += 1
            continue

        match = NUM_RE.match(line)
        if match:
            blocks.append({"type": "num", "text": f"{match.group(1)}. {match.group(2)}"})
            index += 1
            continue

        if set(line) <= {"-", "*", "_"} and len(line) >= 3:
            index += 1
            continue

        blocks.append({"type": "p", "text": line})
        index += 1

    return blocks


# --------------------------------------------------------------------------
# 生成 XML
# --------------------------------------------------------------------------

def run(text: str, *, bold: bool = False, code: bool = False) -> str:
    props = ""
    if bold:
        props += "<w:b/>"
    if code:
        props += (
            '<w:rFonts w:ascii="Consolas" w:hAnsi="Consolas" w:eastAsia="Consolas"/>'
            '<w:color w:val="A31515"/>'
            "<w:sz w:val=\"19\"/>"
        )
    rpr = f"<w:rPr>{props}</w:rPr>" if props else ""
    return f'<w:r>{rpr}<w:t xml:space="preserve">{escape(text)}</w:t></w:r>'


def inline(text: str, *, bold_all: bool = False) -> str:
    parts: list[str] = []
    for token in TOKEN_RE.split(text):
        if not token:
            continue
        if token.startswith("**") and token.endswith("**") and len(token) > 4:
            parts.append(run(token[2:-2], bold=True))
        elif token.startswith("`") and token.endswith("`") and len(token) > 2:
            parts.append(run(token[1:-1], code=True, bold=bold_all))
        else:
            parts.append(run(token, bold=bold_all))
    return "".join(parts) or run("")


def para(inner: str, style: str | None = None, ppr: str = "") -> str:
    style_xml = f'<w:pStyle w:val="{style}"/>' if style else ""
    head = f"<w:pPr>{style_xml}{ppr}</w:pPr>" if (style or ppr) else ""
    return f"<w:p>{head}{inner}</w:p>"


def code_block(lines: list[str]) -> str:
    runs: list[str] = []
    for position, line in enumerate(lines):
        runs.append(f'<w:r><w:t xml:space="preserve">{escape(line)}</w:t></w:r>')
        if position < len(lines) - 1:
            runs.append("<w:r><w:br/></w:r>")
    return para("".join(runs) or run(""), style="Code")


def table(block: dict) -> str:
    cols = block["cols"]
    borders = (
        "<w:tblBorders>"
        + "".join(
            f'<w:{side} w:val="single" w:sz="4" w:space="0" w:color="BFBFBF"/>'
            for side in ("top", "left", "bottom", "right", "insideH", "insideV")
        )
        + "</w:tblBorders>"
    )
    props = (
        "<w:tblPr>"
        '<w:tblW w:w="5000" w:type="pct"/>'
        '<w:tblLayout w:type="fixed"/>'
        f"{borders}"
        "</w:tblPr>"
    )
    grid = "<w:tblGrid>" + "".join('<w:gridCol w:w="1200"/>' for _ in range(cols)) + "</w:tblGrid>"

    # 列宽：两列表给右列更多空间（速查表里是命令，容易折行）；多列表压缩首列
    if cols <= 1:
        widths = [5000]
    elif cols == 2:
        widths = [2000, 3000]
    else:
        tail = 4300 // (cols - 1)
        widths = [700] + [tail] * (cols - 1)

    def row(cells: list[str], *, header: bool) -> str:
        chunks: list[str] = []
        for index in range(cols):
            text = cells[index] if index < len(cells) else ""
            shade = '<w:shd w:val="clear" w:color="auto" w:fill="DCE6F1"/>' if header else ""
            width = f'<w:tcW w:w="{widths[index]}" w:type="pct"/>'
            body = f"<w:p><w:pPr><w:spacing w:before=\"20\" w:after=\"20\"/></w:pPr>{inline(text, bold_all=header)}</w:p>"
            chunks.append(f"<w:tc><w:tcPr>{width}{shade}</w:tcPr>{body}</w:tc>")
        trpr = "<w:trPr><w:cantSplit/>" + ("<w:tblHeader/>" if header else "") + "</w:trPr>"
        return f"<w:tr>{trpr}{''.join(chunks)}</w:tr>"

    body = ""
    if block["header"]:
        body += row(block["header"], header=True)
    for cells in block["rows"]:
        body += row(cells, header=False)
    return f"<w:tbl>{props}{grid}{body}</w:tbl><w:p/>"


HEADING_STYLES = {1: "Heading1", 2: "Heading2", 3: "Heading3", 4: "Heading4"}


def blocks_to_body(blocks: list[dict]) -> str:
    xml: list[str] = []
    for block in blocks:
        kind = block["type"]
        if kind == "h":
            xml.append(para(inline(block["text"]), style=HEADING_STYLES[block["level"]]))
        elif kind == "p":
            xml.append(para(inline(block["text"])))
        elif kind == "quote":
            xml.append(para(inline(block["text"]), style="Quote"))
        elif kind == "bullet":
            xml.append(
                para(
                    run("• ") + inline(block["text"]),
                    ppr='<w:ind w:left="420" w:hanging="210"/>',
                )
            )
        elif kind == "num":
            xml.append(para(inline(block["text"]), ppr='<w:ind w:left="420"/>'))
        elif kind == "code":
            xml.append(code_block(block["lines"]))
        elif kind == "table":
            xml.append(table(block))
    return "".join(xml)


# --------------------------------------------------------------------------
# 打包
# --------------------------------------------------------------------------

CONTENT_TYPES = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>
<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>
</Types>"""

ROOT_RELS = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>
</Relationships>"""

DOC_RELS = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
</Relationships>"""

STYLES = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="{W_NS}">
<w:docDefaults>
<w:rPrDefault><w:rPr>
<w:rFonts w:ascii="Calibri" w:eastAsia="微软雅黑" w:hAnsi="Calibri" w:cs="Calibri"/>
<w:sz w:val="22"/><w:szCs w:val="22"/>
</w:rPr></w:rPrDefault>
<w:pPrDefault><w:pPr><w:spacing w:after="120" w:line="320" w:lineRule="auto"/></w:pPr></w:pPrDefault>
</w:docDefaults>
<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/><w:qFormat/></w:style>
<w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/>
<w:pPr><w:keepNext/><w:spacing w:before="360" w:after="180"/><w:outlineLvl w:val="0"/></w:pPr>
<w:rPr><w:b/><w:sz w:val="36"/><w:szCs w:val="36"/><w:color w:val="1F3864"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/>
<w:pPr><w:keepNext/><w:spacing w:before="320" w:after="140"/><w:outlineLvl w:val="1"/></w:pPr>
<w:rPr><w:b/><w:sz w:val="28"/><w:szCs w:val="28"/><w:color w:val="2E74B5"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Heading3"><w:name w:val="heading 3"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/>
<w:pPr><w:keepNext/><w:spacing w:before="240" w:after="120"/><w:outlineLvl w:val="2"/></w:pPr>
<w:rPr><w:b/><w:sz w:val="24"/><w:szCs w:val="24"/><w:color w:val="1F3864"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Heading4"><w:name w:val="heading 4"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/>
<w:pPr><w:keepNext/><w:spacing w:before="200" w:after="100"/><w:outlineLvl w:val="3"/></w:pPr>
<w:rPr><w:b/><w:i/><w:sz w:val="22"/><w:color w:val="404040"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Code"><w:name w:val="Code"/><w:basedOn w:val="Normal"/>
<w:pPr><w:shd w:val="clear" w:color="auto" w:fill="F4F4F4"/><w:spacing w:before="80" w:after="80" w:line="260" w:lineRule="auto"/>
<w:ind w:left="200" w:right="200"/></w:pPr>
<w:rPr><w:rFonts w:ascii="Consolas" w:hAnsi="Consolas" w:eastAsia="Consolas"/><w:sz w:val="18"/><w:color w:val="333333"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Quote"><w:name w:val="Quote"/><w:basedOn w:val="Normal"/>
<w:pPr><w:ind w:left="420"/><w:spacing w:before="100" w:after="100"/></w:pPr>
<w:rPr><w:i/><w:color w:val="595959"/></w:rPr></w:style>
</w:styles>"""

DOC_HEAD = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    f'<w:document xmlns:w="{W_NS}"><w:body>'
)
DOC_TAIL = (
    '<w:sectPr><w:pgSz w:w="11906" w:h="16838"/>'
    '<w:pgMar w:top="1134" w:right="1134" w:bottom="1134" w:left="1134" '
    'w:header="851" w:footer="992" w:gutter="0"/></w:sectPr>'
    "</w:body></w:document>"
)


def core_xml(title: str) -> str:
    return f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
 xmlns:dc="http://purl.org/dc/elements/1.1/">
<dc:title>{escape(title)}</dc:title>
<dc:creator>大佬</dc:creator>
<cp:lastModifiedBy>大佬</cp:lastModifiedBy>
</cp:coreProperties>"""


def build(markdown_path: Path, output_path: Path | None = None) -> Path:
    markdown = markdown_path.read_text(encoding="utf-8")
    blocks = parse_blocks(markdown)
    output = output_path or markdown_path.with_suffix(".docx")

    title = next((b["text"] for b in blocks if b["type"] == "h"), markdown_path.stem)
    document = DOC_HEAD + blocks_to_body(blocks) + DOC_TAIL

    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", CONTENT_TYPES)
        archive.writestr("_rels/.rels", ROOT_RELS)
        archive.writestr("word/document.xml", document)
        archive.writestr("word/styles.xml", STYLES)
        archive.writestr("word/_rels/document.xml.rels", DOC_RELS)
        archive.writestr("docProps/core.xml", core_xml(title))

    return output


def main(argv: list[str]) -> int:
    if not argv:
        print("用法: python scripts/build_docx.py <markdown> [-o <out.docx>]")
        return 2

    output: Path | None = None
    sources: list[Path] = []
    index = 0
    while index < len(argv):
        item = argv[index]
        if item in ("-o", "--out") and index + 1 < len(argv):
            output = Path(argv[index + 1])
            index += 2
            continue
        sources.append(Path(item))
        index += 1

    for source in sources:
        target = build(source, output if len(sources) == 1 else None)
        size = target.stat().st_size
        print(f"[OK] {source} -> {target}  ({size} 字节)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
