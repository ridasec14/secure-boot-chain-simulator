"""Builds docs/PROJECT_REPORT.docx and .pdf from REPORT.md + COAL_ANALYSIS.md + SECURITY_ANALYSIS.md.
Needs pandoc (and LibreOffice for the PDF):  python tools/build_report.py"""
import os
import shutil
import subprocess
import sys

DOCS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "docs")


def polish(path):
    """Full-width bordered tables with a dark header row, Calibri text, narrow margins."""
    from docx import Document
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Cm, Pt, RGBColor

    doc = Document(path)
    for sec in doc.sections:
        sec.left_margin = sec.right_margin = Cm(2.0)
        sec.top_margin = sec.bottom_margin = Cm(2.0)
    normal = doc.styles["Normal"]
    normal.font.name, normal.font.size = "Calibri", Pt(10.5)
    sizes = {"Body Text": 10.5, "First Paragraph": 10.5, "Compact": 10.5, "Title": 24, "Subtitle": 14,
             "Heading 1": 18, "Heading 2": 14, "Heading 3": 12}
    for st in doc.styles:                      # match by the style's own name (pandoc names differ in case)
        size = sizes.get(st.name)
        if size is None or not hasattr(st, "font"):
            continue
        st.font.name, st.font.size = "Calibri", Pt(size)
        if st.name in ("Title", "Subtitle", "Heading 1", "Heading 2", "Heading 3"):
            st.font.color.rgb = RGBColor(0x14, 0x30, 0x4F)
    for table in doc.tables:
        tbl = table._tbl
        pr = tbl.tblPr
        for tag in ("w:tblW", "w:tblBorders", "w:tblLayout"):
            for el in pr.findall(qn(tag)):
                pr.remove(el)
        w = OxmlElement("w:tblW")
        w.set(qn("w:w"), "5000")
        w.set(qn("w:type"), "pct")
        pr.append(w)
        borders = OxmlElement("w:tblBorders")
        for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
            el = OxmlElement("w:" + edge)
            el.set(qn("w:val"), "single")
            el.set(qn("w:sz"), "4")
            el.set(qn("w:color"), "B8C2D0")
            borders.append(el)
        pr.append(borders)
        for ri, row in enumerate(table.rows):
            for cell in row.cells:
                for para in cell.paragraphs:
                    for run in para.runs:
                        run.font.size = Pt(9.5)
                        if ri == 0:
                            run.font.bold = True
                            run.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)
                if ri == 0:
                    shd = OxmlElement("w:shd")
                    shd.set(qn("w:val"), "clear")
                    shd.set(qn("w:fill"), "14304F")
                    cell._tc.get_or_add_tcPr().append(shd)
                elif ri % 2 == 0:
                    shd = OxmlElement("w:shd")
                    shd.set(qn("w:val"), "clear")
                    shd.set(qn("w:fill"), "F3F6FA")
                    cell._tc.get_or_add_tcPr().append(shd)
    doc.save(path)


def main():
    if not shutil.which("pandoc"):
        print("pandoc is not installed; the Markdown files in docs/ are the report.")
        return 1
    parts = [open(os.path.join(DOCS, n), encoding="utf-8").read() for n in ("REPORT.md", "COAL_ANALYSIS.md", "SECURITY_ANALYSIS.md")]
    merged = os.path.join(DOCS, "_merged.md")
    with open(merged, "w", encoding="utf-8") as fh:
        fh.write("\n\n".join(parts))
    out = os.path.join(DOCS, "PROJECT_REPORT.docx")
    subprocess.run(["pandoc", "_merged.md", "-o", "PROJECT_REPORT.docx", "--toc", "--toc-depth=2", "--resource-path=."], cwd=DOCS, check=True)
    os.remove(merged)
    try:
        polish(out)
    except ImportError:
        print("python-docx not installed: the document keeps pandoc's default table style")
    print("written", out)
    office = shutil.which("soffice") or shutil.which("libreoffice")
    if office:
        subprocess.run([office, "--headless", "--convert-to", "pdf", "--outdir", DOCS, out], check=True, capture_output=True)
        print("written", os.path.join(DOCS, "PROJECT_REPORT.pdf"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
