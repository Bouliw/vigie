"""The client report: the deck and the PDF the assessment page builds, checked from Python."""

import base64
import io
import json
import re
import shutil
import struct
import subprocess
import zipfile
import zlib
from pathlib import Path
from xml.etree import ElementTree

import pytest

from vigie.assess import questionnaire as q
from vigie.assess.engine import assess
from vigie.assess.questionnaire import Control, Questionnaire
from vigie.assess.render import render_html, to_dict
from vigie.demo import DEMO_ASSESSMENT

NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="needs Node.js")

ALL_ANNEXES = ["priorities", "chains", "method"]
OBSERVED = {"T1110.001": 3, "AML.T0051.001": 2, "T1129": 1}

# Loads the report module and the page's main script, as the page does, then writes the
# model, the deck and the PDF of the page's own results.
HARNESS = r"""
const fs = require("fs");
const [, , pagePath, outDir, optsPath] = process.argv;
const html = fs.readFileSync(pagePath, "utf8");
const data = html.split('id="vigie-data">')[1].split("</script>")[0];
const report = /<script id="vigie-restitution">\r?\n([\s\S]*?)<\/script>/.exec(html)[1];
const script = /<script id="vigie-page">\r?\n([\s\S]*?)<\/script>/.exec(html)[1];
const opts = JSON.parse(fs.readFileSync(optsPath, "utf8"));
// The page's translation (VigieI18n.t), over the page's own catalog.
const catalog = JSON.parse(html.split('id="vigie-i18n">')[1].split("</script>")[0]);
const lang = opts.lang || catalog.lang || "en";
function T(key, args) {
  args = args || {};
  const own = catalog[lang] || {};
  let value = key in own ? own[key] : (catalog.en || {})[key];
  if (value === undefined) { return key; }
  if (typeof value === "object") {
    const n = Number(args.n || 0);
    const one = lang === "fr" ? n >= 0 && n < 2 : n === 1;
    value = one ? value.one : value.other;
  }
  const fill = (m, k) => (k in args ? String(args[k]) : m);
  return String(value).replace(/\{([a-z_][a-z0-9_]*)\}/g, fill);
}
const window = {};
new Function("window", report)(window);
const R = window.VigieRestitution;
window.__vigieAssessTest = function (api) {
  const state = Object.assign({}, api.state, opts.state || {});
  const result = api.compute(api.DATA.controls, state.profile, state.rule);
  R.inspectTemplate(opts.theme || null).then(info => build(info));
  function build(info) {
  const ctx = {
    result, DATA: api.DATA, state, theme: opts.theme || null, options: opts.options || {},
    templateInfo: info, T
  };
  const model = R.buildModel(ctx);
  // Where each text's lines are drawn, as one box per text.
  const texts = slide => slide.elements.filter(el => el.type === "text");
  const inks = model.slides.map(slide => texts(slide).map(el => {
    const total = el.paras.reduce((h, p, k) => h + (k ? p.space : 0) + p.lines.length * p.lh, 0);
    const free = el.h - total;
    const y = el.anchor === "m" ? el.y + free / 2 : el.anchor === "b" ? el.y + free : el.y;
    let x0 = Infinity, x1 = -Infinity;
    el.paras.forEach(p => p.lines.forEach(line => {
      const w = line.reduce((a, seg) => a + R.widthOf(seg.t, seg.size, seg.bold), 0);
      const x = p.align === "c" ? el.x + (el.w - w) / 2 : p.align === "r" ? el.x + el.w - w : el.x;
      x0 = Math.min(x0, x); x1 = Math.max(x1, x + w);
    }));
    const text = el.paras.map(p => p.lines.map(l => l.map(s => s.t).join("")).join(" ")).join(" ");
    return { box: [x0, y, x1 - x0, total], role: el.role || "", pdfOnly: !!el.pdfOnly, text };
  }));
  const again = R.buildModel(ctx);
  const overflow = [];
  model.slides.forEach((slide, i) => slide.elements.forEach(el => {
    if (el.type !== "text") { return; }
    let height = 0;
    el.paras.forEach((p, k) => {
      height += (k ? p.space : 0) + p.lines.length * p.lh;
      p.lines.forEach(line => {
        const width = line.reduce((w, s) => w + R.widthOf(s.t, s.size, s.bold), 0);
        if (width > el.w + 0.01) { overflow.push([i, "wide", line.map(s => s.t).join("")]); }
      });
    });
    if (height > el.h + 0.01) { overflow.push([i, "tall", height, el.h]); }
  }));
  fs.writeFileSync(outDir + "/model.json", JSON.stringify(model));
  const same = JSON.stringify(model) === JSON.stringify(again);
  fs.writeFileSync(outDir + "/check.json", JSON.stringify({ same, overflow }));
  fs.writeFileSync(outDir + "/inks.json", JSON.stringify({ inks, info }));
  const theme = ctx.theme;
  Promise.all([R.toPptx(model, theme), R.toPdf(model, theme), R.toPptx(model, theme)])
  .then(([pptx, pdf, pptx2]) => {
    fs.writeFileSync(outDir + "/report.pptx", pptx);
    fs.writeFileSync(outDir + "/report.pdf", pdf);
    fs.writeFileSync(outDir + "/again.pptx", pptx2);
  });
  }
};
const document = { getElementById: () => ({ textContent: data }) };
new Function("window", "document", script)(window, document);
"""

# Decodes PNG files with the page's decoder.
PNG_HARNESS = r"""
const fs = require("fs");
const html = fs.readFileSync(process.argv[2], "utf8");
const report = /<script id="vigie-restitution">\r?\n([\s\S]*?)<\/script>/.exec(html)[1];
const window = {};
new Function("window", report)(window);
const decode = window.VigieRestitution.decodePng;
Promise.all(process.argv.slice(3).map(p => decode(new Uint8Array(fs.readFileSync(p))).then(
  img => ({
    width: img.width, height: img.height, rgb: Array.from(img.rgb),
    alpha: img.alpha ? Array.from(img.alpha) : null
  }),
  err => ({ error: err.message }))))
  .then(out => process.stdout.write(JSON.stringify(out)));
"""


class Report:
    def __init__(self, folder: Path):
        self.model = json.loads((folder / "model.json").read_text(encoding="utf-8"))
        self.check = json.loads((folder / "check.json").read_text(encoding="utf-8"))
        self.pptx = (folder / "report.pptx").read_bytes()
        self.pdf = (folder / "report.pdf").read_bytes()
        self.again = (folder / "again.pptx").read_bytes()
        self.inks = json.loads((folder / "inks.json").read_text(encoding="utf-8"))


def _build(
    tmp_path: Path, html: str, options=None, theme=None, state=None, name="out", lang=None
) -> Report:
    folder = tmp_path / name
    folder.mkdir()
    page = folder / "page.html"
    page.write_text(html, encoding="utf-8", newline="\n")
    harness = tmp_path / "harness.js"
    harness.write_text(HARNESS, encoding="utf-8")
    opts = folder / "opts.json"
    opts.write_text(
        json.dumps({"options": options or {}, "theme": theme, "state": state or {}, "lang": lang}),
        "utf-8",
    )
    done = subprocess.run(
        [NODE, str(harness), str(page), str(folder), str(opts)],
        capture_output=True,
        encoding="utf-8",
        check=False,
        timeout=120,
    )
    assert done.returncode == 0, done.stderr
    return Report(folder)


@pytest.fixture(scope="module")
def demo():
    result = assess(q.load(DEMO_ASSESSMENT), observed=OBSERVED)
    return render_html(result), to_dict(result)


# --- Reading the outputs back ---------------------------------------------------------------

CT_NS = "{http://schemas.openxmlformats.org/package/2006/content-types}"
REL_NS = "{http://schemas.openxmlformats.org/package/2006/relationships}"
A_NS = "{http://schemas.openxmlformats.org/drawingml/2006/main}"


def _resolve(base: str, target: str) -> str:
    if target.startswith("/"):
        return target[1:]
    parts = base.split("/")[:-1]
    for segment in target.split("/"):
        if segment == "..":
            parts.pop()
        elif segment not in (".", ""):
            parts.append(segment)
    return "/".join(parts)


def _pptx(data: bytes) -> dict:
    """Check the package and return its slides' XML, in presentation order."""
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        assert z.testzip() is None
        names = z.namelist()
        parts = {name: z.read(name) for name in names}
    assert names[0] == "[Content_Types].xml"
    for name, content in parts.items():
        if name.endswith((".xml", ".rels")):
            ElementTree.fromstring(content)  # well-formed
    types = ElementTree.fromstring(parts["[Content_Types].xml"])
    defaults = {d.get("Extension").lower() for d in types.iter(CT_NS + "Default")}
    overrides = {o.get("PartName").lstrip("/") for o in types.iter(CT_NS + "Override")}
    for name in names:
        if name == "[Content_Types].xml":
            continue
        assert name in overrides or name.rsplit(".", 1)[-1].lower() in defaults, name
    assert overrides <= set(names)
    for name in names:
        if not name.endswith(".rels"):
            continue
        owner = name.replace("_rels/", "").removesuffix(".rels")
        for rel in ElementTree.fromstring(parts[name]).iter(REL_NS + "Relationship"):
            if rel.get("TargetMode") == "External":
                continue
            assert _resolve(owner, rel.get("Target")) in parts, (name, rel.get("Target"))
    presentation = ElementTree.fromstring(parts["ppt/presentation.xml"])
    rels = {
        rel.get("Id"): _resolve("ppt/presentation.xml", rel.get("Target"))
        for rel in ElementTree.fromstring(parts["ppt/_rels/presentation.xml.rels"]).iter(
            REL_NS + "Relationship"
        )
    }
    rid = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id"
    slides = [
        rels[s.get(rid)]
        for s in presentation.iter(
            "{http://schemas.openxmlformats.org/presentationml/2006/main}sldId"
        )
    ]
    assert len(slides) == len([n for n in names if re.fullmatch(r"ppt/slides/slide\d+\.xml", n)])
    return {"parts": parts, "slides": [parts[s].decode("utf-8") for s in slides], "names": names}


def _texts(slide_xml: str) -> list[str]:
    return [t.text or "" for t in ElementTree.fromstring(slide_xml).iter(A_NS + "t")]


def _pdf(data: bytes) -> list[list[str]]:
    """Check the file's structure and return the strings drawn on each page."""
    assert data.startswith(b"%PDF-1.7\n")
    assert data.rstrip().endswith(b"%%EOF")
    start = int(data.rsplit(b"startxref", 1)[1].split()[0])
    assert data[start : start + 4] == b"xref"
    lines = data[start:].split(b"\n")
    first, count = (int(x) for x in lines[1].split())
    offsets = {}
    for index in range(count):
        entry = lines[2 + index] + b"\n"
        assert len(entry) == 20
        offset, _, kind = entry.split()[:3]
        if kind == b"n":
            offsets[first + index] = int(offset)
    for number, offset in offsets.items():
        assert data[offset:].startswith(f"{number} 0 obj".encode()), number
    objects = {n: data[o : data.index(b"endobj", o)] for n, o in offsets.items()}
    pages = [n for n, o in sorted(objects.items()) if b"/Type /Page /" in o]
    kids = re.search(rb"/Kids \[([^\]]*)\] /Count (\d+)", objects[2])
    assert int(kids.group(2)) == len(pages)
    assert [int(k) for k in re.findall(rb"(\d+) 0 R", kids.group(1))] == pages
    out = []
    for page in pages:
        content = objects[int(re.search(rb"/Contents (\d+) 0 R", objects[page]).group(1))]
        length = int(re.search(rb"/Length (\d+)", content).group(1))
        stream = content.split(b"stream\n", 1)[1][:length]
        if b"/FlateDecode" in content.split(b"stream\n", 1)[0]:
            stream = zlib.decompress(stream)
        strings = []
        for raw in re.findall(rb"\(((?:\\.|[^\\)])*)\) Tj", stream):
            text = re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m.group(1), 8)]), raw)
            text = re.sub(rb"\\(.)", rb"\1", text)
            strings.append(text.decode("cp1252"))
        out.append(strings)
    return out


def _sizes(report: Report) -> tuple[list[int], list[float]]:
    pptx = [
        int(sz)
        for slide in _pptx(report.pptx)["slides"]
        for sz in re.findall(r'<a:rPr [^>]*sz="(\d+)"', slide)
    ]
    pdf_sizes = []
    for match in re.finditer(rb"/Contents (\d+) 0 R", report.pdf):
        number = match.group(1).decode()
        start = report.pdf.index(f"\n{number} 0 obj".encode()) + 1
        body = report.pdf[start : report.pdf.index(b"endobj", start)]
        length = int(re.search(rb"/Length (\d+)", body).group(1))
        stream = zlib.decompress(body.split(b"stream\n", 1)[1][:length])
        pdf_sizes += [float(x) for x in re.findall(rb"/F[12] ([\d.]+) Tf", stream)]
    return pptx, pdf_sizes


# --- The report --------------------------------------------------------------------------


def test_the_report_carries_what_python_computes(tmp_path, demo):
    html, py = demo
    report = _build(
        tmp_path, html, {"annexes": ALL_ANNEXES, "client": "Example client", "date": "2026-12-15"}
    )
    assert report.check == {"same": True, "overflow": []}
    assert report.pptx == report.again
    assert [s["kind"] for s in report.model["slides"]] == [
        "main",
        "priorities",
        "chain",
        "chain",
        "method",
    ]
    indexes = [str(f["exposure_index"]) for f in py["frameworks"]]
    priorities = [p["control"] for p in py["priorities"][:5]]
    deck = _pptx(report.pptx)
    main = _texts(deck["slides"][0])
    assert all(index in main for index in indexes)
    assert all(control in main for control in priorities)
    assert any(t.startswith("Example client") for t in main)
    pages = _pdf(report.pdf)
    assert len(pages) == len(deck["slides"]) == 5
    assert all(index in pages[0] for index in indexes)
    assert all(control in pages[0] for control in priorities)
    for framework, page in zip(py["frameworks"], pages[2:4], strict=True):
        steps = [step["technique"] for step in framework["path"]]
        assert all(step in page for step in steps)
    for relieved in py["priorities"][0]["relieved"]:
        assert relieved in pages[1]
    core = deck["parts"]["docProps/core.xml"].decode()
    assert "<dc:creator>Vigie</dc:creator>" in core and "Example client" in core
    app = deck["parts"]["docProps/app.xml"].decode()
    assert "<Application>Vigie</Application>" in app and "<Slides>5</Slides>" in app
    assert b"/Creator (Vigie " in report.pdf and b"/Author" not in report.pdf


@pytest.mark.parametrize(
    ("annexes", "kinds"),
    [
        ([], ["main"]),
        (["method"], ["main", "method"]),
        (["chains"], ["main", "chain", "chain"]),
        (["method", "priorities"], ["main", "priorities", "method"]),
    ],
)
def test_the_annexes_chosen_make_the_slides(tmp_path, demo, annexes, kinds):
    report = _build(tmp_path, demo[0], {"annexes": annexes})
    assert [s["kind"] for s in report.model["slides"]] == kinds
    assert len(_pptx(report.pptx)["slides"]) == len(_pdf(report.pdf)) == len(kinds)


@pytest.mark.parametrize("minimum", [7, 10])
def test_no_text_under_the_theme_minimum(tmp_path, demo, minimum):
    html, py = demo
    report = _build(tmp_path, html, {"annexes": ALL_ANNEXES}, theme={"min_font_pt": minimum})
    assert report.check["overflow"] == []
    pptx, pdf = _sizes(report)
    assert pptx and min(pptx) >= minimum * 100
    assert pdf and min(pdf) >= minimum
    main = _texts(_pptx(report.pptx)["slides"][0])
    assert all(p["control"] in main for p in py["priorities"][:5])
    for slide in report.model["slides"]:
        for el in slide["elements"]:
            right = el.get("x", 0) + el.get("w", 0)
            bottom = el.get("y", 0) + el.get("h", 0)
            assert right <= 960.01 and bottom <= 540.01, el


def _blocked_page() -> tuple[str, dict]:
    generic = q.generic()
    answers = {c.id: 4 for c in generic.controls}
    for control in ("M1032", "M1036", "M1017", "M1051", "M1042", "AML.M0000", "AML.M0039"):
        answers[control] = 1
    result = assess(generic.with_answers(answers))
    return render_html(result), to_dict(result)


def test_a_blocked_path_and_the_text_colors_of_a_charter(tmp_path):
    html, py = _blocked_page()
    assert all(f["blocked_at"] for f in py["frameworks"])
    colors = {"hindered": "#2e8b57", "hindered_text": "#111111", "facilitated_text": "#fefefe"}
    report = _build(tmp_path, html, {"annexes": ["chains"]}, theme={"colors": colors})
    main = report.model["slides"][0]["elements"]
    chevrons = [e for e in main if e["type"] == "chevron"]
    names = [e for e in main if e["type"] == "text" and e["anchor"] == "m"]
    for chevron in chevrons:
        label = next(
            t
            for t in names
            if chevron["x"] <= t["x"] <= chevron["x"] + chevron["w"] and t["y"] == chevron["y"]
        )
        color = label["paras"][0]["lines"][0][0]["color"]
        if chevron["fill"] == "#2e8b57":
            assert color == "#111111"
        elif chevron["fill"] == "#9f1239":
            assert color == "#fefefe"
    assert any(c["fill"] == "#ffffff" and c["stroke"] for c in chevrons)  # beyond the block
    deck = _pptx(report.pptx)
    assert "111111" in deck["slides"][0] and "2E8B57" in deck["slides"][0]
    assert b"0.067 0.067 0.067 rg" in zlib.decompress(
        report.pdf.split(b"stream\n")[1].split(b"\nendstream")[0]
    )
    assert "Path blocked here" in _texts(deck["slides"][1])


def test_text_is_escaped_and_written_as_winansi(tmp_path):
    hostile = '</script><b>"Ctrl" & <MFA></b>'
    controls = [Control("X-1", hostile, mitigations=("M1032", "M1026", "M1018"), maturity=0)]
    controls += [
        Control(f"C{i}", f"Control {i}", mitigations=(m,), maturity=3)
        for i, m in enumerate(("M1036", "M1017"))
    ]
    html = render_html(assess(Questionnaire(controls, title="Audit € 2026")))
    client = "Łódź → 東京 ≥ “Nord” — Société"
    report = _build(
        tmp_path, html, {"annexes": ["priorities"], "client": client, "author": "A <b>"}
    )
    assert report.check["overflow"] == []
    deck = _pptx(report.pptx)
    main = _texts(deck["slides"][0])
    assert any(hostile in t for t in main)
    assert any(t.startswith(client) for t in main)
    assert "&lt;/script&gt;&lt;b&gt;&quot;Ctrl&quot; &amp; &lt;MFA&gt;" in deck["slides"][0]
    assert "A &lt;b&gt;" in deck["parts"]["docProps/core.xml"].decode()
    pages = _pdf(report.pdf)
    assert any(hostile in t for t in pages[0])
    assert any(t.startswith("L\u00f3dz -> ?? >= “Nord” — Société") for t in pages[0])
    assert any("Audit € 2026" in t for t in pages[0])
    assert b"/Author (A <b>)" in report.pdf


# --- PowerPoint templates ------------------------------------------------------------------


def _template_theme(template: bytes, **pptx) -> dict:
    box = {"title_box": [36, 18, 760, 54], "content_box": [36, 84, 888, 430]}
    box.update(pptx)
    return {
        "footer": "Example footer",
        "pptx": {"template": base64.b64encode(template).decode(), **box},
    }


def _inside(model: dict, box: list[float]) -> None:
    x, y, w, h = box
    for slide in model["slides"]:
        for el in slide["elements"]:
            if el.get("pdfOnly") or el.get("role") == "title" or el["type"] == "image":
                continue
            if el["type"] == "line":
                xs, ys = (el["x1"], el["x2"]), (el["y1"], el["y2"])
            else:
                xs, ys = (el["x"], el["x"] + el["w"]), (el["y"], el["y"] + el["h"])
            assert x - 0.01 <= min(xs) and max(xs) <= x + w + 0.01, el
            assert y - 0.01 <= min(ys) and max(ys) <= y + h + 0.01, el


def test_a_template_with_slides_keeps_its_master_and_loses_its_slides(tmp_path, demo):
    html = demo[0]
    first = _build(tmp_path, html, {"annexes": ALL_ANNEXES}, name="plain")
    theme = _template_theme(first.pptx, layout="Title Only")
    report = _build(tmp_path, html, {"annexes": ["method"]}, theme=theme, name="templated")
    assert report.model["template"] is True and report.check["overflow"] == []
    deck = _pptx(report.pptx)
    assert len(deck["slides"]) == 2
    assert [n for n in deck["names"] if n.startswith("ppt/slides/") and n.endswith(".xml")] == [
        "ppt/slides/slide1.xml",
        "ppt/slides/slide2.xml",
    ]
    for slide in deck["slides"]:
        assert '<p:ph type="title"/>' in slide
        assert 'typeface="+mn-lt"' in slide and 'typeface="Arial"' not in slide
        assert "Example footer" not in slide  # the template's master has the frame
    rels = deck["parts"]["ppt/slides/_rels/slide1.xml.rels"].decode()
    assert "slideLayouts/slideLayout1.xml" in rels
    assert "ppt/slideMasters/slideMaster1.xml" in deck["names"]
    _inside(report.model, theme["pptx"]["content_box"])
    pages = _pdf(report.pdf)
    assert len(pages) == 2 and "Example footer" in pages[0] and "2" in pages[1]


REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/"
OLE_FRAME = (
    '<p:graphicFrame><p:nvGraphicFramePr><p:cNvPr id="7" name="Object"/><p:cNvGraphicFramePr/>'
    '<p:nvPr/></p:nvGraphicFramePr><p:xfrm><a:off x="0" y="0"/><a:ext cx="1" cy="1"/>'
    '</p:xfrm><a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/presentationml/'
    '2006/ole"><p:oleObj r:id="rIdOle" progId="Package"><p:embed/></p:oleObj></a:graphicData>'
    "</a:graphic></p:graphicFrame>"
)
LINKED_PICTURE = (
    '<p:pic><p:nvPicPr><p:cNvPr id="8" name="Beacon"/><p:cNvPicPr/><p:nvPr/></p:nvPicPr>'
    '<p:blipFill><a:blip r:link="rIdBeacon"/></p:blipFill><p:spPr/></p:pic>'
)


def _active_template(deck: bytes) -> bytes:
    """One of our decks with what a template may not carry: a picture linked to a share,
    an embedded object, a macro project and a macro-enabled content type."""
    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(deck)) as src, zipfile.ZipFile(out, "w") as dst:
        for item in src.infolist():
            data = src.read(item.filename)
            if item.filename == "ppt/slideMasters/slideMaster1.xml":
                data = data.replace(
                    b"</p:spTree>", (OLE_FRAME + LINKED_PICTURE).encode() + b"</p:spTree>", 1
                )
            if item.filename == "ppt/slideMasters/_rels/slideMaster1.xml.rels":
                data = data.replace(
                    b"</Relationships>",
                    f'<Relationship Id="rIdOle" Type="{REL}oleObject" Target="../embeddings/'
                    'oleObject1.bin"/><Relationship Id="rIdBeacon" Type="{REL}image" '
                    'Target="file://attacker.example/share/x.png" TargetMode="External"/>'
                    "</Relationships>".replace("{REL}", REL).encode(),
                )
            if item.filename == "ppt/_rels/presentation.xml.rels":
                data = data.replace(
                    b"</Relationships>",
                    b'<Relationship Id="rIdVba" Type="http://schemas.microsoft.com/office/2006/'
                    b'relationships/vbaProject" Target="vbaProject.bin"/></Relationships>',
                )
            if item.filename == "[Content_Types].xml":
                data = data.replace(
                    b"presentationml.presentation.main+xml",
                    b"presentationml.presentation.main+xml_",
                ).replace(
                    b"application/vnd.openxmlformats-officedocument.presentationml.presentation."
                    b"main+xml_",
                    b"application/vnd.ms-powerpoint.presentation.macroEnabled.main+xml",
                )
                data = data.replace(
                    b"</Types>",
                    b'<Default Extension="bin" ContentType="application/vnd.openxmlformats-'
                    b'officedocument.oleObject"/></Types>',
                )
            dst.writestr(item.filename, data, zipfile.ZIP_DEFLATED)
        dst.writestr("ppt/embeddings/oleObject1.bin", b"\xd0\xcf\x11\xe0 an OLE object")
        dst.writestr("ppt/vbaProject.bin", b"\xd0\xcf\x11\xe0 a macro project")
    return out.getvalue()


def test_a_template_loses_its_links_objects_and_macros(tmp_path, demo):
    from vigie.packs.theme import ThemeError, check_template

    html = demo[0]
    plain = _build(tmp_path, html, {}, name="seed")
    template = _active_template(plain.pptx)
    with pytest.raises(ThemeError):
        check_template(template)  # a pack with it does not load
    # A theme that did not come through a pack, as a page edited by hand would hold.
    report = _build(tmp_path, html, {}, theme=_template_theme(template, layout="Title Only"))
    assert report.model["template"] is True
    deck = _pptx(report.pptx)  # every relationship left resolves inside the deck
    parts = deck["parts"]
    assert not [n for n in deck["names"] if n.startswith("ppt/embeddings/") or "vbaProject" in n]
    for name, data in parts.items():
        if name.endswith(".rels"):
            assert b"External" not in data and b"oleObject" not in data, name
            assert b"vbaProject" not in data and b"attacker.example" not in data, name
    master = parts["ppt/slideMasters/slideMaster1.xml"].decode()
    assert "rIdOle" not in master and "rIdBeacon" not in master and "p:oleObj" not in master
    assert 'name="Beacon"' in master  # the picture stays, without its link
    types = parts["[Content_Types].xml"].decode()
    assert "macroEnabled" not in types and "presentationml.presentation.main+xml" in types


def _case_variant_template(deck: bytes) -> bytes:
    """One of our decks with a second relationships part of the master, its name differing
    only by case and placed first, that links to a share; and a comment in the master's own."""
    hostile = (
        '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.'
        'openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="'
        f'{REL}image" Target="file://attacker.example/share/x.png" TargetMode="External"/>'
        "</Relationships>"
    )
    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(deck)) as src, zipfile.ZipFile(out, "w") as dst:
        dst.writestr("ppt/SlideMasters/_rels/SLIDEMASTER1.xml.rels", hostile)
        for item in src.infolist():
            data = src.read(item.filename)
            if item.filename == "ppt/slideMasters/_rels/slideMaster1.xml.rels":
                data = data.replace(b"<Relationship ", b"<!--vigie-marker--><Relationship ", 1)
            dst.writestr(item.filename, data, zipfile.ZIP_DEFLATED)
    return out.getvalue()


def test_a_template_part_is_read_once_whatever_the_case_of_its_name(tmp_path, demo):
    """Office reads part names without case: the deck holds one part of each name, the one the
    page read, and every relationships part is written again from what the page read of it."""
    from vigie.packs.theme import ThemeError, check_template

    html = demo[0]
    plain = _build(tmp_path, html, {}, name="seed")
    template = _case_variant_template(plain.pptx)
    with pytest.raises(ThemeError, match="differ only by case"):
        check_template(template)  # a pack with it does not load
    report = _build(tmp_path, html, {}, theme=_template_theme(template, layout="Title Only"))
    assert report.model["template"] is True
    deck = _pptx(report.pptx)
    lower = [name.lower() for name in deck["names"]]
    assert len(lower) == len(set(lower))
    for name, data in deck["parts"].items():
        if name.endswith(".rels"):
            assert b"External" not in data and b"attacker.example" not in data, name
            assert b"vigie-marker" not in data, name


def _python_pptx_templates(folder: Path):
    pptx = pytest.importorskip("pptx")
    from pptx.util import Emu, Pt

    out = {}
    for name, with_slides in (("plain", False), ("slides", True)):
        prs = pptx.Presentation()
        prs.slide_width, prs.slide_height = Emu(12192000), Emu(6858000)
        for layout in prs.slide_layouts:
            for ph in layout.placeholders:
                if ph.placeholder_format.idx == 0:
                    ph.left, ph.top, ph.width, ph.height = Pt(36), Pt(18), Pt(760), Pt(54)
        if with_slides:
            for number in range(3):
                slide = prs.slides.add_slide(prs.slide_layouts[1])
                slide.shapes.title.text = f"Old slide {number}"
                slide.notes_slide.notes_text_frame.text = f"Old notes {number}"
        path = folder / f"{name}.pptx"
        prs.save(path)
        out[name] = path.read_bytes()
    return pptx, out


@pytest.mark.parametrize("kind", ["plain", "slides"])
def test_python_pptx_templates(tmp_path, demo, kind):
    pptx, templates = _python_pptx_templates(tmp_path)
    theme = _template_theme(templates[kind], layout="Title Only")
    report = _build(tmp_path, demo[0], {"annexes": ALL_ANNEXES}, theme=theme)
    deck = _pptx(report.pptx)
    assert not [n for n in deck["names"] if "notesSlide" in n]
    opened = pptx.Presentation(io.BytesIO(report.pptx))
    assert len(opened.slides) == 5
    titles = [s["title"] for s in report.model["slides"]]
    assert [s.shapes.title.text for s in opened.slides] == titles
    assert {s.slide_layout.name for s in opened.slides} == {"Title Only"}
    _inside(report.model, theme["pptx"]["content_box"])


def test_a_template_without_the_named_layout_takes_one_with_a_title(tmp_path, demo):
    pptx, templates = _python_pptx_templates(tmp_path)
    report = _build(tmp_path, demo[0], {}, theme=_template_theme(templates["plain"], layout="Nope"))
    opened = pptx.Presentation(io.BytesIO(report.pptx))
    assert opened.slides[0].slide_layout.name == "Title and Content"
    assert opened.slides[0].shapes.title.text == report.model["slides"][0]["title"]


def test_the_plain_deck_opens_in_python_pptx(tmp_path, demo):
    pptx = pytest.importorskip("pptx")
    report = _build(tmp_path, demo[0], {"annexes": ALL_ANNEXES, "author": "A. Consultant"})
    opened = pptx.Presentation(io.BytesIO(report.pptx))
    assert opened.slide_width == 12192000 and opened.slide_height == 6858000
    assert [s.shapes.title.text for s in opened.slides] == [
        s["title"] for s in report.model["slides"]
    ]
    assert opened.core_properties.author == "A. Consultant"
    assert b"/Author (A. Consultant)" in report.pdf


# --- Logo and PNG decoding ------------------------------------------------------------------


def _png(width, height, color, depth, rows, palette=None, trns=None, interlace=False):
    """A PNG from rows of samples, each row filtered with a different filter type."""
    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[color]

    def pack(samples):
        if depth == 16:
            return b"".join(struct.pack(">H", s) for s in samples)
        if depth == 8:
            return bytes(samples)
        out, bits, acc = bytearray(), 0, 0
        for s in samples:
            acc, bits = (acc << depth) | s, bits + depth
            if bits == 8:
                out.append(acc)
                acc = bits = 0
        if bits:
            out.append(acc << (8 - bits))
        return bytes(out)

    bpp = max(1, channels * depth // 8)

    def filtered(lines):
        out, prev = b"", None
        for y, line in enumerate(lines):
            kind, raw = y % 5, line
            prev = prev or bytes(len(raw))
            row = bytearray()
            for i, v in enumerate(raw):
                a = raw[i - bpp] if i >= bpp else 0
                b = prev[i]
                c = prev[i - bpp] if i >= bpp else 0
                p = a + b - c
                pred = [
                    0,
                    a,
                    b,
                    (a + b) // 2,
                    min((a, b, c), key=lambda x: (abs(p - x), [a, b, c].index(x))),
                ][kind]
                row.append((v - pred) & 255)
            out += bytes([kind]) + bytes(row)
            prev = raw
        return out

    if interlace:
        data = b""
        for x0, y0, dx, dy in (
            (0, 0, 8, 8),
            (4, 0, 8, 8),
            (0, 4, 4, 8),
            (2, 0, 4, 4),
            (0, 2, 2, 4),
            (1, 0, 2, 2),
            (0, 1, 1, 2),
        ):
            sub = [
                pack(
                    [
                        s
                        for x in range(x0, width, dx)
                        for s in rows[y][x * channels : (x + 1) * channels]
                    ]
                )
                for y in range(y0, height, dy)
            ]
            if sub and sub[0]:
                data += filtered(sub)
    else:
        data = filtered([pack(r) for r in rows])

    def chunk(kind, body):
        return (
            struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))
        )

    out = b"\x89PNG\r\n\x1a\n" + chunk(
        b"IHDR", struct.pack(">IIBBBBB", width, height, depth, color, 0, 0, int(interlace))
    )
    if palette:
        out += chunk(b"PLTE", bytes(palette))
    if trns:
        out += chunk(b"tRNS", bytes(trns))
    return out + chunk(b"IDAT", zlib.compress(data)) + chunk(b"IEND", b"")


def test_the_png_decoder(tmp_path, demo):
    w, h = 9, 7
    rgba = [
        [(x * 30 % 256, y * 40 % 256, (x + y) * 15 % 256, (x * y * 20) % 256) for x in range(w)]
        for y in range(h)
    ]
    cases = []
    cases.append(
        (
            _png(w, h, 6, 8, [[c for p in r for c in p] for r in rgba]),
            [p[:3] for r in rgba for p in r],
            [p[3] for r in rgba for p in r],
        )
    )
    cases.append(
        (
            _png(w, h, 2, 8, [[c for p in r for c in p[:3]] for r in rgba]),
            [p[:3] for r in rgba for p in r],
            None,
        )
    )
    cases.append(
        (
            _png(w, h, 6, 8, [[c for p in r for c in p] for r in rgba], interlace=True),
            [p[:3] for r in rgba for p in r],
            [p[3] for r in rgba for p in r],
        )
    )
    rgb16 = [[c * 257 for p in r for c in p[:3]] for r in rgba]
    cases.append((_png(w, h, 2, 16, rgb16), [p[:3] for r in rgba for p in r], None))
    gray = [[(x + y) * 20 % 256 for x in range(w)] for y in range(h)]
    cases.append(
        (
            _png(w, h, 0, 8, gray, trns=[0, 40]),
            [(g, g, g) for r in gray for g in r],
            [0 if g == 40 else 255 for r in gray for g in r],
        )
    )
    cases.append(
        (
            _png(w, h, 4, 8, [[v for g in r for v in (g, 255 - g)] for r in gray]),
            [(g, g, g) for r in gray for g in r],
            [255 - g for r in gray for g in r],
        )
    )
    bits = [[(x + y) % 4 for x in range(w)] for y in range(h)]
    palette = [10, 20, 30, 200, 100, 50, 0, 0, 0, 255, 255, 255]
    cases.append(
        (
            _png(w, h, 3, 2, bits, palette=palette, trns=[255, 128]),
            [tuple(palette[i * 3 : i * 3 + 3]) for r in bits for i in r],
            [{0: 255, 1: 128}.get(i, 255) for r in bits for i in r],
        )
    )
    ones = [[(x * y) % 2 for x in range(w)] for y in range(h)]
    cases.append((_png(w, h, 0, 1, ones), [(v * 255,) * 3 for r in ones for v in r], None))
    paths = []
    for number, (data, _, _) in enumerate(cases):
        path = tmp_path / f"{number}.png"
        path.write_bytes(data)
        paths.append(str(path))
    (tmp_path / "bad.png").write_bytes(b"\x89PNG\r\n\x1a\nnot really")
    page = tmp_path / "page.html"
    page.write_text(demo[0], encoding="utf-8")
    harness = tmp_path / "png.js"
    harness.write_text(PNG_HARNESS, encoding="utf-8")
    out = subprocess.run(
        [NODE, str(harness), str(page), *paths, str(tmp_path / "bad.png")],
        capture_output=True,
        encoding="utf-8",
        check=True,
        timeout=60,
    )
    decoded = json.loads(out.stdout)
    for (_, rgb, alpha), image in zip(cases, decoded, strict=False):
        assert (image["width"], image["height"]) == (w, h)
        assert [tuple(image["rgb"][i : i + 3]) for i in range(0, len(image["rgb"]), 3)] == [
            tuple(p) for p in rgb
        ]
        assert image["alpha"] == alpha
    assert "error" in decoded[-1]


def test_the_logo_goes_into_both_files(tmp_path, demo):
    rows = [[c for x in range(6) for c in (29, 79, 145, 255 if x % 2 else 0)] for _ in range(4)]
    logo = base64.b64encode(_png(6, 4, 6, 8, rows)).decode()
    theme = {"logo": {"png": logo, "box": [840, 24, 84, 36]}}
    report = _build(tmp_path, demo[0], {"annexes": ["method"]}, theme=theme)
    deck = _pptx(report.pptx)
    assert deck["parts"]["ppt/media/logo.png"] == base64.b64decode(logo)
    assert all('r:embed="rId2"' in slide for slide in deck["slides"])
    assert report.pdf.count(b"/Subtype /Image") == 2 and b"/SMask" in report.pdf
    title = next(e for e in report.model["slides"][0]["elements"] if e.get("role") == "title")
    assert title["x"] + title["w"] <= 840


# --- A corporate theme: large fonts, light status colors, a template of its own -------------


def _contrast(a: str, b: str) -> float:
    def lum(color):
        c = [int(color[i : i + 2], 16) / 255 for i in (1, 3, 5)]
        c = [v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4 for v in c]
        return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]

    x, y = lum(a), lum(b)
    return (max(x, y) + 0.05) / (min(x, y) + 0.05)


def _emu_box(x, y, w, h):
    return (
        f'<a:off x="{round(x * 12700)}" y="{round(y * 12700)}"/>'
        f'<a:ext cx="{round(w * 12700)}" cy="{round(h * 12700)}"/>'
    )


PAGE_NUMBER = (
    '<p:sp><p:nvSpPr><p:cNvPr id="9" name="Page"/><p:cNvSpPr txBox="1"/><p:nvPr/></p:nvSpPr>'
    '<p:spPr><a:xfrm>{box}</a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></p:spPr>'
    '<p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:pPr algn="r"/>'
    '<a:fld id="{{B6F15528-21DE-4FAA-801E-634DDDAF4B2B}}" type="slidenum">'
    '<a:rPr lang="en-US" sz="700"/>'
    "<a:t>&lt;#&gt;</a:t></a:fld></a:p></p:txBody></p:sp>"
)


def _corporate_template(deck: bytes, title_width: float) -> bytes:
    """A template made from one of our decks: its own layout name, title geometry and style,
    and a page number written by the master."""
    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(deck)) as src, zipfile.ZipFile(out, "w") as dst:
        for item in src.infolist():
            data = src.read(item.filename)
            if item.filename == "ppt/slideLayouts/slideLayout1.xml":
                data = data.replace(b'name="Title Only"', b'name="Headline only"')
            if item.filename == "ppt/slideMasters/slideMaster1.xml":
                xml = data.decode()
                at = xml.index('name="Title Placeholder 1"')
                head, tail = xml[:at], xml[at:]
                tail = re.sub(
                    r'<a:off x="\d+" y="\d+"/><a:ext cx="\d+" cy="\d+"/>',
                    _emu_box(33.5, 31.9, title_width, 73.8),
                    tail,
                    count=1,
                )
                tail = tail.replace('sz="2000" b="1"', 'sz="2400" b="0"', 1)
                number = PAGE_NUMBER.format(box=_emu_box(834, 518, 93.6, 18.9))
                xml = (head + tail).replace("</p:spTree>", number + "</p:spTree>", 1)
                data = xml.encode()
            dst.writestr(item.filename, data, zipfile.ZIP_DEFLATED)
    return out.getvalue()


CORPORATE_COLORS = {
    "primary": "#451dc7",
    "accent": "#451dc7",
    "ink": "#000000",
    "muted": "#250f6b",
    "line": "#e4e1f2",
    "facilitated": "#ff2a49",
    "unpreventable": "#8f00ff",
    "partial": "#ffca4a",
    "partial_text": "#000000",
    "hindered": "#04f06a",
    "hindered_text": "#000000",
    "unassessed": "#f6f6f6",
    "unassessed_text": "#250f6b",
}


@pytest.mark.parametrize("title_width", [893.1, 330])
def test_a_corporate_theme_fits_without_overlap(tmp_path, demo, title_width):
    html, py = demo
    plain = _build(tmp_path, html, {}, name="seed")
    rows = [[c for x in range(8) for c in (69, 29, 199, 255)] for _ in range(2)]
    theme = {
        "colors": CORPORATE_COLORS,
        "min_font_pt": 10,
        "footer": "Example footer",
        "logo": {
            "png": base64.b64encode(_png(8, 2, 6, 8, rows)).decode(),
            "box": [846, 40, 80, 20],
        },
        "pptx": {
            "template": base64.b64encode(_corporate_template(plain.pptx, title_width)).decode(),
            "layout": "Headline only",
            "title_box": [33.5, 31.9, 893.1, 73.8],
            "content_box": [33.5, 96, 893, 412],
        },
    }
    options = {"annexes": ALL_ANNEXES, "client": "Example client", "date": "2026-12-15"}
    report = _build(tmp_path, html, options, theme=theme, name="corporate")
    assert report.check["overflow"] == []
    info = report.inks["info"]
    assert info["title"]["box"] == [33.5, 31.9, title_width, 73.8] and info["title"]["size"] == 24
    assert info["pageNumber"] == [834, 518, 93.6, 18.9]
    priorities = [p["control"] for p in py["priorities"][:5]]
    deck = _pptx(report.pptx)
    assert all(c in _texts(deck["slides"][0]) for c in priorities)
    assert all(c in _pdf(report.pdf)[0] for c in priorities)
    paper = "#ffffff"
    for number, (slide, inks) in enumerate(
        zip(report.model["slides"], report.inks["inks"], strict=True)
    ):
        logo = next(e for e in slide["elements"] if e["type"] == "image")
        assert not logo.get("pdfOnly")  # the deck draws it too
        boxes = [i for i in inks if i["box"][2] > 0]
        for k, a in enumerate(boxes):
            assert not _overlap(a["box"], [logo["x"], logo["y"], logo["w"], logo["h"]]), a["text"]
            for b in boxes[k + 1 :]:
                assert not _overlap(a["box"], b["box"]), (number, a["text"], b["text"])
        title = next(i for i in inks if i["role"] == "title")
        assert title["box"][1] + title["box"][3] <= 31.9 + 73.8 + 0.01
        top = min(i["box"][1] for i in inks if i["role"] != "title" and not i["pdfOnly"])
        assert top >= title["box"][1] + title["box"][3]  # the subtitle sits under the title
        _inside({"slides": [slide]}, theme["pptx"]["content_box"])
        for el in slide["elements"]:
            if el["type"] == "text" and el["anchor"] == "t" and not el.get("pdfOnly"):
                for para in el["paras"]:
                    for line in para["lines"]:
                        for seg in line:
                            assert _contrast(seg["color"], paper) >= 3, (number, seg)
            statuses = [CORPORATE_COLORS[k] for k in ("partial", "hindered", "unassessed")]
            filled = el["type"] in ("rect", "chevron") and el.get("fill") in statuses
            if filled and _contrast(el["fill"], paper) < 1.3:
                assert el["stroke"], el
        numbers = [e for e in slide["elements"] if e.get("pdfOnly") and e["type"] == "text"]
        assert any(abs(e["x"] + e["w"] - (834 + 93.6)) < 0.01 and e["y"] > 518 for e in numbers)
    assert "ppt/media/vigie-logo.png" in deck["names"]
    assert all('r:embed="rId2"' in s for s in deck["slides"])
    if title_width < 400:
        title = next(i for i in report.inks["inks"][0] if i["role"] == "title")
        assert title["box"][3] > 40  # the title takes two lines


def _overlap(a, b, slack=0.5):
    return (
        a[0] + slack < b[0] + b[2]
        and b[0] + slack < a[0] + a[2]
        and a[1] + slack < b[1] + b[3]
        and b[1] + slack < a[1] + a[3]
    )
