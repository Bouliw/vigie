"""The look a pack gives the pages (the brand settings of vigie-pack.json's theme): checked as
data, applied as tokens, never able to inject anything."""

import json
from datetime import datetime

import pytest

from vigie import packs
from vigie.packs import PackError, find_pack, load_pack
from vigie.packs.theme import contrast

SVG = b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 9 9"><rect width="9"/></svg>'
THEME = ("light", "dark", "font", "logo", "logo_dark")


def write_pack(folder, data, files=None):
    """A pack with these brand settings: the name and language in the manifest, the colors,
    font and logos in its theme."""
    folder.mkdir(parents=True, exist_ok=True)
    manifest = {"pack_format": 1, "id": "brand", "name": data.get("name") or "Brand"}
    if "lang" in data:
        manifest["default_locale"] = data["lang"]
    theme = {key: data[key] for key in THEME if key in data}
    if theme:
        manifest["theme"] = theme
    manifest.update({k: v for k, v in data.items() if k not in (*THEME, "name", "lang")})
    (folder / "vigie-pack.json").write_text(json.dumps(manifest), encoding="utf-8")
    for name, content in (files or {}).items():
        (folder / name).write_bytes(content)
    return folder


def test_a_full_pack(tmp_path):
    folder = write_pack(
        tmp_path / "pack",
        {
            "name": "Example Corp",
            "lang": "fr",
            "font": '"Example Sans", Arial, sans-serif',
            "logo": "logo.svg",
            "light": {"accent": "#0b5fff", "paper": "#f6f6f6", "line": "rgba(0, 0, 0, .12)"},
            "dark": {"accent": "#7fb0ff", "paper": "#0b1a33", "ink": "#ffffff"},
        },
        {"logo.svg": SVG},
    )
    pack = load_pack(folder)
    assert pack.name == "Example Corp" and pack.lang == "fr"
    assert pack.theme["page"]["logo"].startswith("data:image/svg+xml;base64,")
    assert pack.theme["page"]["logo_dark"] == ""
    css = pack.css()
    assert ":root {" in css and "--accent: #0b5fff;" in css and '--font: "Example Sans"' in css
    assert ':root[data-theme="dark"]' in css and "prefers-color-scheme: dark" in css
    values = pack.template_values()
    assert values["pack_logo_dark"] == values["pack_logo"]  # one logo serves both themes
    assert pack.warnings == ()


def test_a_folder_with_the_old_pack_json_is_told_how_to_convert_it(tmp_path):
    folder = tmp_path / "p"
    folder.mkdir()
    (folder / "pack.json").write_text('{"name": "X", "light": {"accent": "#0b5fff"}}')
    with pytest.raises(PackError, match=r"holds a pack\.json.*Write a vigie-pack\.json") as caught:
        load_pack(folder)
    assert '"theme": {"light"' in str(caught.value) and "docs/packs.md" in str(caught.value)
    # Beside a vigie-pack.json, it is only a file the manifest does not name.
    write_pack(folder, {"name": "X"})
    assert load_pack(folder).name == "X"


@pytest.mark.parametrize(
    ("data", "message"),
    [
        ({"light": {"accent": "red; } body { display: none"}}, "not a color"),
        ({"light": {"accent": "url(https://example.com/x)"}}, "not a color"),
        ({"light": {"accent": "expression(alert(1))"}}, "not a color"),
        ({"light": {"font": "#000000"}}, "unknown token"),
        ({"dark": ["#000000"]}, "object of colors"),
        ({"font": "Arial; } * { color: red"}, "font"),
        ({"font": "Arial</style><script>"}, "font"),
        ({"lang": "de"}, "neither a language of Vigie"),
        ({"theme": {"script": "x"}}, "unknown entries: script"),
        ({"logo": "../outside.svg"}, "must stay inside the pack"),
        ({"logo": "logo.gif"}, "only SVG"),
        ({"logo": "missing.svg"}, "no such file"),
        ({"name": "x" * 200}, "longer than 80"),
    ],
)
def test_what_a_pack_cannot_do(tmp_path, data, message):
    (tmp_path / "outside.svg").write_bytes(SVG)
    folder = write_pack(tmp_path / "pack", data, {"logo.gif": b"GIF89a"})
    with pytest.raises(PackError, match=message):
        load_pack(folder)


def test_a_logo_too_large_is_refused(tmp_path, monkeypatch):
    from vigie.packs import theme

    monkeypatch.setattr(theme, "MAX_PAGE_LOGO_BYTES", 100)
    folder = write_pack(tmp_path / "pack", {"logo": "logo.svg"}, {"logo.svg": SVG + b" " * 200})
    with pytest.raises(PackError, match="larger than"):
        load_pack(folder)


def test_broken_json_and_missing_files(tmp_path):
    with pytest.raises(PackError, match=r"vigie-pack\.json: no such file"):
        load_pack(tmp_path)
    (tmp_path / "vigie-pack.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(PackError, match="not valid JSON"):
        load_pack(tmp_path)
    (tmp_path / "vigie-pack.json").write_text("[]", encoding="utf-8")
    with pytest.raises(PackError, match="a JSON object"):
        load_pack(tmp_path)


def test_contrast_ratios():
    assert contrast("#000000", "#ffffff") == pytest.approx(21.0)
    assert contrast("#ffffff", "#ffffff") == pytest.approx(1.0)
    # Transparency is mixed over what lies below.
    assert contrast("rgba(0, 0, 0, .62)", "#f6f6f6", "#f6f6f6") == pytest.approx(6.05, abs=0.05)
    assert contrast("hsl(0, 0%, 0%)", "#ffffff") is None


def test_a_pack_hard_to_read_gets_warnings(tmp_path):
    folder = write_pack(
        tmp_path / "pack",
        {"light": {"ink": "#bbbbbb", "accent-on": "#ffffff", "accent": "#7fd6ff"}},
    )
    warnings = load_pack(folder).warnings
    assert any("ink on paper" in w for w in warnings)
    assert any("accent-on on accent" in w for w in warnings)


def test_where_the_pack_comes_from(tmp_path, monkeypatch):
    explicit = write_pack(tmp_path / "explicit", {"name": "explicit"})
    from_env = write_pack(tmp_path / "env", {"name": "env"})
    installed = write_pack(tmp_path / "data" / "pack", {"name": "installed"})
    monkeypatch.setenv("VIGIE_DATA_DIR", str(tmp_path / "data"))
    assert find_pack().name == "installed"
    monkeypatch.setenv("VIGIE_PACK", str(from_env))
    assert find_pack().name == "env"
    assert find_pack(explicit).name == "explicit"
    # A broken pack named on purpose stops Vigie; a broken installed one is skipped.
    monkeypatch.delenv("VIGIE_PACK")
    (installed / "vigie-pack.json").write_text("{", encoding="utf-8")
    assert find_pack() is None
    with pytest.raises(PackError):
        find_pack(installed)


def test_no_pack_anywhere(monkeypatch, tmp_path):
    monkeypatch.setenv("VIGIE_DATA_DIR", str(tmp_path))
    assert find_pack() is None
    assert packs.template_values(None) == packs.NO_PACK_VALUES


def test_the_app_wears_the_pack(tmp_path):
    from vigie.ui.server import App

    folder = write_pack(
        tmp_path / "pack",
        {"name": "Example Corp", "logo": "logo.svg", "light": {"accent": "#0b5fff"}, "lang": "fr"},
        {"logo.svg": SVG},
    )
    app = App(token="t" * 32, reports_dir=tmp_path / "reports", pack=load_pack(folder))
    try:
        page = app.page("en-US,en;q=0.9", with_token=True)
    finally:
        app.close()
    assert "--accent: #0b5fff;" in page
    assert 'class="pack-logo pack-logo-light"' in page and 'alt="Example Corp"' in page
    # The pack's language wins over the browser's until the user picks one.
    assert '<html lang="fr"' in page


def test_the_cli_refuses_a_broken_pack(tmp_path, capsys):
    from vigie.cli import main

    write_pack(tmp_path, {"light": {"accent": "nope"}})
    code = main(["ui", "--no-open", "--pack", str(tmp_path)])
    assert code != 0
    err = capsys.readouterr().err
    assert "pack:" in err and "is not a color" in err


def example_pack(tmp_path):
    folder = write_pack(
        tmp_path / "pack",
        {"name": "Example Corp", "logo": "logo.svg", "light": {"accent": "#0b5fff"}},
        {"logo.svg": SVG},
    )
    return folder


def test_the_report_and_the_assessment_wear_the_pack(tmp_path):
    from vigie.cli import main

    folder = example_pack(tmp_path)
    assert main(["demo", "--no-open", "-o", str(tmp_path / "r"), "--pack", str(folder)]) == 0
    report = (tmp_path / "r" / "report.html").read_text(encoding="utf-8")
    assert "--accent: #0b5fff;" in report and 'alt="Example Corp"' in report
    code = main(["assess", "--demo", "--no-open", "-o", str(tmp_path / "a"), "--pack", str(folder)])
    assert code == 0
    page = (tmp_path / "a" / "assessment.html").read_text(encoding="utf-8")
    assert "--accent: #0b5fff;" in page and 'alt="Example Corp"' in page
    # Without a pack, nothing of it.
    assert main(["demo", "--no-open", "-o", str(tmp_path / "plain")]) == 0
    plain = (tmp_path / "plain" / "report.html").read_text(encoding="utf-8")
    assert "pack-logo-light" in plain  # the stylesheet knows the class…
    assert 'class="pack-logo' not in plain  # …but no logo is shown


def test_the_app_frames_wear_the_pack(tmp_path):
    from vigie.analysis import analyze
    from vigie.demo import DEMO_LOGS, DEMO_YEAR
    from vigie.report.builder import build_report
    from vigie.report.render import render_html
    from vigie.timeutils import UTC

    pack = load_pack(example_pack(tmp_path))
    report = build_report(
        analyze(DEMO_LOGS, year=DEMO_YEAR), generated_at=datetime(2026, 9, 28, tzinfo=UTC)
    )
    assert "--accent: #0b5fff;" in render_html(report, pack=pack)
    assert "--accent: #0b5fff;" not in render_html(report)


@pytest.mark.parametrize(
    "value",
    [
        "rgb(1" + " " * 15 + "2" + " " * 15 + "3" + " " * 15 + "x)",
        "rgb(" + ", ".join(["1" * 80] * 4) + "x)",
        "hsla(" + "1." * 30 + ")",
    ],
)
def test_a_wrong_color_fails_at_once(tmp_path, value):
    import time

    folder = write_pack(tmp_path / "pack", {"light": {"accent": value}})
    started = time.monotonic()
    with pytest.raises(PackError, match="is not a color"):
        load_pack(folder)
    assert time.monotonic() - started < 0.5


@pytest.mark.parametrize(
    "value",
    ["#0b5fff", "#fff", "rgb(11, 95, 255)", "rgba(0, 0, 0, .12)", "rgb(11 95 255 / 50%)",
     "hsl(220deg 100% 52%)", "hsla(220, 100%, 52%, 0.5)"],
)  # fmt: skip
def test_colors_written_the_usual_ways(tmp_path, value):
    folder = write_pack(tmp_path / "pack", {"light": {"accent": value}})
    assert load_pack(folder).theme["page"]["light"]["accent"] == value


def test_a_font_with_an_open_quote_is_refused(tmp_path):
    folder = write_pack(tmp_path / "pack", {"font": '"Example Sans, Arial'})
    with pytest.raises(PackError, match="font"):
        load_pack(folder)
    folder = write_pack(tmp_path / "pack2", {"font": "Arial\n"})
    with pytest.raises(PackError, match="font"):
        load_pack(folder)


def test_a_broken_pack_in_the_data_folder_is_named(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("VIGIE_DATA_DIR", str(tmp_path))
    write_pack(tmp_path / "pack", {"light": {"accent": "nope"}})
    assert find_pack() is None
    assert "not applied" in capsys.readouterr().err


def test_the_pack_language_is_the_default_of_the_commands(tmp_path):
    from vigie.cli import main

    folder = write_pack(tmp_path / "pack", {"lang": "fr"})
    assert main(["demo", "--no-open", "-o", str(tmp_path / "fr"), "--pack", str(folder)]) == 0
    assert '<html lang="fr"' in (tmp_path / "fr" / "report.html").read_text(encoding="utf-8")
    args = ["demo", "--no-open", "-o", str(tmp_path / "en"), "--pack", str(folder)]
    assert main([*args, "--lang", "en"]) == 0
    assert '<html lang="en"' in (tmp_path / "en" / "report.html").read_text(encoding="utf-8")


def test_a_wrong_pack_stops_the_command_before_the_analysis(tmp_path, capsys):
    from vigie.cli import main

    write_pack(tmp_path, {"light": {"accent": "nope"}})
    logs = tmp_path / "logs"
    logs.mkdir()
    args = ["analyze", str(logs), "-o", str(tmp_path / "out"), "--pack", str(tmp_path)]
    assert main(args) != 0
    assert "pack:" in capsys.readouterr().err
    # Without an HTML page to dress, the pack is not read.
    assert main([*args, "--format", "json"]) == 0
