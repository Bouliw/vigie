"""The same logs give the same report, byte for byte, whatever the hash seed of the run.

Python orders a set of strings by their hashes, which change from one process to the
next: anything a report writes in the order of a set changes between two runs on the
same logs. The timestamp of the run is the one part of a report that may differ.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path

from vigie.i18n.sources import french_for, index

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
SRC = Path(__file__).resolve().parents[2] / "src"


def test_french_texts_keep_the_order_of_their_entry():
    """Asked for some fields of a reference, ``french_for`` gives them in the order of the
    entry, not in the order of the set that names them."""
    ref, entry = next((ref, entry) for ref, entry in index().items() if len(entry) >= 2)
    fields = list(entry)
    picked = french_for({ref: set(reversed(fields))})
    assert list(picked[ref]) == fields
    assert french_for({ref: None})[ref] == dict(entry)


def _report(logs: Path, out: Path, seed: str) -> dict[str, str]:
    env = {**os.environ, "PYTHONHASHSEED": seed, "PYTHONPATH": str(SRC)}
    command = [sys.executable, "-m", "vigie", "analyze", str(logs), "-o", str(out)]
    subprocess.run(
        [*command, "--plain", "--year", "2024", "--format", "html,md,json"],
        check=True,
        env=env,
        capture_output=True,
        timeout=300,
    )
    # Only when the report was written may differ: "Generated on ..." in the pages,
    # "generated_at" in the JSON. That time is masked, and nothing else.
    when = json.loads((out / "report.json").read_text(encoding="utf-8"))["generated_at"]
    shown = datetime.fromisoformat(when.replace("Z", "+00:00")).strftime("%Y-%m-%d %H:%M:%SZ")
    texts = {}
    for name in ("report.html", "report.md", "report.json"):
        text = (out / name).read_text(encoding="utf-8")
        masked = text.replace(when, "<generated>").replace(shown, "<generated>")
        assert masked != text, f"no time of the run found in {name}"
        texts[name] = masked
    return texts


def test_two_runs_with_other_hash_seeds_write_the_same_reports(tmp_path):
    """Windows events use French texts of several fields of the same technique: the case
    that once changed order from one run to the next."""
    logs = tmp_path / "logs"
    shutil.copytree(FIXTURES / "winjson", logs, ignore=shutil.ignore_patterns("LICENSE*"))
    first = _report(logs, tmp_path / "a", "1")
    for seed in ("2", "3"):
        again = _report(logs, tmp_path / seed, seed)
        for name, text in first.items():
            assert again[name] == text, f"{name} changed with PYTHONHASHSEED={seed}"
    assert 'id="vigie-sources">{"' in first["report.html"]
