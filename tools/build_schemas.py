"""Write the schema of vigie-assessment-summary/1 from the assessment's.

The summary is the assessment without the per-technique map of each framework,
so its schema is the assessment's without ``frameworks[].techniques``
(``vigie.schemas.summary_schema``). The result is
``src/vigie/schemas/assessment-summary-1.schema.json``.

Usage::

    python tools/build_schemas.py

Run it after changing ``assessment-1.schema.json``: a test fails until the two
agree.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent / "src"
sys.path.insert(0, str(ROOT))

from vigie import schemas  # noqa: E402

OUTPUT = ROOT / "vigie" / "schemas" / schemas.FILES["assessment-summary-1"]


def main() -> int:
    full = json.loads((OUTPUT.parent / schemas.FILES["assessment-1"]).read_text(encoding="utf-8"))
    text = json.dumps(schemas.summary_schema(full), indent=2, ensure_ascii=False) + "\n"
    OUTPUT.write_text(text, encoding="utf-8")
    print(f"Wrote {OUTPUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
