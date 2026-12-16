"""Samples for ``vigie demo`` and ``vigie assess --demo``.

Synthetic AI agent logs, a synthetic Linux auth.log, and the generic maturity
questionnaire answered for a fictitious organization.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).parent
DEMO_LOGS = HERE / "logs"
DEMO_ASSESSMENT = HERE / "assessment.csv"
# The auth.log lines carry no year, like every classic syslog file.
DEMO_YEAR = 2024
SECTORS_DIR = HERE / "sectors"


@dataclass(frozen=True)
class Demo:
    """An example to explore: fictitious logs and a questionnaire answered for them."""

    key: str  # "" for the generic sample, else bank, health or industry
    label: str  # the English name of the example (the app shows its own, translated)
    logs: Path
    assessment: Path
    year: int
    sector: str = ""  # the threat profile of the example (a sector of ATT&CK's groups)
    title: str = "Sample organization (demo)"


DEMOS: dict[str, Demo] = {
    "": Demo("", "Sample logs", DEMO_LOGS, DEMO_ASSESSMENT, DEMO_YEAR),
    "bank": Demo(
        "bank",
        "Example: bank",
        SECTORS_DIR / "bank" / "logs",
        SECTORS_DIR / "bank" / "assessment.csv",
        2026,
        "financial",
        "Fictitious bank (demo)",
    ),
    "health": Demo(
        "health",
        "Example: hospital",
        SECTORS_DIR / "health" / "logs",
        SECTORS_DIR / "health" / "assessment.csv",
        2026,
        "healthcare",
        "Fictitious hospital (demo)",
    ),
    "industry": Demo(
        "industry",
        "Example: industry",
        SECTORS_DIR / "industry" / "logs",
        SECTORS_DIR / "industry" / "assessment.csv",
        2026,
        "industry",
        "Fictitious manufacturer (demo)",
    ),
}


def demo_for(key: str | None) -> Demo:
    """The example named ``key`` ("" or None: the generic sample); KeyError for another."""
    return DEMOS[key or ""]
