"""Citations of security framework controls, and the ATT&CK techniques they relate to.

A maturity questionnaire often says which control of a known framework a
question checks: "NIST SP 800-53 AC-2", "SP 800-53 Rev. 5 AC-2(1)", "CRI Profile
PR.AA-01.01", "CIS Safeguard 5.1", "CCM IAM-02". The Center for Threat-Informed
Defense (CTID) publishes official mappings of these frameworks to MITRE ATT&CK
in its Mappings Explorer; Vigie ships an extract of them, brought to the ATT&CK
release Vigie bundles (``data/ctid_mappings.json``, built by
``tools/build_ctid_mappings.py``, described in ``data/README-ctid.md``).

This module finds such citations in free text and gives the techniques the
CTID mappings relate to the cited control:

>>> refs = find_references("Accounts are reviewed (NIST SP 800-53 rev 5 AC-2(1)).")
>>> refs[0].framework, refs[0].control_id
('nist_800_53', 'AC-2(1)')
>>> sorted({t.technique_id for t in techniques_for(refs[0])})[:2]
['T1003', 'T1003.001']

Frameworks, by key (the project ids of Mappings Explorer):

* ``nist_800_53``: NIST SP 800-53 rev 5 (``AC-2``, enhancements ``AC-2(1)``);
* ``cri_profile``: the CRI Profile v2 (``PR.AA-01.01``), also cited as the FS
  Profile, its former name;
* ``cis``: the CIS Critical Security Controls v8 (safeguards ``5.1``, controls ``5``);
* ``csa_ccm``: the CSA Cloud Controls Matrix v4 (``IAM-02``).

Detection is careful about false positives: an id that could mean something
else ("AC-2", "IAM-02", "5.1") counts only when the text also names its
framework ("NIST", "800-53", "CCM", "CIS"...), or when the caller says the text
comes from a column dedicated to that framework (``assume_framework``). Only a
CRI diagnostic statement written in full ("PR.AA-01.01") is recognized alone.

Everything is offline and uses the standard library only.
"""

from __future__ import annotations

import bisect
import copy
import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Any

__all__ = [
    "CtidMappings",
    "MappedTechnique",
    "Reference",
    "Resolution",
    "data_info",
    "default_mappings",
    "find_references",
    "framework_key",
    "resolve",
    "techniques_for",
]

DATA_FILE = "ctid_mappings.json"
FRAMEWORK_KEYS = ("nist_800_53", "cri_profile", "cis", "csa_ccm")


@dataclass(frozen=True)
class Reference:
    """A framework control cited in a text."""

    framework: str  # one of FRAMEWORK_KEYS
    control_id: str  # normalized: "AC-2", "AC-2(1)", "PR.AA-01.01", "5.1", "5", "IAM-02"
    text: str  # the part of the text that cites it: "SP 800-53 Rev. 5 AC-2 (1)" gives "AC-2 (1)"
    start: int = 0  # position of ``text`` in the text searched
    end: int = 0
    # The framework release the text names, normalized ("rev4", "v8.1", "v3.0.1"), or
    # "fs-profile" for the FS Profile (the CRI Profile before v2); "" when none is named.
    cited_version: str = ""


@dataclass(frozen=True)
class MappedTechnique:
    """An ATT&CK technique a CTID mapping relates to a framework control."""

    technique_id: str  # in the ATT&CK release bundled with Vigie; sub-techniques kept as such
    mapping_type: str  # "mitigates"
    framework: str
    control_id: str  # the control whose mapping lists the technique ("AC-2" for "AC-2(1)")
    control_name: str
    source: str  # "CTID Mappings Explorer, NIST SP 800-53 rev 5 → ATT&CK v16.1, upgraded to 19.2"
    upgraded_from: tuple[str, ...] = ()  # revoked ids of the source the technique replaces
    note: str = ""  # how the cited control led to this one, when it is not the control itself


@dataclass(frozen=True)
class Resolution:
    """What the CTID mappings say about a cited control.

    ``status`` is one of:

    * ``mapped``: the control is mapped, ``techniques`` are its own;
    * ``base_control``: a NIST enhancement CTID does not map; its base control is used;
    * ``aggregated``: a CIS control or a CRI subcategory, whose safeguards or
      diagnostic statements are mapped one by one; ``techniques`` gathers theirs;
    * ``non_mappable``: CTID reviewed the control and found it out of the scope
      of ATT&CK (governance, inventory, training...); no technique;
    * ``not_mapped``: the mapping does not cover the control; no technique;
    * ``unsupported_version``: the text cites a release whose numbering differs
      from the mapped one (CIS Controls v7, CCM v3); no technique.
    """

    reference: Reference
    status: str
    control_id: str = ""  # the control looked up, "" when none
    control_name: str = ""
    note: str = ""
    techniques: tuple[MappedTechnique, ...] = field(default=())


# --- Detection ------------------------------------------------------------------------

DASH = r"[-\u2010\u2011\u2012\u2013\u2014]"  # hyphen, non-breaking hyphen, dashes
END = r"(?![^\W_]|\.\d)"  # not followed by a letter, a digit or ".<digit>"
MAX_TEXT = 8_000  # characters of a control's text read for references
MAX_REFERENCES = 100  # framework controls kept per control

NIST_FAMILIES = "AC|AT|AU|CA|CM|CP|IA|IR|MA|MP|PE|PL|PM|PS|PT|RA|SA|SC|SI|SR"
NIST_CONTEXT = re.compile(
    rf"\bNIST\b|(?<![\d.])800\s?{DASH}\s?53(?!\d)|\bSP\s?800\s53(?!\d)", re.IGNORECASE
)
NIST_VERSION = re.compile(
    rf"\b(?:rev(?:ision)?|r[ée]v(?:ision)?)\.?\s?([45])\b|800\s?{DASH}\s?53\s?r([45])\b",
    re.IGNORECASE,
)

# NIST CSF 2.0 categories, and the CRI Profile's Extend function.
CRI_CATEGORIES = frozenset(
    f"{function}.{category}"
    for function, categories in (
        ("GV", ("OC", "RM", "RR", "PO", "OV", "SC")),
        ("ID", ("AM", "RA", "IM")),
        ("PR", ("AA", "AT", "DS", "PS", "IR")),
        ("DE", ("CM", "AE")),
        ("RS", ("MA", "AN", "CO", "MI")),
        ("RC", ("RP", "CO")),
        ("EX", ("DD", "CN", "MM", "TR")),
    )
    for category in categories
)
FS_PROFILE = (
    r"\bFS[\s-]?Profile\b|\bFinancial\s+Services?\s+Sector\s+Cyber\s?security\s+Profile\b"
    r"|\bFSSCC\b|\bProfil\s+FS\b"
)
CRI_CONTEXT = re.compile(
    rf"\bCRI\b|(?i:\bCyber\s+Risk\s+Institute\b|\bProfil\s+CRI\b|{FS_PROFILE})"
)
CRI_LEGACY = re.compile(rf"(?i:{FS_PROFILE}|\b(?:CRI\s+Profile|Profil\s+CRI)\s+v?(1(?:\.\d+)*)\b)")
CRI_VERSION = re.compile(r"(?i:\b(?:CRI\s+Profile|Profil\s+CRI)\s+v?(\d+(?:\.\d+)*)\b)")

CIS_WORDS = (
    r"Critical\s+Security\s+Controls?|Controls?|Contr[ôo]les?|Safeguards?|Sub-?controls?"
    r"|Mesures?(?:\s+de\s+(?:protection|s[ée]curit[ée]))?"
    r"|v\d{1,2}(?:\.\d{1,2}){0,2}|version\s+\d{1,2}(?:\.\d{1,2}){0,2}|n[°o]\.?|®"
)
CIS_NUMBER = rf"(?P<number>\d{{1,2}}(?:\.\d{{1,2}})?){END}"
CIS_LEAD = re.compile(
    rf"\b(?:CIS|CSC)\b(?:[\s:,\u2010-]*(?i:{CIS_WORDS}))*[\s:#,\u2010-]*{CIS_NUMBER}"
    # not a count: "the CIS 18 Controls"
    r"(?!\s+(?i:critical|controls?|contr[ôo]les?|safeguards?|mesures?)\b)"
)
# "Safeguard 5.1", "Sub-control 5.1", "mesure 5.1": a CIS id when the text names CIS.
CIS_WORD_ONLY = re.compile(
    rf"(?i:\b(?:Safeguards?|Sub-?controls?|Mesures?)\b)\s*(?:n[°o]\.?\s*|#\s*)?"
    rf"(?P<number>\d{{1,2}}\.\d{{1,2}}){END}"
)
CIS_CONTEXT = re.compile(r"\bCIS\b|\bCSC\b")
CIS_VERSION = re.compile(
    r"\b(?:CIS|CSC)\b(?:\s+(?i:Critical\s+Security\s+)?(?i:Controls?|Contr[ôo]les?))?"
    r"\s*(?i:v|version\s*)(\d{1,2}(?:\.\d{1,2}){0,2})\b"
)
# More ids after a CIS id: "CIS 5.1, 5.2 and 6.3".
CIS_MORE = re.compile(rf"\s*(?:,|;|/|&|\band\b|\bet\b|\bor\b|\bou\b)\s*{CIS_NUMBER}")

CCM_DOMAINS = "A&A|AIS|BCR|CCC|CEK|DCS|DSP|GRC|HRS|IAM|IPY|I&S|LOG|SEF|STA|TVM|UEM"
CCM_CONTEXT = re.compile(
    r"\bCCM\b|\bCSA\b|\bCAIQ\b|(?i:\bCloud\s+Controls?\s+Matrix\b"
    r"|\bmatrice\s+(?:des\s+)?contr[ôo]les\s+(?:du\s+)?cloud\b)"
)
CCM_VERSION = re.compile(
    r"(?i:\b(?:CCM|Cloud\s+Controls?\s+Matrix)\b\s*(?:v|version\s*)?\s*(\d(?:\.\d+){0,2})\b)"
)


def _nist_token(separator: str, flags: int) -> re.Pattern[str]:
    return re.compile(
        rf"(?<![\w.&])(?P<family>{NIST_FAMILIES})\s?{separator}\s?(?P<number>\d{{1,2}})"
        rf"(?:\s?\(\s?(?P<enhancement>\d{{1,2}})\s?\)|\.(?P<dotted>\d{{1,2}}))?{END}",
        flags,
    )


def _cri_token(flags: int) -> re.Pattern[str]:
    return re.compile(
        rf"(?<![\w.])(?P<function>GV|ID|PR|DE|RS|RC|EX)\.(?P<category>[A-Z]{{2}})\s?{DASH}\s?"
        rf"(?P<subcategory>\d{{1,2}})(?:\.(?P<statement>\d{{1,2}}))?{END}",
        flags,
    )


def _ccm_token(flags: int) -> re.Pattern[str]:
    return re.compile(
        rf"(?<![\w&])(?P<domain>{CCM_DOMAINS})\s?{DASH}\s?(?P<number>\d{{1,2}}){END}", flags
    )


NIST_TOKEN = _nist_token(DASH, 0)
# In a column dedicated to NIST: "ac-2" in any case, "AC 2" in capitals only ("at 5 pm").
NIST_TOKENS_ASSUMED = (_nist_token(DASH, re.IGNORECASE), _nist_token(r"\s", 0))
CRI_TOKEN = _cri_token(0)
CRI_TOKEN_ASSUMED = _cri_token(re.IGNORECASE)
CCM_TOKEN = _ccm_token(0)
CCM_TOKEN_ASSUMED = _ccm_token(re.IGNORECASE)
CIS_BARE = re.compile(rf"(?<![\w.])(?:CIS{DASH}?)?{CIS_NUMBER}", re.IGNORECASE)

ALIASES = (
    ("nist_800_53", re.compile(r"\bnist\b|\b800 53\b")),
    ("cri_profile", re.compile(r"\bcri\b|\bfs profile\b|\bfsscc\b|\bcyber risk institute\b")),
    ("csa_ccm", re.compile(r"\bccm\b|\bcsa\b|\bcaiq\b|\bcloud controls? matrix\b")),
    ("cis", re.compile(r"\bcis\b|\bcsc\b|\bcritical security controls?\b")),
)


def framework_key(name: str) -> str:
    """The framework key for a name or a column title.

    ``"NIST SP 800-53 rev 5"`` and ``"nist"`` give ``"nist_800_53"``, ``"CRI Profile"``
    gives ``"cri_profile"``, ``"CIS Controls v8"`` gives ``"cis"``, ``"CSA CCM"``
    gives ``"csa_ccm"``. Raises ``ValueError`` for a name it does not know.
    """
    if name in FRAMEWORK_KEYS:
        return name
    words = " ".join(re.findall(r"[^\W_]+", name.casefold()))
    if re.search(r"\bcsf\b|\bcybersecurity framework\b", words) and "800 53" not in words:
        raise ValueError(f"{name!r}: the NIST Cybersecurity Framework has no CTID mapping")
    for key, pattern in ALIASES:
        if pattern.search(words):
            return key
    raise ValueError(
        f"unknown framework {name!r}; known: NIST SP 800-53, CRI Profile, CIS Controls, CSA CCM"
    )


def find_references(text: str, assume_framework: str | None = None) -> list[Reference]:
    """The framework controls ``text`` cites, in the order they appear, each once.

    ``assume_framework`` (a key or a name, see :func:`framework_key`) says that the
    text comes from a place dedicated to that framework, such as a "NIST 800-53"
    column: its ids then count without the framework being named, written in any
    case ("ac-2"), and for the CIS Controls as bare numbers ("5.1", "13"). Ids of
    the other frameworks still need their framework named.
    """
    if not text:
        return []
    # References sit in a control's wording, not deep in pages of text: reading a bounded
    # part keeps a hostile cell from making the matching slow.
    text = text[:MAX_TEXT]
    assumed = framework_key(assume_framework) if assume_framework else None
    found: list[Reference] = []

    # The CRI Profile first: its ids contain what looks like other ids ("DE.CM-01").
    cri_context = bool(CRI_CONTEXT.search(text)) or assumed == "cri_profile"
    legacy = CRI_LEGACY.search(text)
    cri_version = (
        "fs-profile"
        if legacy and not legacy.group(1)
        else _version(legacy.group(1))
        if legacy
        else _version(_group(CRI_VERSION.search(text)))
    )
    for match in (CRI_TOKEN_ASSUMED if assumed == "cri_profile" else CRI_TOKEN).finditer(text):
        function, category = match["function"].upper(), match["category"].upper()
        subcategory, statement = match["subcategory"], match["statement"]
        written_in_full = statement is not None and len(subcategory) == len(statement) == 2
        if not (cri_context or (written_in_full and f"{function}.{category}" in CRI_CATEGORIES)):
            continue
        control = f"{function}.{category}-{int(subcategory):02d}"
        if statement is not None:
            control += f".{int(statement):02d}"
        found.append(_reference("cri_profile", control, match, cri_version))

    if CCM_CONTEXT.search(text) or assumed == "csa_ccm":
        version = _version(_group(CCM_VERSION.search(text)))
        for match in (CCM_TOKEN_ASSUMED if assumed == "csa_ccm" else CCM_TOKEN).finditer(text):
            control = f"{match['domain'].upper()}-{int(match['number']):02d}"
            found.append(_reference("csa_ccm", control, match, version))

    cis_context = bool(CIS_CONTEXT.search(text))
    if cis_context or assumed == "cis":
        version = _version(_group(CIS_VERSION.search(text)))
        for match in CIS_LEAD.finditer(text):
            found += _cis_references(text, match, version)
        for match in CIS_WORD_ONLY.finditer(text):
            found += _cis_references(text, match, version)
        if assumed == "cis":
            for match in CIS_BARE.finditer(text):
                found += _cis_references(text, match, version)

    if NIST_CONTEXT.search(text) or assumed == "nist_800_53":
        version = _version(_group(NIST_VERSION.search(text)), prefix="rev")
        patterns = NIST_TOKENS_ASSUMED if assumed == "nist_800_53" else (NIST_TOKEN,)
        for match in (m for pattern in patterns for m in pattern.finditer(text)):
            control = f"{match['family'].upper()}-{int(match['number'])}"
            enhancement = match["enhancement"] or match["dotted"]
            if enhancement:
                control += f"({int(enhancement)})"
            found.append(_reference("nist_800_53", control, match, version))

    # Keep the first of overlapping matches (in the order above), then each control once.
    # The kept spans never overlap, so sorted by start a new one only meets its neighbours.
    kept: list[Reference] = []
    starts: list[int] = []
    for reference in found:
        index = bisect.bisect_left(starts, reference.start)
        if index > 0 and kept[index - 1].end > reference.start:
            continue
        if index < len(kept) and kept[index].start < reference.end:
            continue
        kept.insert(index, reference)
        starts.insert(index, reference.start)
    unique: dict[tuple[str, str], Reference] = {}
    for reference in kept:
        unique.setdefault((reference.framework, reference.control_id), reference)
        if len(unique) >= MAX_REFERENCES:
            break
    return list(unique.values())


def _cis_references(text: str, match: re.Match[str], version: str) -> list[Reference]:
    references = []
    current: re.Match[str] | None = match
    first = True
    dotted = "." in match["number"]
    while current is not None:
        number = current["number"]
        if ("." in number) != dotted:  # "CIS 5.1 and 3 more": a list keeps the same shape
            break
        control, _, safeguard = number.partition(".")
        if not 1 <= int(control) <= 18 or (safeguard and not 1 <= int(safeguard) <= 30):
            break
        control_id = f"{int(control)}" + (f".{int(safeguard)}" if safeguard else "")
        if first:
            reference = _reference("cis", control_id, current, version)
        else:  # a following id of a list: only the number is its text
            start, end = current.span("number")
            reference = Reference("cis", control_id, number, start, end, version)
        references.append(reference)
        first = False
        current = CIS_MORE.match(text, current.end())
    return references


def _reference(framework: str, control: str, match: re.Match[str], version: str) -> Reference:
    start, end = match.span()
    return Reference(framework, control, match.group(0), start, end, version)


def _group(match: re.Match[str] | None) -> str:
    if match is None:
        return ""
    return next((value for value in match.groups() if value), "")


def _version(number: str, prefix: str = "v") -> str:
    return f"{prefix}{number}" if number else ""


# --- Mappings ---------------------------------------------------------------------------


class CtidMappings:
    """The CTID mappings extract: framework controls and their ATT&CK techniques."""

    def __init__(self, data: dict[str, Any]) -> None:
        self._header: dict[str, Any] = data["header"]
        self._frameworks: dict[str, Any] = data["frameworks"]
        target = self._target = str(self._header["attack_version"])
        self._sources: dict[str, str] = {}
        self._labels: dict[str, str] = {}
        for key, summary in self._header["frameworks"].items():
            label = f"{summary['label']} {_display_version(summary['version'])}"
            original = summary["attack_version"]
            mapping = f"ATT&CK v{original}" + (
                f", upgraded to {target}" if original != target else ""
            )
            self._labels[key] = label
            self._sources[key] = f"CTID Mappings Explorer, {label} → {mapping}"

    @classmethod
    def load(cls, path: str | Path | None = None) -> CtidMappings:
        """Load an extract; by default the one shipped with Vigie."""
        if path is None:
            source = resources.files("vigie.assess") / "data" / DATA_FILE
            return cls(json.loads(source.read_text(encoding="utf-8")))
        return cls(json.loads(Path(path).read_text(encoding="utf-8")))

    def info(self) -> dict[str, Any]:
        """The header of the extract: source, commit, files, versions, counts, license."""
        return copy.deepcopy(self._header)

    def label(self, framework: str) -> str:
        """``"NIST SP 800-53 rev 5"``: the framework and the release that is mapped."""
        return self._labels[framework]

    def source(self, framework: str) -> str:
        """Where a framework's mappings come from, for a report."""
        return self._sources[framework]

    def control(self, framework: str, control_id: str) -> dict[str, Any] | None:
        """A control's entry: ``name``, ``techniques`` (and ``non_mappable``), or ``None``."""
        return self._frameworks.get(framework, {}).get("controls", {}).get(control_id)

    def resolve(self, reference: Reference) -> Resolution:
        """What the mappings say about the control a reference cites."""
        framework = reference.framework
        if framework not in self._frameworks:
            return Resolution(reference, "not_mapped", note=f"no mapping of {framework!r}")
        label = self._labels[framework]
        cited = reference.control_id
        unsupported = _unsupported(reference)
        if unsupported:
            return Resolution(reference, "unsupported_version", note=unsupported)
        notes = []
        if framework == "nist_800_53" and reference.cited_version == "rev4":
            notes.append(
                f"{cited} is cited from rev 4; looked up in rev 5, which keeps the ids of rev 4."
            )
        legacy = framework == "cri_profile" and (
            reference.cited_version == "fs-profile" or reference.cited_version.startswith("v1")
        )
        if legacy:
            if cited.count(".") > 1:  # statement numbers changed in v2: use the subcategory
                cited = cited.rsplit(".", 1)[0]
            notes.append(
                f"{reference.text} is cited from the FS Profile or CRI Profile v1, numbered "
                f"after NIST CSF 1.1; looked up as {cited} in {label}, numbered after NIST "
                "CSF 2.0: check that the meaning is the same."
            )
        controls = self._frameworks[framework]["controls"]

        entry = controls.get(cited)
        if entry is not None:
            shown = _display(framework, cited)
            if entry.get("non_mappable"):
                note = " ".join([*notes, f"CTID found {label} {shown} out of the scope of ATT&CK."])
                return Resolution(reference, "non_mappable", cited, entry["name"], note)
            if not entry["techniques"]:  # its techniques are unknown to Vigie's ATT&CK release
                note = " ".join(
                    [*notes, f"No technique of {label} {shown} is left in ATT&CK {self._target}."]
                )
                return Resolution(reference, "not_mapped", cited, entry["name"], note)
            note = " ".join(notes)
            techniques = self._techniques(framework, cited, entry, note)
            return Resolution(reference, "mapped", cited, entry["name"], note, techniques)

        base = re.sub(r"\(\d+\)$", "", cited) if framework == "nist_800_53" else cited
        if base != cited and base in controls and controls[base]["techniques"]:
            entry = controls[base]
            note = " ".join(
                [*notes, f"CTID does not map {cited}; techniques of its base control {base}."]
            )
            techniques = self._techniques(framework, base, entry, note)
            return Resolution(reference, "base_control", base, entry["name"], note, techniques)

        children = self._children(framework, cited)
        if children:
            kind = "safeguards" if framework == "cis" else "diagnostic statements"
            name = self._group_name(framework, cited)
            shown = _display(framework, cited)
            mapped = [child for child in children if controls[child]["techniques"]]
            if not mapped:
                note = " ".join(
                    [*notes, f"CTID found the {kind} of {shown} out of the scope of ATT&CK."]
                )
                return Resolution(reference, "non_mappable", cited, name, note)
            note = " ".join(
                [
                    *notes,
                    f"CTID maps the {kind} of {shown} one by one; techniques of "
                    f"{', '.join(mapped)}.",
                ]
            )
            techniques = tuple(
                technique
                for child in mapped
                for technique in self._techniques(framework, child, controls[child], note)
            )
            return Resolution(reference, "aggregated", cited, name, note, techniques)

        note = " ".join(
            [*notes, f"{label} {_display(framework, cited)} is not in the CTID mapping."]
        )
        return Resolution(reference, "not_mapped", cited, note=note)

    def techniques_for(self, reference: Reference) -> list[MappedTechnique]:
        """The ATT&CK techniques the mappings relate to the cited control (see :meth:`resolve`)."""
        return list(self.resolve(reference).techniques)

    def _techniques(
        self, framework: str, control: str, entry: dict[str, Any], note: str
    ) -> tuple[MappedTechnique, ...]:
        source = self._sources[framework]
        return tuple(
            MappedTechnique(
                technique_id=link[0],
                mapping_type=link[1],
                framework=framework,
                control_id=control,
                control_name=entry["name"],
                source=source,
                upgraded_from=tuple(link[2]) if len(link) > 2 else (),
                note=note,
            )
            for link in entry["techniques"]
        )

    def _children(self, framework: str, control: str) -> list[str]:
        """The mapped safeguards of a CIS control, statements of a CRI subcategory."""
        whole = (framework == "cis" and "." not in control) or (
            framework == "cri_profile" and control.count(".") == 1
        )
        if not whole:
            return []
        prefix = f"{control}."
        controls = self._frameworks[framework]["controls"]
        return sorted((c for c in controls if c.startswith(prefix)), key=_natural)

    def _group_name(self, framework: str, control: str) -> str:
        groups = self._frameworks[framework].get("groups", {})
        if framework == "cri_profile":
            return groups.get(control.split("-")[0], "")
        return groups.get(control, "")


def _unsupported(reference: Reference) -> str:
    version = reference.cited_version
    major = int(re.sub(r"\D.*", "", version[1:]) or 0) if version.startswith("v") else 0
    if reference.framework == "cis" and major and major < 8:
        return (
            f"CIS Controls {version} numbers its controls differently from v8, the mapped "
            "release: the id cannot be looked up."
        )
    if reference.framework == "csa_ccm" and major and major < 4:
        return (
            f"CSA CCM {version} numbers its controls differently from v4, the mapped "
            "release: the id cannot be looked up."
        )
    return ""


def _display(framework: str, control: str) -> str:
    """``Safeguard 5.1`` and ``Control 5`` for the CIS Controls, the id otherwise."""
    if framework == "cis":
        return f"{'Safeguard' if '.' in control else 'Control'} {control}"
    return control


def _display_version(version: str) -> str:
    if version.startswith("rev"):
        return f"rev {version[3:]}"
    return version if version.startswith("v") else f"v{version}"


def _natural(text: str) -> list[Any]:
    return [int(part) if part.isdigit() else part for part in re.split(r"(\d+)", text)]


@lru_cache(maxsize=1)
def default_mappings() -> CtidMappings:
    """The extract shipped with Vigie, loaded once."""
    return CtidMappings.load()


def resolve(reference: Reference) -> Resolution:
    """What the shipped CTID mappings say about a cited control (status, note, techniques)."""
    return default_mappings().resolve(reference)


def techniques_for(reference: Reference) -> list[MappedTechnique]:
    """The ATT&CK techniques the official CTID mappings relate to a cited control.

    Technique ids are those of the ATT&CK release bundled with Vigie (revoked ids
    of the source replaced, see ``MappedTechnique.upgraded_from``). An enhancement
    CTID does not map (``AC-2(1)``) falls back to its base control (``AC-2``); a CIS
    control (``5``) or a CRI subcategory (``PR.AA-01``) gathers its mapped safeguards
    or statements; ``MappedTechnique.note`` says so. Empty when the mappings have
    nothing for the control: :func:`resolve` tells why.
    """
    return default_mappings().techniques_for(reference)


def data_info() -> dict[str, Any]:
    """The header of the shipped extract, for traceability in reports.

    Source repository, commit and files, the frameworks with the ATT&CK release
    each was mapped to and the release the ids were brought to, the counts of
    upgraded and dropped ids, the license.
    """
    return default_mappings().info()
