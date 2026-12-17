# JSON output, version 1

Vigie writes two JSON documents meant to be read by other programs, and both are a
stable, versioned contract:

| Format | Written by | Schema (JSON Schema draft 2020-12) |
|---|---|---|
| `vigie-assessment/1` | `vigie assess --format json` (`assessment.json`), and the `assess` tool of `vigie mcp` with `"detail": "full"` | [`assessment-1.schema.json`](../src/vigie/schemas/assessment-1.schema.json) |
| `vigie-assessment-summary/1` | the `assess` tool of `vigie mcp`, by default | [`assessment-summary-1.schema.json`](../src/vigie/schemas/assessment-summary-1.schema.json), derived from the assessment's |
| `vigie-report/1` | `vigie analyze --format json` (`report.json`) | [`report-1.schema.json`](../src/vigie/schemas/report-1.schema.json) |

The schemas ship inside the package (`vigie/schemas/`), so an installed Vigie always has
those of the documents it writes. Every property of every schema has a description:
the schema is the reference for each field, its type, range and unit; this page says
how to rely on them.

## Which format a document is

Every document starts with a `schema` field: the format and its major version,
`<format>/<version>`. Read it first, and refuse a version you do not know:

```python
document = json.load(open("assessment.json", encoding="utf-8"))
kind, _, version = document["schema"].partition("/")
if (kind, version) != ("vigie-assessment", "1"):
    raise ValueError(f"unsupported Vigie document: {document['schema']}")
```

Documents written before version 1 existed (Vigie 0.8.1 and earlier) have no `schema`
field. They hold the fields of version 1 except `schema` itself, the `stage_id`,
`stage_shortname` and `why` of each step of an assessment's path, the `name` of each
technique, the `uncovered` status, and the assessment's `trace`, `statuses`,
`convictions`, `accuracy` and `suggested`.

## Stability policy

Within version 1:

- **Fields are only added.** No field is removed, renamed, or given another type or
  meaning, and a field that can be null says so in the schema from the start.
- **Objects accept other keys.** Every object with fixed keys has
  `"additionalProperties": true`, so a document written by a later 1.x release still
  validates against the schema you pinned. Ignore keys you do not know.
- **Enumerations are closed.** The statuses of a technique (`facilitated`,
  `unpreventable`, `partial`, `hindered`, `uncovered`, `unassessed`), the sources,
  statuses and roles of a link, the rules (`strongest`,
  `weakest`), the knowledge bases (`attack`, `atlas`), the severity levels and the
  kinds of rule keep their values: you can switch on them exhaustively. The counts per
  status are the only closed objects (`"additionalProperties": false`) for that reason.
  Free-text fields that name an open set (a log `format`, an event `source`) are
  plain strings and may gain values.
- **Order is part of the contract where the schema says so** (frameworks ATT&CK then
  ATLAS, priorities most useful first, alerts most severe first, timeline in time
  order).

A new major version (`vigie-assessment/2`) is published, with a new schema next to the
old one, when a field must be removed, renamed or retyped, when a value of an
enumeration is added, or when what a field means changes (for example the thresholds
of the statuses, 40% and 80% of the scale). The data inside the fields follows the
MITRE releases Vigie ships: a technique id that MITRE revokes, or a count that a new
ATT&CK release changes, is new data, not a new format. Each framework says which
release it was computed with (`frameworks[].version`, `attack_version`).

A test (`tests/test_json_output.py`) holds the list of every path of version 1 and
fails if one is missing from the output or no longer required by the schema; another
validates the documents of the demo, a questionnaire mapped from its wording, a
comparison with a baseline, a threat profile, the AI-augmented attacks profile and the
reports of every test log against the schemas.

## Validate a document

With any validator of JSON Schema draft 2020-12. From a terminal, with
[`check-jsonschema`](https://pypi.org/project/check-jsonschema/) (`pip install
check-jsonschema`) and the schema of the installed Vigie:

```bash
SCHEMAS="$(python -c 'import pathlib, vigie.schemas; print(pathlib.Path(vigie.schemas.__file__).parent)')"
check-jsonschema --schemafile "$SCHEMAS/assessment-1.schema.json" vigie-assessment/assessment.json
check-jsonschema --schemafile "$SCHEMAS/report-1.schema.json" vigie-report/report.json
```

`python -m jsonschema --validator Draft202012Validator -i assessment.json
"$SCHEMAS/assessment-1.schema.json"` works too, but the `jsonschema` package has
deprecated that command in favor of `check-jsonschema`.

or in code, the schema taken from the installed Vigie:

```python
from jsonschema import Draft202012Validator
from vigie.schemas import schema

Draft202012Validator(schema("assessment-1")).validate(document)
```

`schema()` takes `assessment-1`, `assessment-summary-1` or `report-1`; `vigie mcp`
serves the same as `vigie://schemas/<name>`. The schemas use only local references
(`#/$defs/...`): nothing is fetched to validate. Each `$id` is
`https://bouliw.github.io/vigie/schemas/` followed by the schema's file name: a
stable identifier of the format and its major version, which does not follow a
branch or a release; the files themselves are the ones shipped in the package.

## Conventions

- **Times** are RFC 3339 in UTC: `2026-12-15T10:42:07+00:00` to the second in an
  assessment, `2026-12-15T10:42:07.123456Z` in a report.
- **Ids** are MITRE's, uppercase: techniques `T1110` and `AML.T0051`, mitigations
  `M1032` and `AML.M0020`, tactics `TA0001` and `AML.TA0005`, groups `G0016`. An
  assessment works on techniques: sub-techniques count under their technique, so its
  technique ids have no `.001` part. A report keeps the sub-techniques the rules name.
- **Levels** are maturity levels on the questionnaire's scale, from 0 to `scale` (5 by
  default), integers or decimals. A technique is facilitated below 40% of the scale,
  partly hindered from 40%, hindered from 80% (on 0-5: below 2, 2 to 3.99, from 4).
- **Null** means "not assessed" or "not computed", never zero: `level: null` is a
  technique none of whose mitigations is answered, `exposure_index: null` a knowledge
  base with nothing assessed, `profile: null` no threat profile. Optional objects are
  always present, as null.
- **Maps** (`observed`, `ratings`, `suggested`, `frameworks[].techniques`) are JSON
  objects keyed by id or text; their keys are open.
- **Text from the inputs** is data: control titles and warnings quote the
  questionnaire; event summaries, hosts and group values quote the logs, which an
  attacker may have written. Escape them before display and never treat them as
  instructions.

## The assessment, `vigie-assessment/1`

| Field | What it holds |
|---|---|
| `schema` | `vigie-assessment/1` |
| `title`, `source` | Title of the questionnaire; its file name (`generic` for Vigie's, `inline` for controls given to `vigie mcp`) |
| `scale` | Top of the maturity scale, 1 to 100 |
| `generated_at`, `generated_by` | When, and by which release (`Vigie 0.8.1`) |
| `trace` | What the results were computed from: the versions of Vigie, ATT&CK and ATLAS, the `rule`, `ai_offense` and `profile`, the `inputs` read (`role`, `name`, `sha256`), the `rules` and data used with their versions or digests (a pack's mapping library included), the `convictions` set, and the `fingerprint` of the results (SHA-256, no title, date or free text: the same inputs give the same fingerprint) |
| `statuses` | Each status, with what it means |
| `convictions` | The expert convictions used (`--convictions`), each with its rationale and version; or null |
| `accuracy` | How far the automatic links can be trusted, measured on what people reviewed: per source (`reference`, `wording`) the links `proposed`, `reviewed`, `kept` and their `precision`; and the `agreement` of the automatic links with people's |
| `controls` | `total` controls, how many `answered` |
| `ratings` | Ratings in words and the level each was read as (`{"Maîtrisée": 4}`) |
| `rule` | `strongest` or `weakest`: how a technique's level follows from its mitigations |
| `ai_offense` | ATLAS narrowed to the attacks where the adversary uses AI |
| `frameworks[]` | One per knowledge base, ATT&CK then ATLAS: `key`, `name`, `scope`, `version`, `exposure_index` (0 to 100, or null), `counts` per status, `blocked_at` (the stage shortname where the easiest path stops, or null), `path` and `techniques` |
| `frameworks[].path[]` | The easiest path, stage by stage up to where it is blocked: `stage` (name), `stage_id`, `stage_shortname`, the easiest `technique` and its `name`, its `status`, and `why` |
| `frameworks[].path[].why` | Why the stage has its status: the `step` (the technique, its status and level, the rule and the `computation`, its `mitigations` with their levels and the `controls` that implement them, the controls that counter it `direct`ly or relate to it as threat `context`, each with its `link`: `source`, `status`, `confidence`, `basis`, `ref`, `role` `counter` or `context`, and `validated_by`, `validated_on`, `notes` when a mapping library gives them), and the techniques the controls hinder at the stage (`countered`) |
| `frameworks[].techniques{id}` | Every technique: `status`, `level` (or null), `controls` bearing on it, `observed` alerts, `detected` rules, `name` |
| `priorities[]` | What to raise first, at most 12: `control`, `title`, `current` level, `target` level (80% of the scale, rounded up), techniques `relieved`, how many `on_path` and `observed`, and the `gain` they are sorted by (each technique relieved by how common it is, double on the easiest path, triple when seen in the logs, half before any contact) |
| `observed`, `observed_open` | Alerts per technique in the logs crossed with the assessment; the techniques seen and left open |
| `warnings`, `unknown_ids` | What could not be read in the questionnaire; ids the bundled MITRE data does not know |
| `profile` | The threat profile (`label`, `sector`, `groups`), or null |
| `detection` | The detection rules checked (`source`) and the `blind_spots`, techniques left open that no rule detects; or null |
| `comparison` | Since a baseline: per framework `[before, after]` pairs of `exposure_index`, `counts` and `blocked_at`, techniques `improved` and `worsened`, techniques `newly_assessed` (a level now, none before) and `no_longer_assessed` (the reverse); the `controls` whose maturity changed; or null |
| `suggested{control id}[]` | Mitigations proposed from a control's wording (`--map`) that count: `mitigation`, `confidence` (`likely`, `possible`), the `terms` it rests on |

The exposure index is the mean of `1 - level / scale` over the assessed techniques
that controls can prevent, weighted by how common each one is, times 100, rounded half
up: 0 is every such technique fully hindered, 100 none hindered at all. It compares
answers of the same questionnaire over time, not organizations with each other. See
[How it is computed](../README.md#how-it-is-computed) for the rest of the reasoning.

### The summary, `vigie-assessment-summary/1`

The same document without `frameworks[].techniques`, the per-technique map, and
without `frameworks[].path[].why`, the explanation of each step, which make the full
document large. Every other field, and every rule on it, is the assessment's. The `assess` tool of `vigie mcp` returns it
unless asked for `"detail": "full"`.

## The log report, `vigie-report/1`

| Field | What it holds |
|---|---|
| `schema` | `vigie-report/1` |
| `generated_at`, `min_level`, `vigie_version` | When, the lowest severity shown, the release |
| `attack_version`, `atlas_version` and the `*_copyright` fields | The MITRE and OWASP data used, and the attribution their licenses require |
| `event_count`, `first_event`, `last_event` | Events read and the time they span (null without events) |
| `level_counts`, `hidden_by_level` | Shown alerts per level; alerts below `min_level`, counted only |
| `tactics[]`, `atlas_tactics[]` | ATT&CK and ATLAS tactics the alerts reach, in matrix order, with their techniques |
| `atlas_context[]` | For each ATLAS technique of the alerts: description, tactics, maturity, mitigations with what each does, related techniques, up to three case studies |
| `owasp[]` | The OWASP Top 10 lists with the entries the alerts map to and the rules behind them |
| `rules[]` | Each rule that fired: its metadata, how many alerts, first and last seen |
| `alerts[]` | Most severe first: the `rule`, its `attack`, `atlas` and `owasp` mappings, `first_seen`, `last_seen`, `hosts`, the correlation `group`, `event_count` and up to 10 events of `evidence` |
| `timeline[]` | Events in time order, those behind the alerts (all with `--full-timeline`); beyond the limit its first and last events, `timeline_omitted` counting those left out between the first `timeline_head` and the rest |
| `files[]`, `skipped`, `rule_count`, `rule_errors` | What was read (path relative to the analyzed folder, format, events, parser warnings), not read, loaded and rejected |
| `watch_started`, `refresh` | Set by `vigie watch` only; null and 0 for `vigie analyze` |
| `alert_count` | Length of `alerts` |

A rule's `path` is `vigie/rules/<folder>/<file>` for a shipped rule and the file name
for another one: the report never holds an absolute path of the machine.

## Example

An assessment of three controls, one mapped from its wording, with the lists cut short
for this page (it still validates against the schema; a test checks it):

```json
{
  "schema": "vigie-assessment/1",
  "title": "controls",
  "source": "controls.csv",
  "scale": 5,
  "generated_at": "2026-12-15T10:42:07+00:00",
  "generated_by": "Vigie 0.8.1",
  "trace": {
    "vigie": "0.8.1",
    "attack": "19.2",
    "atlas": "2026.10",
    "rule": "strongest",
    "ai_offense": false,
    "profile": null,
    "inputs": [
      {
        "role": "questionnaire",
        "name": "controls.csv",
        "sha256": "9945074043ded456132d28f436c847b6bddf9a246011ac32ebef0e2837df76e9"
      }
    ],
    "rules": {
      "wording rules": "31978d08b4efd50467f45ed208092873f6ad50ca015751a8b76a3e9bf2212a3d",
      "detection rules": "53 rules, c18f05464ab44aa6f14874c27b0cea1cb13c3a2b4c54b976778c3db723e46920"
    },
    "convictions": null,
    "fingerprint": "fd24fef64c8c946a0b00c001dd0f1c04e7f3e247158fc04528b65adffe8369c0",
    "short": 12
  },
  "controls": {
    "total": 3,
    "answered": 3
  },
  "statuses": {
    "facilitated": "A control gap leaves the technique without its main counter-measure.",
    "unpreventable": "MITRE lists no preventive mitigation for it (it happens outside the organization, or cannot be stopped by a control): only detection counts.",
    "partial": "Its counter-measures are in place, but not fully.",
    "hindered": "A mature control counters it.",
    "uncovered": "MITRE lists mitigations against it, but no control of the questionnaire implements any of them.",
    "unassessed": "Controls implement its mitigations, but none of them is rated."
  },
  "convictions": null,
  "accuracy": {
    "sources": [
      {
        "source": "reference",
        "proposed": 0,
        "reviewed": 0,
        "kept": 0,
        "precision": null
      },
      {
        "source": "wording",
        "proposed": 4,
        "reviewed": 0,
        "kept": 0,
        "precision": null
      }
    ],
    "agreement": {
      "controls": 0,
      "expected": 0,
      "found": 0,
      "controls_with_one": 0,
      "recall": null
    }
  },
  "ratings": {
    "Maîtrisée": 4
  },
  "rule": "strongest",
  "ai_offense": false,
  "frameworks": [
    {
      "key": "attack",
      "name": "MITRE ATT&CK",
      "scope": "Enterprise",
      "version": "19.2",
      "exposure_index": 52,
      "counts": {
        "facilitated": 0,
        "unpreventable": 61,
        "partial": 27,
        "hindered": 5,
        "uncovered": 129,
        "unassessed": 0
      },
      "blocked_at": null,
      "path": [
        {
          "stage": "Reconnaissance",
          "technique": "T1589",
          "name": "Gather Victim Identity Information",
          "status": "unpreventable",
          "why": {
            "stage": "Reconnaissance",
            "status": "unpreventable",
            "step": {
              "technique": {
                "id": "T1589",
                "name": "Gather Victim Identity Information",
                "url": "https://attack.mitre.org/techniques/T1589",
                "framework": "attack"
              },
              "status": "unpreventable",
              "status_label": "No prevention possible",
              "meaning": "MITRE lists no preventive mitigation for it (it happens outside the organization, or cannot be stopped by a control): only detection counts.",
              "level": null,
              "scale": 5,
              "rule": "strongest",
              "rule_label": "strongest counter-measure: as hard as its most mature assessed mitigation",
              "computation": "MITRE lists no preventive mitigation: no level, only detection counts.",
              "mitre_preventable": false,
              "mitigations": [],
              "direct": [],
              "context": [],
              "via": [],
              "detected": 0
            },
            "countered": []
          },
          "stage_id": "TA0043",
          "stage_shortname": "reconnaissance"
        },
        {
          "stage": "Resource Development",
          "technique": "T1588",
          "name": "Obtain Capabilities",
          "status": "unpreventable",
          "why": {
            "stage": "Resource Development",
            "status": "unpreventable",
            "step": {
              "technique": {
                "id": "T1588",
                "name": "Obtain Capabilities",
                "url": "https://attack.mitre.org/techniques/T1588",
                "framework": "attack"
              },
              "status": "unpreventable",
              "status_label": "No prevention possible",
              "meaning": "MITRE lists no preventive mitigation for it (it happens outside the organization, or cannot be stopped by a control): only detection counts.",
              "level": null,
              "scale": 5,
              "rule": "strongest",
              "rule_label": "strongest counter-measure: as hard as its most mature assessed mitigation",
              "computation": "MITRE lists no preventive mitigation: no level, only detection counts.",
              "mitre_preventable": false,
              "mitigations": [],
              "direct": [],
              "context": [],
              "via": [],
              "detected": 0
            },
            "countered": []
          },
          "stage_id": "TA0042",
          "stage_shortname": "resource-development"
        }
      ],
      "techniques": {
        "T1589": {
          "status": "unpreventable",
          "level": null,
          "controls": [],
          "observed": 0,
          "detected": 0,
          "name": "Gather Victim Identity Information"
        },
        "T1591": {
          "status": "unpreventable",
          "level": null,
          "controls": [],
          "observed": 0,
          "detected": 0,
          "name": "Gather Victim Org Information"
        }
      }
    }
  ],
  "priorities": [
    {
      "control": "A3",
      "title": "Garde-fous sur les prompts des agents IA",
      "current": 1,
      "target": 4.0,
      "relieved": [
        "AML.T0051",
        "AML.T0053",
        "AML.T0054",
        "AML.T0061",
        "AML.T0062",
        "AML.T0067",
        "AML.T0068",
        "AML.T0069",
        "AML.T0070",
        "AML.T0071",
        "AML.T0077",
        "AML.T0078",
        "AML.T0080",
        "AML.T0082",
        "AML.T0086",
        "AML.T0094",
        "AML.T0099",
        "AML.T0100",
        "AML.T0102",
        "AML.T0108",
        "AML.T0110",
        "AML.T0112",
        "AML.T0129",
        "AML.T0130",
        "AML.T0145"
      ],
      "on_path": 10,
      "observed": 0,
      "gain": 111.0
    }
  ],
  "observed": {},
  "observed_open": [],
  "warnings": [],
  "unknown_ids": [],
  "profile": null,
  "detection": {
    "source": "the 53 detection rules shipped with Vigie",
    "blind_spots": [
      "T1007",
      "T1010",
      "T1012",
      "T1014",
      "T1016",
      "T1018",
      "T1033",
      "T1039",
      "T1049",
      "T1057",
      "T1069",
      "T1074",
      "T1082",
      "T1083",
      "T1113",
      "T1115",
      "T1120",
      "T1123",
      "T1124",
      "T1125",
      "T1140",
      "T1202",
      "T1207",
      "T1217",
      "T1480",
      "T1497",
      "T1518",
      "T1526",
      "T1529",
      "T1531",
      "T1534",
      "T1583",
      "T1584",
      "T1585",
      "T1586",
      "T1587",
      "T1588",
      "T1589",
      "T1591",
      "T1592",
      "T1594",
      "T1596",
      "T1597",
      "T1600",
      "T1608",
      "T1614",
      "T1615",
      "T1620",
      "T1622",
      "T1650",
      "T1652",
      "T1665",
      "T1668",
      "T1673",
      "T1678",
      "T1679",
      "T1680",
      "T1681",
      "T1682",
      "T1683",
      "T1687",
      "AML.T0036",
      "AML.T0037",
      "AML.T0060",
      "AML.T0061",
      "AML.T0062",
      "AML.T0065",
      "AML.T0066",
      "AML.T0067",
      "AML.T0070",
      "AML.T0071",
      "AML.T0073",
      "AML.T0075",
      "AML.T0076",
      "AML.T0078",
      "AML.T0080",
      "AML.T0082",
      "AML.T0083",
      "AML.T0087",
      "AML.T0089",
      "AML.T0092",
      "AML.T0094",
      "AML.T0097",
      "AML.T0099",
      "AML.T0100",
      "AML.T0102",
      "AML.T0105",
      "AML.T0108",
      "AML.T0111",
      "AML.T0112",
      "AML.T0113",
      "AML.T0123",
      "AML.T0129",
      "AML.T0130",
      "AML.T0131",
      "AML.T0134",
      "AML.T0138",
      "AML.T0139",
      "AML.T0140",
      "AML.T0141",
      "AML.T0145"
    ]
  },
  "comparison": null,
  "suggested": {
    "A1": [
      {
        "mitigation": "M1035",
        "confidence": "possible",
        "terms": [
          "remote access"
        ]
      },
      {
        "mitigation": "M1032",
        "confidence": "possible",
        "terms": [
          "mfa"
        ]
      }
    ],
    "A2": [
      {
        "mitigation": "M1053",
        "confidence": "likely",
        "terms": [
          "sauvegarde",
          "sauvegarde hors ligne"
        ]
      }
    ],
    "A3": [
      {
        "mitigation": "AML.M0020",
        "confidence": "possible",
        "terms": [
          "garde fous"
        ]
      }
    ]
  }
}
```
