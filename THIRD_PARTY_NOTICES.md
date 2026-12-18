# Third-party notices

Vigie's own code is released under the [MIT License](LICENSE). It uses or
redistributes the following third-party work.

## Runtime dependencies (installed by pip, not included in this repository)

| Package | Use | License |
|---|---|---|
| [evtx](https://github.com/omerbenamram/pyevtx-rs) | Decoding Windows `.evtx` files | MIT or Apache-2.0 |
| [PyYAML](https://github.com/yaml/pyyaml) | Reading Sigma rules | MIT |
| [Jinja2](https://github.com/pallets/jinja) | Rendering the HTML and Markdown reports | BSD-3-Clause |
| [MarkupSafe](https://github.com/pallets/markupsafe) (Jinja2 dependency) | HTML escaping | BSD-3-Clause |

## In the standalone apps

The apps of the GitHub releases (`Vigie-windows.zip`, `Vigie-macos.zip`) are
built with [PyInstaller](https://pyinstaller.org) from `packaging/vigie.spec`.
Besides Vigie, its data and the runtime dependencies above, they include:

| Component | License |
|---|---|
| [Python](https://www.python.org) and the libraries its standard library uses | PSF License Agreement and the licenses of those libraries, in the app's `python-license` folder |
| [tzdata](https://github.com/python/tzdata) (Windows app) | Apache-2.0 |
| PyInstaller's bootloader | GPL-2.0, with an exception that allows distributing the programs built with it |

This file and Vigie's license are inside the apps too.

The SBOM attached next to each app in a release
(`Vigie-windows.cdx.json`, `Vigie-macos.cdx.json`) lists these components with
their versions and the licenses their packages declare.

## Detection rules adapted from SigmaHQ

The rules in `src/vigie/rules/` that carry `license: DRL-1.1` are adapted from
the [SigmaHQ rule repository](https://github.com/SigmaHQ/sigma) at commit
`07ec293a51695cb1131a2e05260247872b31e1e1`. They are distributed under the
[Detection Rule License 1.1](src/vigie/rules/LICENSE.DRL-1.1.md). Each file
keeps the original authors in its `author` field, links the original rule in
`references` and lists its id under `related`. Vigie's report shows the author
of the rule in every alert, as the license requires.

## MITRE ATT&CK

`src/vigie/attack/data/enterprise_attack.json` is a reduced copy of the
Enterprise ATT&CK 19.2 STIX bundle from
[mitre-attack/attack-stix-data](https://github.com/mitre-attack/attack-stix-data).

© 2026 The MITRE Corporation. This work is reproduced and distributed with the
permission of The MITRE Corporation. The ATT&CK Terms of Use are reproduced in
[`src/vigie/attack/data/LICENSE-ATTACK.txt`](src/vigie/attack/data/LICENSE-ATTACK.txt).
MITRE ATT&CK® and ATT&CK® are registered trademarks of The MITRE Corporation.

## MITRE ATLAS

`src/vigie/atlas/data/atlas.json` is a reduced copy of the MITRE ATLAS data,
content release 2026.10, from
[mitre-atlas/atlas-data](https://github.com/mitre-atlas/atlas-data)
(`dist/v6/ATLAS-2026.10.yaml`). Kept: the ids, names, URLs and descriptions (as
plain text) of the tactics and techniques, the maturity of each technique, the
ids, names and summaries of the mitigations and case studies, and the
relationships between them (which mitigation addresses which technique and
how, which case study employs which technique). Modified by Vigie: the other
fields are left out, Markdown is turned into plain text, summaries are
shortened, and the "related techniques" lists are computed from the
relationships.

Copyright 2021-2026 MITRE. Licensed under the Apache License, Version 2.0,
reproduced in [`src/vigie/atlas/data/LICENSE-ATLAS.txt`](src/vigie/atlas/data/LICENSE-ATLAS.txt).
MITRE ATLAS™ is a trademark of The MITRE Corporation.

## Center for Threat-Informed Defense, Mappings Explorer

`src/vigie/assess/data/ctid_mappings.json` is a modified extract of the
mappings of security control frameworks to MITRE ATT&CK published by the
Center for Threat-Informed Defense in
[center-for-threat-informed-defense/mappings-explorer](https://github.com/center-for-threat-informed-defense/mappings-explorer)
at commit `69c2e8e00661c965a757d59428b7cf2de5a74523`: NIST SP 800-53 rev 5
(ATT&CK 16.1), the CRI Profile v2.1 (ATT&CK 16.1), the CIS Controls v8.1.2
(ATT&CK 19.1) and the CSA Cloud Controls Matrix v4.1 (ATT&CK 17.1), Enterprise
domain. Kept: the control ids and names, the ATT&CK technique ids and the
mapping types. Modified by Vigie: the other fields are left out, control ids
are normalized, and technique ids are brought to ATT&CK 19.2 (revoked ids
replaced, unknown ids dropped). Source files and counts are listed in
[`src/vigie/assess/data/README-ctid.md`](src/vigie/assess/data/README-ctid.md).

© 2024 MITRE. Approved for public release. Document number(s) CT0104. Licensed
under the Apache License, Version 2.0, reproduced with this notice in
[`src/vigie/assess/data/LICENSE-CTID.txt`](src/vigie/assess/data/LICENSE-CTID.txt).

## OWASP Top 10 for LLM and Agentic Applications

`src/vigie/owasp/mapping.py` lists the ids, names and links of the entries of
the OWASP Top 10 for LLM Applications 2025 and the OWASP Top 10 for Agentic
Applications 2026, from [genai.owasp.org](https://genai.owasp.org). Content of
the OWASP GenAI Security Project, licensed under the Creative Commons
Attribution-ShareAlike 4.0 license
([CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/)).

## Test data

| Folder | Source | License |
|---|---|---|
| `tests/fixtures/evtx/` | [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) by Samir Bousseaden, unmodified files | GPL-3.0, text in [`tests/fixtures/evtx/LICENSE.GPL`](tests/fixtures/evtx/LICENSE.GPL) |
| `tests/fixtures/winjson/` | [Security-Datasets](https://github.com/OTRF/Security-Datasets) by the Open Threat Research Forge, whole-line excerpts | MIT, text in [`tests/fixtures/winjson/LICENSE.MIT`](tests/fixtures/winjson/LICENSE.MIT) |
| `tests/fixtures/authlog/` | Synthetic, written for Vigie | MIT (Vigie's license) |
| `tests/fixtures/agentlog/` | Synthetic, written for Vigie | MIT (Vigie's license) |

The test data is not part of the installed package. Upstream paths, commits,
SHA-256 hashes and kept lines are listed in
[`tests/fixtures/README.md`](tests/fixtures/README.md) and
[`tests/fixtures/evtx/README.md`](tests/fixtures/evtx/README.md).

`docs/example-report.*` and `docs/report-preview.png` were produced by Vigie
from the synthetic auth.log files and the OTRF excerpts only.
`docs/example-report-ai.*` was produced by Vigie from the synthetic agent logs
of `tests/fixtures/agentlog` only. `docs/example-assessment.*` and
`docs/assessment-*.png` were produced by `vigie assess --demo`: the generic
questionnaire answered for a fictitious organization, crossed with the sample
logs shipped with Vigie, and the MITRE ATT&CK and ATLAS data.

## Helvetica metrics

The client report of `vigie assess` lays out its text with the advance widths
of Helvetica and Helvetica-Bold, copied into
`src/vigie/report/templates/_restitution.js.j2` from Adobe's Core 14 AFM
files: Copyright (c) 1985, 1987, 1989, 1990, 1997 Adobe Systems Incorporated.
All Rights Reserved. Helvetica is a trademark of Linotype-Hell AG and/or its
subsidiaries. Only the widths of the WinAnsi characters are kept; no font is
embedded, the PDF names the standard Helvetica fonts.
