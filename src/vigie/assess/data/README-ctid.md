# CTID mappings of security control frameworks to ATT&CK

`ctid_mappings.json` is an extract of the official mappings that the Center
for Threat-Informed Defense (CTID) publishes in its Mappings Explorer: for each
control of a security control framework, the MITRE ATT&CK techniques the
control mitigates. `vigie.assess.references` reads it to propose ATT&CK
techniques for a questionnaire control that cites a framework control
("NIST SP 800-53 AC-2", "CRI Profile PR.AA-01.01", "CIS Safeguard 5.1",
"CCM IAM-02").

- Source: https://github.com/center-for-threat-informed-defense/mappings-explorer
- Commit: `69c2e8e00661c965a757d59428b7cf2de5a74523` (2026-11-18)
- Built with `python tools/build_ctid_mappings.py <clone of the repository>`
- License: Apache License 2.0, reproduced with the notice of the source in
  [`LICENSE-CTID.txt`](LICENSE-CTID.txt)

## Frameworks

| Key | Framework | Release | Mapped to ATT&CK | Source file (under `mappings/`) |
|---|---|---|---|---|
| `nist_800_53` | NIST SP 800-53 | rev 5 | 16.1 | `nist_800_53/attack-16.1/nist_800_53-rev5/enterprise/nist_800_53-rev5_attack-16.1-enterprise.json` |
| `cri_profile` | CRI Profile (Cyber Risk Institute, financial sector) | v2.1 | 16.1 | `cri_profile/attack-16.1/cri_profile-v2.1/enterprise/cri_profile-v2.1_attack-16.1-enterprise.json` |
| `cis` | CIS Critical Security Controls | v8.1.2 | 19.1 | `cis/attack-19.1/cis-8.1.2/enterprise/cis-8.1.2_attack-19.1-enterprise.json` |
| `csa_ccm` | CSA Cloud Controls Matrix | v4.1 | 17.1 | `csa_ccm/attack-17.1/csa_ccm-4.1/enterprise/csa_ccm-4.1_attack-17.1-enterprise.json` |

| Key | Controls | Mapped | Out of scope (`non_mappable`) | Technique links | Distinct techniques | Ids upgraded | Ids dropped |
|---|---|---|---|---|---|---|---|
| `nist_800_53` | 109 | 109 | 0 | 5,236 | 466 | 15 (175 links) | 1 (`T1521.003`, a Mobile technique) |
| `cri_profile` | 60 | 60 | 0 | 2,146 | 427 | 14 (45 links) | 0 |
| `cis` | 152 | 70 | 82 | 1,140 | 404 | 0 | 0 |
| `csa_ccm` | 204 | 57 | 147 | 783 | 212 | 10 (41 links) | 0 |

The other projects of the repository are left out because they do not map
security controls: AWS, Azure, Google Cloud, Microsoft 365 and Intel vPro map
the security features of products, KEV maps exploited vulnerabilities (CVEs),
and VERIS maps the vocabulary of incident records. Older releases (NIST SP
800-53 rev 4, ATT&CK releases before the newest of each framework) and the
Mobile and ICS domains are left out too: Vigie bundles Enterprise ATT&CK only.

The CTID mapping of NIST SP 800-53 rev 5 lists base controls only (`AC-2`, not
its enhancements `AC-2(1)`), and covers eleven families (AC, CA, CM, CP, IA,
MP, RA, SA, SC, SI, SR). The CRI Profile mapping covers 60 diagnostic
statements. The CIS and CCM mappings list every safeguard or control, those
found out of the scope of ATT&CK marked `"non_mappable": true`.

## Format

```json
{
 "header": {
  "source": {"repository": "...", "commit": "...", "license": "Apache-2.0", "license_file": "LICENSE-CTID.txt", "notice": "..."},
  "attack_version": "19.2",
  "attack_domain": "enterprise",
  "builder": "tools/build_ctid_mappings.py",
  "frameworks": {
   "nist_800_53": {"label": "NIST SP 800-53", "version": "rev5", "attack_version": "16.1",
                   "file": "mappings/...", "creation_date": "...", "last_update": "...",
                   "mapping_types": ["mitigates"], "upgraded": {"T1562.001": "T1685"},
                   "dropped": ["T1521.003"], "stats": {...}}
  }
 },
 "frameworks": {
  "nist_800_53": {
   "groups": {"AC": "Access Control"},
   "controls": {
    "AC-2": {"name": "Account Management", "techniques": [["T1003", "mitigates"], ["T1685", "mitigates", ["T1562", "T1562.001"]]]}
   }
  }
 }
}
```

- Control ids are normalized: NIST without leading zeros (`AC-2`, source
  `AC-02`); CRI with two-digit numbers (`PR.AA-01.01`); CIS without the `CIS-`
  prefix (`5.1`, groups `5`); CCM as written (`IAM-02`, `A&A-01`).
- Each technique link is `[technique id, mapping type]`, plus the list of the
  source's revoked ids when the technique is there only as their replacement.
  Sub-techniques are kept as such. Links are sorted by technique id, keys are
  sorted, and each control takes one line.
- Kept: control ids, control names, control group names, technique ids,
  mapping types. Left out: the free-text comments, references, technique
  names (Vigie's ATT&CK data has them) and the rows of techniques that no
  control mitigates.

## How technique ids are upgraded to the ATT&CK release of Vigie

The target is the release of `src/vigie/attack/data/enterprise_attack.json`
(19.2). For each technique id of a source mapping:

1. an id that is an active technique or sub-technique of 19.2 is kept;
2. an id that 19.2 lists as revoked is replaced by the technique that revokes
   it (`revoked` of the ATT&CK extract; for instance ATT&CK v19 moved Impair
   Defenses `T1562` and its sub-techniques to new techniques of the Defense
   Impairment tactic: `T1562.001` Disable or Modify Tools became `T1685`), and
   the old id is kept next to the link;
3. any other id (deprecated, or of another domain) is dropped and counted.

A link that appears twice after the upgrade (two revoked ids with the same
replacement, or a replacement the control already maps) is kept once. The
header gives, per framework, the ids replaced, the ids dropped and the counts
(`source_links`, `upgraded_links`, `dropped_links`, `merged_links`, `links`).

## Rebuild

```bash
git clone --depth 1 https://github.com/center-for-threat-informed-defense/mappings-explorer
python tools/build_ctid_mappings.py mappings-explorer
```

The script takes, for each framework, the Enterprise file of the newest ATT&CK
release the repository maps it to, reads the commit with git (`--commit` for a
copy that is not a git checkout), and brings the ids to the ATT&CK extract of
Vigie (`--attack` for another one). Run it again after updating the ATT&CK
extract: `tests/test_references.py` checks that every technique id of the
mappings exists in the bundled ATT&CK release, and that two builds from the
same clone give the same bytes (set `VIGIE_CTID_SOURCE` to the clone to run
that test). Update the commit in this file, in `LICENSE-CTID.txt` and in
`THIRD_PARTY_NOTICES.md`.

© 2024 MITRE. Approved for public release. Document number(s) CT0104. Licensed
under the Apache License, Version 2.0. Modified by Vigie: only the fields
listed above are kept, control ids are normalized, and technique ids are
brought to ATT&CK 19.2 as described above.

MITRE ATT&CK® and ATT&CK® are registered trademarks of The MITRE Corporation.
