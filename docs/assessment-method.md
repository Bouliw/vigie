# How `vigie assess` computes its results

This page describes every rule `vigie assess` applies, so that a result can be
checked by hand. The page (HTML) and the `--format md,json` outputs run the same
rules; the tests compare them on the same inputs.

## 1. From the questionnaire to MITRE

Each control of the questionnaire has a maturity level on a scale from 0 to a
top (5 by default, `--scale` or the questionnaire's own range otherwise) and is
linked to MITRE mitigations (ATT&CK `M1032`, ATLAS `AML.M0020`) or, directly, to
techniques (`T1078`, `AML.T0051`).

A link always says where it comes from, and the people's links come first:

| Source | Made by | Confidence | Counts |
|---|---|---|---|
| `questionnaire` | an id written in the questionnaire | 100% | yes |
| `expert` | a links file (`--links`) or a decision in the page | 95% | yes |
| `library` | a mapping library exported from an earlier review | 100% | yes |
| `reference` | the official mapping of a framework control the control cites (NIST SP 800-53, CRI Profile, CIS Controls, CSA CCM), from the CTID Mappings Explorer | 80% (65% when a cited enhancement, such as AC-2(1), is read as its base control) | proposed |
| `wording` | the words of the control (`--map`, or the page's import) | 60% for a likely match, 35% for a possible one | proposed |

A technique or sub-technique named in words in a MITRE column ("Phishing for
Information", "Password Spraying") is resolved to its id (90%); a sub-technique
name several techniques share ("Local Account") is not guessed. A link is `proposed`, `validated` or `rejected`:
proposed and validated links count, rejected ones do not. When a control has a
link made by people (`questionnaire`, `expert`, `library`), its automatic links
(`wording`, `reference`) are set aside: they are kept and shown, but do not count
until someone validates one of them.

A link is a counter-measure, or *threat context* (`role` column `context`): an
expert relates the control to a threat without saying that it prevents it. Threat
context shows in **Why?** and in the agreement measure, and never changes a
level; the page can turn it into a counter-measure link when the control does
prevent the threat. People's links set the automatic ones aside one knowledge
base at a time: an expert's ATLAS links leave the ATT&CK proposals in place.

The review is done in the page (✓ and × on each link, *Validate all* for a cited
control) or in a links file: CSV, JSON or Excel, one link per row, with a
control, a target (an id or a MITRE name) and an optional decision (`validated`,
`rejected`, `Validé`, `Rejeté`, `Ne pas retenir`...). A column such as `Other
MITRE mitigation to add` adds validated expert links. The page exports the
reviewed links as a mapping library (JSON, read back with `--links`) or as CSV;
`--map` and `--links` also write `mapping-library.json` next to the report. Read
back on another run, a library reviews the links it names; a link the
questionnaire or Vigie made in that run never comes back on its own, and an
automatic link a person validated comes back as theirs (`library`). The page sets
automatic links aside, or brings them back, after every review, as the command
line does.

## 2. What MITRE counts as a counter-measure

ATT&CK and ATLAS list, for each technique, the mitigations that prevent it.
Vigie keeps that list with three adjustments:

- A technique counts its own mitigations. It counts its sub-techniques'
  mitigations only when MITRE lists none for the technique itself: otherwise a
  mitigation of one sub-technique (patching against one kind of brute force)
  would hinder the whole technique.
- `M1055` (Do Not Mitigate), `M1056` (Pre-compromise), `M1019` (Threat
  Intelligence Program) and `AML.M0042` are never counter-measures: they say
  what is coming, or that nothing can be done, but do not stop an attacker.
- A technique with no mitigation left is one MITRE deems impossible to prevent
  (most of Reconnaissance, many Discovery techniques): only detection counts.

**Expert convictions** (`--convictions`, or *Expert convictions* in the page)
add counter-measures MITRE does not list, each with its rationale, author and
version (the format is `src/vigie/assess/data/convictions.json`). They are off
by default, are marked as convictions wherever they show, and are recorded in
the trace when on.

## 3. From the controls to each technique

- **Mitigation level**: the level of the most mature rated control linked to
  it. Two controls on one mitigation do not average: the better one counts.
- **Technique level**: with the default rule (*Strongest*), the level of its
  most mature assessed counter-measure; with `--rule weakest`, the level of its
  least mature assessed counter-measure. Controls linked directly to the
  technique (or to one of its sub-techniques) count as one more counter-measure.
- **Status**, with the level `m` on a scale from 0 to `top`:

| Status | When |
|---|---|
| Facilitated | `m / top` below 40% |
| Partly hindered | from 40% to below 80% |
| Hindered | from 80% (4 on 0-5) |
| No prevention possible | MITRE lists no counter-measure, and no rated control is linked to the technique by a person (or by a validated link) |
| No control in place | MITRE lists counter-measures, but no control is linked to any of them |
| Not assessed | controls are linked, but none is rated |

"No prevention possible" and "No control in place" are different findings:
the first is a fact about the technique (detection is the only defense), the
second is a gap in the organization's controls.

## 4. The easiest path

For each stage of an attack, the path takes the technique an attacker would
find the easiest:

1. a facilitated technique, if there is one;
2. otherwise a technique no control can prevent;
3. otherwise the least hindered one, except that a stage is never shown as
   blocked while one of its techniques has no control in place or only unrated
   controls: nothing is known to stop the attacker there, so the path goes
   through that technique.

Among techniques of the same status the most exposed comes first, then the one
seen in the logs, then the most common (below). The path is *blocked* at the
first stage whose easiest technique is hindered. Each stage also lists the
techniques the controls hinder or partly hinder there, so a stage that only
detection can cover still shows what the controls achieve.

**Why?** on a stage or a technique opens the whole chain: the question, its
rating and the auditor's comments, the control, the link and who made it, the
MITRE mitigation and its page, the rule and the computation (`min(4, 4, 3) = 3
on 0-5, 60%: partly hindered`), and the resulting status.

## 5. Weights, the exposure index and the priorities

- **Weight** of a technique, for ranking: in ATT&CK, `1 + log2(1 + n)` where
  `n` is the number of groups, campaigns and software MITRE records using it;
  in ATLAS, 3, 2 or 1 for a realized, demonstrated or feasible technique, plus
  0.5 per case study (up to four).
- **Exposure index** of a knowledge base, from 0 to 100: the weighted mean of
  `1 - m / top` over its facilitated, partly hindered and hindered techniques,
  rounded half up. Techniques without a level (no prevention possible, no
  control, not assessed) are left out of the mean and counted apart.
- **What to raise first**: for each rated control below the hindered level, the
  facilitated techniques that raising it to that level would relieve. With
  `--rule weakest`, a technique counts only if raising that control alone is
  enough. Each relieved technique adds its weight, times 2 when it is on the
  easiest path, times 3 when it was seen in the logs, and times 0.5 when it
  belongs only to the stages before the compromise (Reconnaissance, Resource
  Development, AI attack adaptation). The twelve controls with the highest gain
  are listed.

## 6. Threat profiles and AI-augmented attacks

`--sector` keeps the ATT&CK techniques used by the groups whose MITRE
description names the sector (and by their campaigns); `--group` keeps those of
named groups. `--ai-offense` keeps, in ATLAS, the techniques where the attacker
uses AI, and counters each one through the ATT&CK techniques it speeds up
(`src/vigie/assess/data/ai_offense.json`).

## 7. Trace and reproducibility

Every report starts with a trace: the versions of Vigie, ATT&CK and ATLAS, the
rule, the threat profile, the SHA-256 of each input file (questionnaire, links,
convictions, baseline), the digest of each rule set used (wording rules,
detection rules, AI-augmented attacks profile, framework mappings), and the
fingerprint of the results: the SHA-256 of the results alone (the scale and
the rule; per knowledge base its version, index, counts, path, and the status,
level and controls of each technique; the priorities; each control's level and
links), without dates or free text. The same files
assessed the same way always give the same fingerprint; a change in the page
marks the trace as edited. `SOURCE_DATE_EPOCH` fixes the generation date, so
that two runs give byte-identical reports.

## 8. Measuring the automatic mapping

The page and the JSON report how far the automatic links can be trusted, from
the review alone:

- **Precision by source**: of the automatic links someone reviewed, the share
  kept (validated rather than rejected).
- **Agreement**: on the controls people linked themselves (counter-measures
  and threat context), the share of the techniques their links reach that the
  automatic links of the same control reach too.

Both are measured only on what was reviewed or mapped by people; with no review
the page says so rather than showing a number.

## 9. Limits

- At most 5,000 controls and 20 MB per questionnaire; 2,000 characters kept per
  comment; 20 MB per links file, 2 MB per convictions file. Framework controls are
  read from the first 8,000 characters of a control's text, at most 100 per control.
- The page reads a questionnaire the same way, but does not resolve technique
  names nor propose official framework mappings: run `vigie assess` for those.
- "Facilitated" rests on MITRE's mapping of mitigations to techniques. It says
  that a control gap leaves a known technique without its main counter-measure,
  not how likely an attack is, and a real attack does not go through every
  stage.
- Automatic links are a reading aid. Check them with someone who knows the
  controls before relying on the numbers.
