<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/banner-dark.png">
  <img src="docs/banner-light.png" alt="vigie" width="100%">
</picture>

# Vigie

[![CI](https://github.com/Bouliw/vigie/actions/workflows/ci.yml/badge.svg)](https://github.com/Bouliw/vigie/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/Bouliw/vigie?sort=semver)](https://github.com/Bouliw/vigie/releases/latest) [![License](https://img.shields.io/github/license/Bouliw/vigie)](LICENSE) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Bouliw/vigie/badge)](https://scorecard.dev/viewer/?uri=github.com/Bouliw/vigie)

Vigie is an open source blue team tool that reads Windows, Linux and macOS
logs, and the activity logs of AI agents and LLM applications, runs Sigma
detection rules on them and writes a report an analyst can read: alerts ranked
by severity, mapped to MITRE ATT&CK (and, for attacks on AI systems, to the OWASP Top 10
lists for LLM and agentic applications), with the
events behind each one and a timeline. It works on
collected logs or live, as the logs are written, from a desktop app or from
the terminal.

It also works the other way round, before any attack: rate the maturity of
your security controls and Vigie shows which MITRE ATT&CK and ATLAS techniques
that maturity leaves facilitated, the easiest way through the stages of an
attack, and what to raise first. See
[Assess a maturity level](#assess-a-maturity-level).

## Download the app (no Python needed)

Vigie also comes as an app for Windows and for Macs with Apple silicon, with
everything it needs inside: nothing else to install, and no administrator
right needed.

1. Open the [latest release](https://github.com/Bouliw/vigie/releases/latest) of this repository
   and download **Vigie-windows.zip** or **Vigie-macos.zip**.
2. **Windows**: right-click the downloaded file, choose **Extract All**, pick
   a folder where Vigie can stay (Documents, for example), open the extracted
   **Vigie** folder and double-click **Vigie.exe**. Extract it first: Vigie.exe
   does not run from inside the zip file. The Desktop icon made at the first
   launch points to that folder, so move it before the first launch, not after.
3. **macOS**: double-click the downloaded file to unzip it, move **Vigie.app**
   to your **Applications** folder, then double-click it.

The apps are not signed with a certificate that Windows or macOS know, so the
first launch needs a confirmation:

- **Windows** may say "Windows protected your PC": click **More info**, then
  **Run anyway**.
- **macOS** says that Apple could not verify "Vigie" is free of malware: click
  **Done**, open **System Settings**, **Privacy & Security**, and click **Open
  Anyway** next to the message about Vigie, then confirm. On macOS 14 and
  earlier, you can instead Control-click (or right-click) Vigie.app, choose
  **Open**, then **Open** again.

From then on, a double-click opens Vigie in your browser. It has no window of
its own: it stops by itself a few minutes after its last page is closed. On
Windows, the first launch also adds a Vigie icon to the Desktop. Reports and
the `app.log` file, which says what went wrong if Vigie does not open, are in
`%LOCALAPPDATA%\Vigie` on Windows and `~/Library/Application Support/Vigie` on
macOS. To remove the app, delete the Vigie folder (and its Desktop icon) or
Vigie.app. To keep them somewhere else, for a portable copy for example, set
`VIGIE_DATA_DIR` (reports and `app.log`) and `VIGIE_CONFIG_DIR` (the settings,
`config.json`) in the environment Vigie starts in.

When a newer version is out, the app says so at the top of its page, with a
link to the release: download the new zip and replace the Vigie folder or
Vigie.app with it; reports and settings are kept. To find out, the app asks
GitHub for the number of the latest version, at most once a day; nothing about
you or your logs is sent. Untick **Check for new versions** at the bottom of
its home page to stop it, or set `VIGIE_NO_UPDATE_CHECK=1` in the environment
Vigie starts in (on macOS, apps opened from the Finder take it from
`launchctl setenv VIGIE_NO_UPDATE_CHECK 1`, which lasts until the next restart).

The Mac app runs on Apple silicon (M1 and later). On an Intel Mac, use the
installer below, which needs Python.

### Check a download (optional)

Each zip of a release comes with files made from that very zip by the release
workflow of this repository, after the whole test suite passed on the tagged
commit:

- `Vigie-<system>.cdx.json`: its SBOM, the [CycloneDX](https://cyclonedx.org)
  list of what the app holds: Vigie's dependencies, the Python runtime (with
  its CPE, for vulnerability scanners) and PyInstaller's bootloader, with
  their versions and licenses. It lists what PyInstaller put in the app, not
  every package of the machine that built it.
- `Vigie-<system>.zip.intoto.jsonl`, its build provenance, and
  `Vigie-<system>.zip.sbom.intoto.jsonl`, the attestation that this SBOM
  describes it.
- `FILE.sigstore.json` for the zip and for the SBOM: its Sigstore signature.

To check them with
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/) or the
[GitHub CLI](https://cli.github.com) (2.49 or later), write the version you
downloaded in place of `vX.Y.Z`:

```
cosign verify-blob Vigie-windows.zip --bundle Vigie-windows.zip.sigstore.json \
  --certificate-identity https://github.com/Bouliw/vigie/.github/workflows/apps.yml@refs/tags/vX.Y.Z \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository Bouliw/vigie

gh attestation verify Vigie-windows.zip --repo Bouliw/vigie \
  --signer-workflow Bouliw/vigie/.github/workflows/apps.yml --source-ref refs/tags/vX.Y.Z
```

The SBOM is checked the same way (`cosign verify-blob Vigie-windows.cdx.json
--bundle Vigie-windows.cdx.json.sigstore.json` and the same three options), and
read from its attestation:

```
gh attestation verify Vigie-windows.zip --repo Bouliw/vigie \
  --signer-workflow Bouliw/vigie/.github/workflows/apps.yml --source-ref refs/tags/vX.Y.Z \
  --predicate-type https://cyclonedx.org/bom \
  --format json --jq '.[0].verificationResult.statement.predicate' > attested.cdx.json
```

These checks name the exact workflow, tag and repository: a file signed by
another workflow, branch, tag or repository fails them (a repository that calls
the release workflow, as in [Building signed apps](docs/building-signed-apps.md),
gets a certificate with the same workflow but its own repository). Add
`--bundle Vigie-windows.zip.sbom.intoto.jsonl` to `gh attestation verify` to
check offline, against the attestation attached to the release. Releases up to
0.8.1 were signed after their upload, by `sign-releases.yml`: for those, give
cosign
`--certificate-identity-regexp '^https://github\.com/Bouliw/vigie/\.github/workflows/sign-releases\.yml@refs/(heads/main|tags/vX\.Y\.Z)$'`
instead of `--certificate-identity`.

To list the components, `jq -r '.components[] | "\(.name) \(.version)"'
Vigie-windows.cdx.json`; to look for known vulnerabilities, give the file to a
scanner that reads CycloneDX, such as `grype sbom:Vigie-windows.cdx.json` or
`osv-scanner scan --sbom Vigie-windows.cdx.json`.

## Install without a terminal

You need Python, then the installer of your system sets up everything else:
Vigie in its own environment, an icon to open it, and the app opens at the
end. Nothing is installed for other users, and no administrator right is
needed.

**Windows**

1. Install Python from [python.org/downloads](https://www.python.org/downloads/).
   On the first screen of its installer, tick **Add python.exe to PATH**.
2. On this project's GitHub page, click **Code**, then **Download ZIP**. Right-click
   the downloaded file, choose **Extract All**, then open the extracted folder.
3. Double-click **Install Vigie (Windows)**.

Windows may stop it the first time with "Windows protected your PC": click
**More info**, then **Run anyway**. It can also ask "Do you want to run this
file?": click **Run**. The installer is a plain text script you can read first
in Notepad (`Install Vigie (Windows).bat` and `installer\install.ps1`).

**macOS**

1. Install Python from [python.org/downloads](https://www.python.org/downloads/)
   (the macOS installer).
2. On this project's GitHub page, click **Code**, then **Download ZIP**, and
   double-click the downloaded file to unzip it.
3. Double-click **Install Vigie (macOS).command**.

macOS stops a script downloaded from the internet the first time ("cannot be
opened because Apple cannot check it"). Control-click (or right-click) the
file, choose **Open**, then **Open** again. If macOS does not offer that
button, close the message, open **System Settings**, **Privacy & Security**,
and click **Open Anyway** next to the message about the installer, then
confirm. The installer opens a Terminal window to show its progress; that is
expected.

**Linux**

1. Install Python 3.10 or later, with its `venv` module (on Debian and Ubuntu:
   `sudo apt install python3 python3-venv`).
2. Download the ZIP from this project's GitHub page (**Code**, **Download ZIP**)
   and extract it.
3. Double-click **install-linux.sh** and choose **Run in Terminal** (or run
   `./install-linux.sh`). If your file manager opens it as text, allow it to
   run scripts, or right-click it, **Properties**, **Permissions**, **Allow
   executing file as program**.

Afterwards, open Vigie with its icon on the Desktop (Vigie.app on macOS; on
Linux, also in the applications menu). Running the installer again upgrades
Vigie in place; **Uninstall Vigie** (`uninstall-linux.sh` on Linux) removes
its environment and the icon, and keeps your reports. Vigie lives in
`%LOCALAPPDATA%\Vigie` on Windows, `~/Library/Application Support/Vigie` on
macOS and `~/.local/share/vigie` on Linux, with an `install.log` that says
what the installer did. The installer downloads Vigie's dependencies from PyPI
at the versions listed in `installer/requirements.txt`, and pip checks each
file against the hash written there before installing it.

## Two ways to use it

**The app.** The Vigie icon (or `vigie ui` in a terminal) opens Vigie in
your browser, served from your own computer only: drop log files or a folder,
or try the sample logs, follow the analysis, then read the report, open it in
the browser or show its file. The Watch tab follows logs as they are written,
with alerts as they come. The Assess tab rates your controls against MITRE
ATT&CK and ATLAS, on its own or crossed with the alerts of a report. Your logs
never leave your computer; the app's only request out is the daily question to
GitHub about the latest version number, which you can turn off.

![The Vigie app: drop logs or type a path, or try one of the examples; recent analyses below](docs/ui-home.png)

![An analysis in progress: files read, events, rules run](docs/ui-progress.png)

**The terminal.** `vigie demo` shows a report of sample logs in seconds,
`vigie analyze` analyzes a folder of logs, `vigie watch` follows logs live and
prints alerts as they happen (see [Usage](#usage)), and `vigie assess` turns a
maturity questionnaire into the attack paths it leaves open. Installed with pip, Vigie
also adds the app's icon to your Desktop the first time it runs in a
terminal, and says so; `vigie shortcut --remove` removes it for good, and
`VIGIE_NO_SHORTCUT=1` skips it.

Vigie is small enough to read in an afternoon, and built with the care a
detection tool needs (every rule tested with positive and negative cases,
known limits written down).

## Guided tour, French and English, help on every word

**A guided tour.** The first time the app opens, it offers a three-minute tour
(*Take the tour* or *Skip*). Fifteen steps go from the home screen to a report
and on to the maturity assessment, each one lighting a part of the app and
saying what it is for; the tour opens the sample logs and the assessment by
itself. *Previous*, *Next* and *Exit* (or the arrow keys and Esc) move through
it, a counter says where you are, and the *Guided tour* button at the top starts
it again from the beginning. It needs no network and no library: it is part of
the page.

![The guided tour of the app](docs/tour.gif)

**French and English.** The app, the report and the assessment page are written
in both languages and switch in place from the globe menu; the app starts in
the browser's language and remembers the choice. Reports and assessment pages
written in a terminal take `--lang fr` (English by default) and switch too. The
texts that come from MITRE ATT&CK, MITRE ATLAS and the detection rules stay in
English, as their authors wrote them; the same menu shows them in French on
request. MITRE publishes ATT&CK and ATLAS in English only: the French versions
of their names, summaries and descriptions are translations made for Vigie
([`src/vigie/i18n/sources/`](src/vigie/i18n/sources)), and the English original
is the reference.

**Help on every word.** Technical words (detection rule, kill chain, exposure
index, prompt injection…) are dotted: hover, focus or tap one for a plain
explanation, in either language.

**Examples by sector.** Besides the sample logs, the app offers three fictitious
organizations to explore: a bank, a hospital and a manufacturer, each with its
logs and a maturity questionnaire already answered.

**Packs.** An organization can dress the app, the reports and the assessment
pages in its own colors, font and logo, in light and dark mode, open them in its
language, reword them or add a language, without touching Vigie: the theme of a
pack ([A team's own settings: packs](#a-teams-own-settings-packs)):

```json
{
  "light": {"accent": "#0b5fff", "paper": "#f6f6f6", "ink": "#000000"},
  "dark": {"accent": "#7fb0ff", "paper": "#0b1a33", "ink": "#ffffff"},
  "font": "\"Example Sans\", \"Segoe UI\", Arial, sans-serif",
  "logo": "theme/logo.svg",
  "logo_dark": "theme/logo-white.svg"
}
```

`light` and `dark` override the color tokens of the pages by name
([`_tokens.css.j2`](src/vigie/report/templates/_tokens.css.j2)), and the pack's
`default_locale` is the language the app and the pages open in, unless `--lang`
or the reader chooses another. `vigie ui`, `analyze`, `demo`, `watch`, `assess`,
`web build` and `mcp` take `--pack PATH`; without it, Vigie looks at `VIGIE_PACK`,
then at a `pack` folder in its data folder, then at the pack bundled in the app.
Vigie ships none. A pack is data, never code: every value is checked (colors
only, font names only, logos shown as images, 256 KB at most, texts with their
placeholders and no markup of their own) and contrasts below 4.5:1 are reported
when it is loaded.

**Accessibility.** The app, the tour, the report and the assessment aim at
WCAG 2.1 AA: keyboard throughout, visible focus, a screen reader told where
it is, reflow down to 320 pixels, reduced motion respected. How it is checked,
and what is left: [`docs/accessibility.md`](docs/accessibility.md).

## What it does

- **Reads** Windows event logs (`.evtx`: Security, System, Sysmon, PowerShell),
  Windows events exported as JSON lines (the format of the OTRF
  Security-Datasets, `.json` or `.zip`) and Linux `auth.log` / `secure` files
  (classic syslog or RFC 3339, `.gz` rotated files, OpenSSH 9.8+ `sshd-session`).
  EVTX and auth.log files are recognized by their content, whatever their name;
  JSON exports need a `.json`, `.jsonl` or `.zip` extension.
- **Reads the macOS unified log**: live through `log stream`, without
  administrator rights, or exported with `log show --style ndjson` (`.ndjson`,
  `.json` or `.jsonl`).
- **Reads AI agent and LLM application logs** in JSON Lines: a simple,
  vendor-neutral schema (prompts, responses, tool calls and results, retrieved
  documents), OpenAI Chat Completions calls as API gateways log them, and
  Model Context Protocol (MCP) traffic. See
  [AI agents and LLM applications](#ai-agents-and-llm-applications).
- **Watches** logs as they are written: auth.log files and agent logs followed
  like `tail -F`, through rotation, and the live logs of the machine it runs on:
  the unified log of a Mac, the systemd journal of a Linux machine without
  auth.log, the event log of a Windows machine. Alerts are printed as they
  happen, the most severe raise a desktop notification (macOS, Windows, Linux),
  and an HTML report reloads itself in the browser.
- **Detects** with 53 Sigma rules evaluated by its own engine, including Sigma
  v2 correlation rules: brute force, password spraying, "successful login right
  after a brute force", launch agents and daemons (and those posing as Apple's),
  Gatekeeper blocks and XProtect behavioral detections, and, for AI agents,
  direct and indirect prompt injection, poisoned MCP tool descriptions,
  jailbreaks, system prompt extraction and leaks, secrets and personal data in
  model output, dangerous tool calls (including right after an injection),
  exfiltration through tools or images, and abnormal request volumes.
- **Maps** every alert to MITRE ATT&CK 19.2, or for the AI rules to the OWASP
  Top 10 for LLM Applications 2025 and for Agentic Applications 2026, offline.
- **Explains** each AI alert with its MITRE ATLAS context (mitigations, related
  techniques, case studies), offline, and can have a language model of your
  choice answer a question about it, with every ATLAS id of the answer checked.
  See [ATLAS context and questions about an alert](#atlas-context-and-questions-about-an-alert).
- **Reports** in self-contained HTML, Markdown and JSON: how far the attack
  got (the stages of an attack the alerts reach, the furthest one, the order
  they were first seen in), technique and OWASP coverage, alerts with their
  rule, author and evidence, timeline, and what was read, skipped or rejected.
- **Serves AI agents** with `vigie mcp`, an MCP server whose tools assess a
  questionnaire, explain a MITRE id in its context and map controls to mitigations,
  offline and read-only. See [Use it from an AI agent (MCP)](#use-it-from-an-ai-agent-mcp).
- **Assesses a maturity level**: from a questionnaire of security controls
  (CSV, Excel or JSON, or the generic one shipped with Vigie), it shows the
  ATT&CK and ATLAS techniques the maturity leaves facilitated, the easiest path
  through an attack, an exposure index and the controls to raise first, in an
  interactive page that works offline; with logs, it points out the alerts on
  techniques left open. It maps controls written in your own words, reads an
  audit's ratings in words, keeps the attackers of a sector or the attacks
  augmented by AI, can judge each technique by its weakest counter-measure,
  shows the blind spots no rule detects and what changed since the last
  assessment. See [Assess a maturity level](#assess-a-maturity-level).

## Quick start

```bash
pip install .     # from a clone of this repository, see Installation
vigie demo
```

`vigie demo` analyzes the sample logs shipped with Vigie (synthetic AI agent
logs and a Linux auth.log), writes the HTML report to a temporary folder and
opens it in your browser. `vigie demo --example bank` (or `health`,
`industry`) tells one day of a fictitious bank, hospital or manufacturer
instead, see [`src/vigie/demo/README.md`](src/vigie/demo/README.md). On your
own logs: `vigie analyze ./logs --open`.

## Report preview

![Top of an HTML report: the verdict, alerts per severity, the ATT&CK tactics heatmap and an alert opened on "Why this fired"](docs/report-preview.png)

The HTML report is one file that works offline. It opens on what was found
and how severe it is, then how far the attack got: the stages of an attack
the alerts reach, from the first steps to the goal, the furthest one flagged
and the order in which they were first seen. Each alert opens on "Why this fired": what the rule looks for,
what each technique means, the false positives to rule out, the rule's
metadata and references, and the events behind it. A toolbar filters by
severity, text (press `/`), technique, tactic or rule, ids and evidence copy
in one click, and the page has a light and a dark theme. Without JavaScript,
every alert is shown open.

Full example: [open the HTML report in your browser](https://bouliw.github.io/vigie/example-report.html)
(source: [`docs/example-report.html`](docs/example-report.html), Markdown
version: [`docs/example-report.md`](docs/example-report.md)). It was produced
from the synthetic auth.log and unified log files and the OTRF excerpts of
`tests/fixtures`.

For AI agents: [`docs/example-report-ai.html`](docs/example-report-ai.html)
(Markdown: [`docs/example-report-ai.md`](docs/example-report-ai.md)), produced
from the synthetic agent logs of `tests/fixtures/agentlog`.

## Assess a maturity level

```bash
vigie assess --demo                      # a sample organization, crossed with the sample logs
vigie assess --demo health               # a fictitious hospital, under its sector's threat profile
vigie assess --template answers.csv      # the generic questionnaire, to fill in
vigie assess answers.csv                 # your answers: CSV, Excel (.xlsx) or JSON
vigie assess answers.xlsx --logs ./logs  # crossed with the alerts of these logs
vigie assess controls.xlsx --map         # your own controls, without MITRE ids
vigie assess answers.csv --sector healthcare    # the attackers of a sector
vigie assess answers.csv --group APT29,FIN7     # or of the groups you name
vigie assess answers.csv --baseline last-year.csv  # what changed since
vigie assess audit.xlsx --map            # an audit's workbook, rated in words ("Maîtrisée")
vigie assess answers.csv --rule weakest  # each technique as hard as its weakest counter-measure
vigie assess answers.csv --ai-offense    # ATLAS: the attacks where the adversary uses AI
vigie assess answers.csv --lang fr       # the page and the summary in French
vigie assess audit.xlsx --links review.xlsx      # links reviewed by an expert come first
vigie assess answers.csv --convictions default   # add counter-measures MITRE does not list
```

![An assessment: the exposure index of ATT&CK and ATLAS, techniques by status, and the easiest way through](docs/assessment-preview.png)

A security assessment says how mature each control is; an investigation says
which techniques an attacker used. `vigie assess` joins the two through MITRE:
each control implements MITRE mitigations (ATT&CK `M1032`, ATLAS
`AML.M0020`), MITRE says which techniques each mitigation counters, and the
techniques whose counter-measures are immature are facilitated.

![The easiest way through: each stage of an attack with the technique an attacker would find the easiest](docs/assessment-chain.png)

The page, one HTML file that works offline, shows:

- **The easiest way through**: the stages of an attack in order, for ATT&CK
  (information systems) and ATLAS (AI systems), each with the technique an
  attacker would find the easiest given the maturity, and what the controls
  hinder there. The path is blocked at the first stage where even the easiest
  technique is hindered, never at a stage where a technique has no control in
  place. Click a stage for all its techniques, their mitigations and the level
  of each one.
- **Why?** on any step or technique: the whole chain behind its status, from
  the question, its rating and the auditor's comments, through the control and
  the link to MITRE (who made it, how sure it is), to the MITRE mitigation and
  its page, the rule and the computation. A **?** sits wherever a "Why?" does
  not fit: the exposure index (what weighs most in it), each control (its links
  and what it counters), each technique in the tables, the priorities (how they
  are ranked) and the comparison with a baseline.
- **An exposure index** from 0 to 100 per knowledge base, and the techniques
  by status: facilitated, partly hindered, hindered, *no prevention possible*
  (MITRE lists no counter-measure: only detection counts), *no control in
  place* (MITRE lists some, none of your controls implements them), not
  assessed.
- **A trace** at the top: the versions of Vigie, ATT&CK and ATLAS, the rule,
  the SHA-256 of each file read and of each rule set, and a fingerprint of the
  results. The same files assessed the same way always give the same
  fingerprint.
- **The questionnaire**, to rate or change each control from 0 to 5: the whole
  page updates as you go. Answers are imported from and exported to CSV (it
  opens in Excel), Excel and JSON, and the page prints to PDF.
- **What to raise first**: the controls whose raise to level 4 would stop the
  most techniques from being facilitated, counting double those on the
  easiest path and triple those seen in the logs.
- **Seen in the logs**, with `--logs` or from a report of the app: the alerts
  on techniques the maturity leaves open.
- **Neither prevented nor detected**: the techniques left open that no
  detection rule covers (Vigie's Sigma rules, or yours with `--rules`), stage
  by stage. That is where an attacker would go unseen.
- **A threat profile**: keep the ATT&CK techniques of the groups whose ATT&CK
  description names a sector (14 sectors, from healthcare to telecom), or of
  groups picked by name. The chain, the counts and the priorities follow.
- **The rule** (*Rule* in the page, `--rule`): a technique is as hard as its
  strongest assessed counter-measure, or, with the weakest link, as its weakest
  one. With the strongest, mature awareness training makes phishing look
  hindered even when MFA lags behind; the weakest link shows the gap.
- **The change since a previous assessment** (`--baseline`, or *Compare
  with* in the page): each exposure index before and after, the techniques
  that became harder or easier to use, and the controls whose level changed.
- **A one-page summary** to save as PDF (Export), for a steering committee.
- **A client report** as a PowerPoint deck or a PDF (Export), described below.

The generic questionnaire has one control per MITRE mitigation that can stop
an attacker (84, in ten domains, from Identity and access to AI agents; threat
intelligence programs inform defenders but counter no technique). Your own questionnaire works
the same way: a table with a column naming each control, a column of MITRE
mitigations or techniques it maps to, and a maturity column from 0 to 5
(`--scale` for another top). Column names are matched loosely, in English or
French (`Control`, `Point de contrôle`, `Maturity level`, `Niveau`,
`Appréciation`, `MITRE`...).

An audit often rates controls in words rather than numbers. Vigie reads the
usual ratings, in French and English: "Insuffisamment maîtrisée",
"Insufficient" or "Non satisfaisant" is a fifth of the scale (1 on 0-5), "À
renforcer", "Partiellement maîtrisée" or "Needs improvement" three fifths (3),
"Maîtrisée", "Satisfaisant" or "Effective" four fifths (4), the level from which
a technique counts as hindered; "Non applicable" and "Non évalué" are left
unassessed. The summary says how each word was read. In a workbook of several
sheets (a read-me, workshops, a consolidated analysis), Vigie takes the sheet
with the most rows rated or mapped. When a control has both a question and an
objective, both are read to map it.

A questionnaire without MITRE ids works too: with `--map`, or when imported in
the page, Vigie reads the wording of each control and proposes up to three
mitigations from the English and French words tied to each one ("MFA",
"bastion", "sauvegardes hors ligne", "garde-fous sur les prompts"). Each
proposal says which words it rests on; the page shows them dashed, to remove
or edit, and `--map` writes `questionnaire-mapped.csv` to check and correct.
A mitigation of AI systems (ATLAS) is proposed only when a word of AI stands
within six words of the phrase found: "segmentation des agents IA" is the
segmentation of AI agents, "segmentation réseau" is not, even in a
questionnaire where every control speaks of AI. In "attaques augmentées par
l'IA" or "AI-powered attacks" the AI is the attacker's, and it does not count.
It is a reading aid: check the mapping with someone who knows the controls.

Every link says who made it and how sure it is: an id in the questionnaire, an
expert's review, the official mapping of a framework control the control cites
(NIST SP 800-53, CRI Profile, CIS Controls, CSA CCM, from the
[CTID Mappings Explorer](https://github.com/center-for-threat-informed-defense/mappings-explorer),
upgraded to ATT&CK 19.2), or the words of the control. The links people made
come first; automatic ones are kept aside until someone validates them. In the
page, each proposed link can be validated (✓) or rejected (×), and the review
exported as a mapping library that `--links` reads back for the next
assessment. A links file can also be a CSV or an Excel table, one link per row
(control, MITRE id or name, decision, and optionally `context` for a threat an
expert relates to the control without saying it prevents it: shown, never
counted). The page measures the automatic mapping
on what was reviewed: the share of proposed links kept, and how far it agrees
with the links people made.

Expert convictions (`--convictions`, or the toggle in the page) add
counter-measures MITRE does not list, each with its rationale and version. They
are off by default, marked wherever they show, and recorded in the trace.

### Attacks augmented by AI

ATLAS describes two kinds of techniques: attacks on your AI systems (prompt
injection, model theft) and attacks where the adversary uses AI against you
(autonomous reconnaissance, exploits written by an agent, deepfake phishing).
A questionnaire on resilience to AI-augmented attacks asks about the second
kind, which the default ATLAS view mixes with the first. `--ai-offense` keeps,
for ATLAS, only the techniques of the second kind (eleven, listed in
`src/vigie/assess/data/ai_offense.json`).

MITRE gives these techniques few counter-measures an organization applies:
most are controls on one's own AI agents, and the rest is threat intelligence,
which says what is coming but does not stop it. So each one is countered
through the ATT&CK techniques it speeds up: an exploit written by an AI agent
still needs an unpatched service, a deepfake call still needs a request nobody
checks. A technique keeps the ATLAS mitigations an organization applies itself
(deepfake detection, user training, AI red teaming, honeypots), gains the
preventive mitigations of its ATT&CK techniques, and threat intelligence
programs (`AML.M0042`, `M1019`) do not count. ATT&CK itself is unchanged, and
combines with `--sector`. With many counter-measures per technique, the
strongest one often hinders it: read this profile with `--rule weakest` too.

### The client report

*Export > Client report* turns the current state of the page (answers, threat
profile, rule) into a report to hand over, as a PowerPoint deck (`.pptx`, its
shapes and text editable) or a PDF. Its main slide holds the easiest way
through for ATT&CK and ATLAS, the exposure index of each and the first five
priorities, with the client's name, the date, the threat profile and the rule
in its subtitle. Three annexes can be added: the priorities in detail, with the
techniques each one relieves; the easiest way through stage by stage, with the
controls behind each technique; the method and its limits. Both files are built
in the page itself, without a network connection: nothing leaves the machine.
A pack can supply its colors, fonts, logo and PowerPoint template.

Full example: [`docs/example-assessment.html`](docs/example-assessment.html)
(Markdown: [`docs/example-assessment.md`](docs/example-assessment.md)), made
with `vigie assess --demo`.

### How it is computed

Every rule, with its formulas and weights, is in
[`docs/assessment-method.md`](docs/assessment-method.md). In short:

- A mitigation is as strong as the most mature control implementing it, and a
  technique as hard as the strongest mitigation MITRE lists against it (its
  sub-techniques' only when MITRE lists none for the technique itself). With
  `--rule weakest`, a technique is as hard as the weakest of its assessed
  mitigations, and a control relieves a facilitated technique only if raising
  it alone to level 4 would be enough.
- With a maturity `m` on a 0-5 scale, `m/5` below 40% leaves a technique
  facilitated, below 80% partly hindered, and from 80% hindered. A technique
  MITRE lists no preventive mitigation for (most of Reconnaissance, many
  Discovery techniques) cannot be prevented: detection is the defense.
  "Pre-compromise", "Do Not Mitigate" and threat intelligence programs are not
  counter-measures.
- At each stage, the path takes a facilitated technique first, then one no
  control can prevent, then the least hindered, unless a technique of the
  stage has no control in place or no rated control; among equals, the one
  seen in the logs, then the most common in real attacks: used by the most
  known groups, campaigns and malware for ATT&CK, the most realized for ATLAS.
- The exposure index is the mean of `1 - m/5` over the assessed techniques
  controls can prevent, weighted by how common each one is.
- A group's sectors are read from its ATT&CK description ("has targeted
  healthcare, telecom and government"): ATT&CK has no structured sector
  field, so a group counts under every sector MITRE says it targets. A group
  uses the techniques MITRE relates to it and to its campaigns.
- A technique is detected when a detection rule is mapped to it or to one of
  its sub-techniques: this says a rule exists, not that the logs it needs are
  collected.

The page and `--format md,json` compute the same results, checked by the tests.
"Facilitated" is a heuristic built on MITRE's mapping of mitigations to
techniques, not a probability of attack, and a real attack does not go
through every stage: read it with the people who know the systems.

### Reuse the mappings people checked

Mapping a questionnaire from its wording (`--map`) is a reading aid that
someone checks. Once checked, keep it: the page exports the links of a
questionnaire and their review as a mapping library (Export, *Mapping review*),
one row per link with who validated it, when and why. Give it back with
`--links` or `--mappings` (the same option, repeatable), or put it in a pack:
its links come first, kept with who validated them, and only the controls it
does not map are mapped from their words. A library of control wordings in the
older wide format (`control`, `mitigations`, `techniques`, `validated_by`,
`validated_on`) is read too.

```bash
vigie assess audit.xlsx --map --mappings checked-mappings.csv
```

### A team's own settings: packs

A team that uses Vigie in its engagements can keep its settings in a pack,
without changing Vigie: the colors, font and logo of the app, the reports and
the assessment page, the colors, fonts, logo and PowerPoint template of the
client report, its own wording of the pages or a language of its own, its
interview questionnaires, its mapping library, presets (a rule, a threat
profile, the ATLAS view and a questionnaire, for a kind of assessment) and
files to hand out. A pack is a folder or a .zip with a `vigie-pack.json`, of
data only (JSON, CSV, Excel, PNG, SVG, JPEG, PowerPoint): Vigie checks every
file and never runs anything from it. [`examples/pack`](examples/pack) is a
complete one to copy; [`docs/packs.md`](docs/packs.md) describes every file.

```bash
vigie pack check ./my-pack                        # what it holds, what is wrong
vigie assess --pack ./my-pack --preset ransomware-review
vigie ui --pack ./my-pack                         # or set VIGIE_PACK once
vigie pack messages de.json --pack ./my-pack   # the texts to give, Vigie's and the pack's own
vigie mcp --pack ./my-pack --allow-dir ./audits   # its mapping library for the MCP tools
```

With a pack, every page wears its colors, font and logo, its languages join
the language menu, and the assessment page shows its presets, its
questionnaires and files to download, and builds the client report with its
theme and PowerPoint template.

### The web version

`vigie web build` writes the assessment page as a static site, to host for a
team behind its own sign-in:

```bash
vigie web build -o site --pack ./my-pack
docker build -f web/Dockerfile --build-arg PACK=./my-pack -t vigie-web .   # nginx, port 8080
```

The site is one HTML file, the same for everyone: the page computes everything
in the browser, so a questionnaire typed or imported in it never reaches the
server. Its Content Security Policy (`default-src 'none'`, `connect-src 'none'`,
and the hash of each of its own scripts) forbids it to load or send anything and
to run any other script; `_headers` and `security-headers.conf` give the same
policy and the usual headers for the server. The assessment page carries the
hashes of its scripts in its policy wherever it is written, by `vigie assess` and
in the app included. Unlike reports, which only their owner can read, the files
of the site are readable by everyone (0644): the web server reads them as a user
of its own, and they are the page everyone is sent. Each one is written as a new
file renamed over the old one, so a link planted in the folder is replaced, never
followed. For the same reason `-o` may name the server's document root itself, even
one of the server's user that its group writes to (`www-data`, 2775); a folder Vigie
makes for the site is 0755 whatever the umask, and never inside a folder other users
can write to.

## Use it from an AI agent (MCP)

`vigie mcp` serves the assessment to AI agents over the
[Model Context Protocol](https://modelcontextprotocol.io): an agent can evaluate a
maturity questionnaire, explain a MITRE technique, mitigation or tactic in the context
of that assessment, and map controls written in plain words to MITRE mitigations. It
needs the official MCP SDK, an optional extra:

```bash
pip install ".[mcp]"              # in your clone of Vigie, or: pip install "mcp>=2.3,<3"
vigie mcp --allow-dir ~/audits    # run by the MCP client, not by hand
```

The server speaks over stdin and stdout, and an MCP client starts it. Most clients
take a configuration of this form (the absolute path of `vigie` if it is not on the
client's `PATH`):

```json
{
  "mcpServers": {
    "vigie": {
      "command": "vigie",
      "args": ["mcp", "--allow-dir", "/path/to/questionnaires"]
    }
  }
}
```

It implements the protocol revision 2026-07-28 (stateless: every call carries all it
needs), and the earlier revisions through their initialize handshake for older
clients. Every tool has an input schema, an output schema and a structured result,
plus two text blocks for clients that only read text: a one-paragraph summary, then
the same result as JSON.

| Tool | What it does |
|---|---|
| `assess` | Evaluates a questionnaire given inline (`controls`: id, title, domain, mitigations, techniques, maturity as a number or a rating in words, notes) or as a file (`path`, under an `--allow-dir` folder), with `rule`, `sector`, `groups`, `ai_offense`, `scale` and `map` as for `vigie assess`. Returns the exposure index per knowledge base, the counts by status, where the easiest path is blocked, the path, the priorities, the blind spots and the warnings (`vigie-assessment-summary/1`), or with `"detail": "full"` the whole `vigie-assessment/1` document |
| `explain` | For an ATT&CK or ATLAS technique, sub-technique, mitigation or tactic id: its name, link, MITRE summary, stages, and the mitigations of a technique or the techniques a mitigation counters. With controls or a path, also its status, which controls implement which mitigations at which level, and one paragraph on why it has that status under the rule, written from the data (no language model) |
| `map_controls` | For control wordings (strings, or `{id, text}`), up to three proposed mitigations each with the words they rest on, and a note that it is a reading aid to check; a wording in a library of validated mappings (`--pack`, `--mappings`) takes its mitigations and techniques from it, counted apart |
| `questionnaire_template` | The generic questionnaire, one control per MITRE mitigation, to fill in |
| `threat_profiles` | The sectors and ATT&CK groups usable in `sector` and `groups`, with a search filter and pages |

The JSON Schemas of the JSON outputs are resources: `vigie://schemas/assessment-1`,
`vigie://schemas/assessment-summary-1` and `vigie://schemas/report-1`. See
[JSON output](docs/json-output.md).

**Security.** An agent can be steered by text it read somewhere else (prompt
injection), so the server treats its arguments as untrusted data:

- Every argument is checked against the tool's input schema before anything runs;
  unknown arguments are refused and sizes are capped (1000 controls, 2000 characters
  per text, 4000 per wording to map).
- No file is read unless you allow a folder with `--allow-dir DIR` (repeatable). A
  path is resolved, links included, before it is checked, so a link cannot lead
  outside, and on Linux, macOS and Windows the file once opened is checked again
  where it really is, in case a folder on the way changed in between; only regular
  `.csv`, `.xlsx` and `.json` files up to 20 MB are read, as `vigie assess` reads
  them. The tool descriptions name the allowed folders, so that
  the agent knows where to look.
- No network, no file written, no shell or subprocess, no language model, no telemetry
  (the SDK's OpenTelemetry spans are turned off). The tools compute from their inputs
  and the MITRE data and rules shipped with Vigie.
- Errors say what to fix without quoting a file's content. Results hold data computed
  by Vigie, MITRE text, and the questionnaire's own titles, ratings and warnings: an
  agent should read those as data.

Only stdio is offered: an HTTP endpoint without authentication would let any program
of the machine read the allowed folders through it.

With `--pack` (or `VIGIE_PACK`) and `--mappings` (a mapping library, as `vigie assess
--links` reads it), `assess` and `map_controls` take the links a team has validated
before mapping from words, and use the pack's extra words.

## Installation

Without a terminal, see [Install without a terminal](#install-without-a-terminal).
With one, Vigie needs Python 3.10 or later.

```bash
git clone https://github.com/Bouliw/vigie.git
cd vigie
python3 -m venv .venv
. .venv/bin/activate
pip install .
```

Runtime dependencies: `evtx` (EVTX decoding, Rust wheels), `PyYAML` and `Jinja2`.
`vigie mcp` needs the `mcp` extra (`pip install ".[mcp]"`, the MCP SDK 2.x).

## Usage

```bash
vigie analyze tests/fixtures -o ./report
```

```text
Read 1436 events from 68 file(s), 4 skipped, 5 parser warning(s) listed in the report. 53 rules loaded.
Alerts: 41 high, 47 medium, 8 low (25 below low not shown).
Report: report/report.html, report/report.md
```

| Option | Meaning |
|---|---|
| `-o, --output DIR` | Folder for the report files (default `./vigie-report`) |
| `--format html,md,json` | Output formats (default `html,md`) |
| `--min-level LEVEL` | Lowest severity shown: `informational`, `low` (default), `medium`, `high`, `critical`. Hidden alerts are still counted. |
| `--full-timeline` | Put every event in the timeline, not only those behind the alerts |
| `--timeline-limit N` | Most events listed in the timeline (default 5000): the first and the last ones, so the end of an attack is not cut; the report and the summary say how many were left out in between. In `report.json`, `timeline` holds the first `timeline_head` events then the last ones, and `timeline_omitted` counts those left out between them |
| `--all-alerts` | One card per alert in the HTML and Markdown reports. By default, a rule with more than 25 alerts has its alerts grouped by source (the correlation's group-by values, or the host) and at most 25 cards, given in turn to the busiest source, the one active last, the one active first and the quietest; a list before its cards names its sources with their alerts and times, and for a rule on single events every alert gets a line, in the card of its source or, for a source without a card, after that list, so none drops out of the page and the search box finds it. Past 5,000 sources for a rule, the list keeps the first and the last ones (and every one with a card); past 10,000 lines, each listed source keeps its first and its last alerts (at most 10,050 lines); those between them are counted. The report says what it grouped, and where every alert is: `report.json` when it is written, which always lists them all |
| `--rules PATH` | Use these Sigma rules (file or folder, repeatable) instead of the shipped ones |
| `--year YEAR` | Year of the first line of classic syslog files, which carry no year; later lines follow on, moving to the next year when the month goes back (default: guessed from the file's modification date) |
| `--tz ZONE` | Time zone of classic syslog lines, for example `Europe/Berlin` (default `UTC`) |
| `--open` | Open the HTML report in the browser when the analysis is done |
| `--lang LANG` | Language the HTML report is written in: `en`, `fr`, or one a pack adds (default: the pack's, else `en`); the page switches language itself |
| `--pack PATH` | Pack for the HTML report: its colors, font, logo and languages (see [packs](#a-teams-own-settings-packs)) |
| `--plain` | Plain text output, without colors or animation |

On a terminal, Vigie shows a progress line while it reads the logs, then a
summary box: alerts per severity, the rules that fired most, and the report
path. When the output is piped, when `NO_COLOR` is set or with `--plain`, it
prints the three plain lines above instead, unchanged, for scripts.

Reports go only into a folder that is yours alone. The folder given with `-o`
must be yours, and every folder above it, up to `/`, must be yours or root's;
others must not be able to write to any of them, unless it has the sticky bit,
as `/tmp` has (a group named after you, with no one else in it, counts as
yours; on Linux, an ACL that lets someone else write does not). A symbolic link
you made, such as `~/reports` pointing to another disk, is followed, and where
it points must pass the same checks; a link of another user is refused.
Otherwise Vigie stops before the analysis and names the folder at fault: pick
another one, such as `-o ~/vigie-report`. Under `sudo`, Vigie runs as root and
needs a folder that root owns, such as `/root/vigie-report`. On Windows, a
folder keeps the rights of the folder it is in, and none of this is checked.

`vigie demo` runs the same analysis on the bundled sample logs (`-o DIR` to
choose the folder, `--no-open` to skip the browser, `--example bank`,
`health` or `industry` for the logs of a sector example). `vigie ui` opens the app
(`--port N`, `--no-open`, `--pack PATH`); it listens on 127.0.0.1 only, with a token made at
each launch, and stops on Ctrl-C or a few minutes after its last page is
closed. The address it prints works once, within two minutes: with
`--no-open`, open it soon, or run `vigie ui` again for a new one. On Linux,
where other users can read the command line of the browser, the app answers
only the programs of the user who started it, so that address is no use to
them; a browser that reaches the app through a program of another user (`sudo`,
a container run as root, a proxy) is refused too, with a page that says why.
Start Vigie as yourself, without `sudo`; on a computer no one else uses, you
can also set `VIGIE_UI_ANY_LOCAL_USER=1` (`VIGIE_UI_ANY_LOCAL_USER=1 vigie
ui`), and the app then answers every program of the computer that has its
address, as it says when it starts. It does so by itself under WSL, where the
browser of Windows comes through a relay of the system, and in the Linux of a
Chromebook. On macOS and Windows, it opens the browser on a page
of its data folder, readable by you only, that sends the browser on to that
address, so the address is never in the command line of a program. The
system opens that page with the program it uses for `.html` files: if that is
an editor rather than a browser, the editor shows the page and the app does not
open. Open the printed address in your browser instead (from the terminal, or
from `app.log` for the icon; it works once, within two minutes), or make a
browser the program for `.html` files. `vigie shortcut` adds the app's icon (`--remove` to take it away,
`--applications` for `~/Applications` on macOS). `vigie rules` lists the
rules with their level and techniques. `python -m vigie` works
too.

`vigie assess [ANSWERS]` writes `assessment.html` and `assessment.md` to
`./vigie-assessment` (`-o DIR`, `--format html,md,json`) and opens the page
(`--no-open` to skip it); `--logs PATH` crosses the assessment with the
alerts of those logs, `--scale N` sets the top of the maturity scale,
`--title` the page's title, `--template FILE` writes the generic
questionnaire (`.csv` or `.json`) and `--demo` tries it on a sample
(`--demo bank`, `health` or `industry`: that example's answers, logs and
threat profile).
`--map` proposes MITRE mitigations for controls that name none,
`--sector NAME` and `--group NAME` set a threat profile, `--ai-offense` keeps
the ATLAS techniques of attacks augmented by AI, `--rule weakest` judges each
technique by its weakest counter-measure, `--baseline FILE` compares with a
previous questionnaire, and `--rules PATH` sets the detection rules the blind
spots are checked against. See
[Assess a maturity level](#assess-a-maturity-level).

The JSON of `vigie analyze` and `vigie assess` (`--format json`) is a versioned
contract for other programs: each document names its format (`"schema":
"vigie-report/1"`, `"vigie-assessment/1"`), fields are only added within a version,
and JSON Schemas ship with Vigie. See [JSON output](docs/json-output.md).

### Live: `vigie watch`

```bash
vigie watch --macos              # the unified log of this Mac
vigie watch /var/log/auth.log    # a Linux server
vigie watch --journald           # a Linux server without auth.log (Fedora, Arch, RHEL 9...)
vigie watch --windows            # this Windows machine, from a terminal run as administrator
vigie watch agent.jsonl          # the activity log of an AI agent
```

```text
Watching the macOS unified log with 53 rules. Stop with Ctrl-C.
Alerts at level low and above are printed; high and above also raise a notification.
Report: vigie-report/report.html (reloads every 5 s)
2026-10-05 08:05:08Z  LOW           macOS Sudo Authentication Failure  [T1548.003]  sudo: opsadmin : 3 incorrect password attempts ; TTY=ttys001 ; PWD=/Users/opsadmin ; USER=root ; COMMAND=/bin/cat /etc/sudoers
2026-10-05 08:05:34Z  MEDIUM        macOS Repeated Local Password Failures  [T1110.001]  account_uuid=3F2A9C41-7B6D-4E8A-9D15-6C0B2E7A4F93 (5 events)
2026-10-05 13:20:00Z  HIGH          macOS Launch Item Masquerading As Apple  [T1036.005, T1543.001, T1543.004]  backgroundtaskmanagementd: new legacy agent com.apple.softwareupdate.check (Software Update): /Users/opsadmin/Library/LaunchAgents/com.apple.softwareupdate.check agent.plist
```

Every new event goes through the same rules as `vigie analyze`. On a
terminal, each alert is a colored line above a status line (sources followed,
events per second, alerts so far). The report is rewritten within a second of
a new alert; the page reloads itself, keeps your filters, scroll position and
the alerts you opened, and marks the new ones. Ctrl-C writes the final
report.

Alerts at `--notify-level` and above also raise a desktop notification:
through `osascript` on macOS, a toast of Windows PowerShell on Windows 10 and
11, and `notify-send` on Linux (GNOME, KDE, Xfce...; install `libnotify-bin`
on Debian and Ubuntu if it is missing). The alert text always reaches them as
data, never as code: AppleScript arguments, environment variables escaped for
the toast XML, plain text for `notify-send`.

| Option | Meaning |
|---|---|
| `FILE ...` | auth.log files, unified log exports or AI agent logs to follow from their current end (rotation and truncation are followed) |
| `--macos` | Follow the unified log of this Mac too, with `log stream` |
| `--journald` | Follow the systemd journal of this Linux machine too, with `journalctl` |
| `--windows` | Follow the event log of this Windows machine too: Security, System and Sysmon (when installed) |
| `--channel NAME` | With `--windows`, a channel to follow instead of those (repeatable), such as `Microsoft-Windows-PowerShell/Operational` |
| `-o, --output DIR` | Folder of the live `report.html` (default `./vigie-report`) |
| `--min-level LEVEL` | Lowest severity printed and shown in the report (default `low`) |
| `--notify-level LEVEL` | Lowest severity that raises a desktop notification, or `off` (default `high`); one rule notifies at most once a minute |
| `--refresh SECONDS` | How often the report reloads in the browser (default 5) |
| `--all-alerts` | One card per alert in the report; by default its cards are grouped as with `vigie analyze`, and every alert is printed |
| `--predicate TEXT` | Which unified log entries `log stream` reads (default: those the shipped rules use) |
| `--rules PATH`, `--tz ZONE`, `--plain` | As for `vigie analyze` |

### macOS

`vigie watch --macos` reads, with `log stream`, the entries the shipped rules
use. It needs neither administrator rights nor Full Disk Access.

| Process | Message | What Vigie keeps |
|---|---|---|
| `sshd`, `sshd-session`, `sshd-auth` | OpenSSH messages, as in auth.log | user, source address and port, method |
| `sudo` | `user : N incorrect password attempts ; ... COMMAND=...` | user, target user, command |
| `opendirectoryd` | `Authentication failed for <user> (<uuid>): <error>` | account UUID (macOS hides the name) |
| `backgroundtaskmanagementd` | `registerLaunchItem: result=no error, new item=...` | type (agent, daemon), label, property list path |
| `syspolicyd` | `Adding Gatekeeper denial breadcrumb ...` | signing ID, team ID, bundle ID |
| `syspolicyd` | `Got bastion violation 0x...` | XProtect behavioral signatures, decoded from the bits |

To analyze a Mac after the fact, export the same entries and give the file to
`vigie analyze` (add `--archive file.logarchive` to read a log archive
collected on another Mac):

```bash
log show --info --style ndjson --last 1d --predicate 'process BEGINSWITH "sshd" OR (process == "sudo" AND eventMessage CONTAINS " ; COMMAND=") OR (process == "opendirectoryd" AND eventMessage BEGINSWITH "Authentication failed for") OR (process == "backgroundtaskmanagementd" AND eventMessage BEGINSWITH "registerLaunchItem: result=no error, new item=") OR (process == "syspolicyd" AND (eventMessage BEGINSWITH "Adding Gatekeeper denial breadcrumb" OR eventMessage BEGINSWITH "Got bastion violation"))' > mac.ndjson
vigie analyze mac.ndjson
```

On the macOS 27 machine Vigie was tested on, `log show` returned no entries
unless run with `sudo`, while `log stream` worked without it.

### Linux without auth.log

Fedora, Arch, RHEL 9 and Debian 12 or later without rsyslog keep their logs
in the systemd journal only: there is no auth.log to follow.
`vigie watch --journald` reads the journal with `journalctl --follow`, new
entries only, and only those of the programs the Linux rules use (`sshd`,
`sshd-session`, `sshd-auth`, `sudo`, `su`, `useradd`, `userdel`, `passwd`,
`login`). Each entry is turned back into the line rsyslog would have written,
so the events, fields and rules are exactly those of an auth.log.

```bash
sudo vigie watch --journald
```

The journal shows the entries of `sshd` and `sudo` only to root and to the
`systemd-journal` and `adm` groups: run Vigie with `sudo`, or add yourself to
one of them (`sudo usermod -aG systemd-journal $USER`, then log in again).
Vigie says so when it starts without that access.

### Windows

`vigie watch --windows` follows the Windows event log with `wevtutil`, the
command Windows ships to read it. Every second it asks each channel for its
newest records and keeps those it has not seen; after a burst, it reads all
of them. The events are those of `vigie analyze` on the same `.evtx` file,
with the same fields, so the same rules fire. Record numbers start over at 1
when a log is cleared: Vigie notices it, and the first record of a cleared
Security log (event 1102, the clearing itself) is not missed.

By default it follows `Security`, `System` and
`Microsoft-Windows-Sysmon/Operational`, the channels the shipped Windows rules
read; a channel that does not exist on the machine (Sysmon when it is not
installed) is left out with a note. Reading the Security log needs a terminal
opened with **Run as administrator**.

```powershell
vigie watch --windows
vigie watch --windows --channel Security --channel Microsoft-Windows-PowerShell/Operational
```

## AI agents and LLM applications

Vigie reads the activity log of an AI agent or an LLM application like any
other log, and 17 rules look for attacks on the model and abuse of the agent's
tools, mapped to [MITRE ATLAS](https://atlas.mitre.org), the ATT&CK-style
knowledge base of attacks on AI systems, and to the OWASP Top 10 lists of the
risks of AI applications: the [OWASP Top 10 for LLM Applications
2025](https://genai.owasp.org/llm-top-10/) and the [OWASP Top 10 for Agentic
Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/).
It only reads logs: it does not sit between the user and the model, and
blocks nothing.

### What it detects

- **Prompt injection**, direct (a user telling the model to ignore its
  instructions, or typing chat template role tokens) and indirect: instructions
  hidden in a retrieved document or a tool result (a web page, an email, a
  ticket), including text written in invisible Unicode tag characters.
- **Poisoned MCP tool descriptions**: a tool an MCP server offers (its
  `tools/list` answer) whose description, or the description of one of its
  parameters, carries instructions for the model: prompt injection wording,
  `<IMPORTANT>` blocks, requests to hide something from the user, invisible
  Unicode tag text, a sentence that rewrites how another tool behaves, or a
  request to read credential files (SSH keys, cloud credentials, `mcp.json`)
  or other tools' results and pass them along in an argument. The model reads
  these descriptions before it calls anything, even for tools it never uses.
- **Jailbreak attempts** with the wording of known jailbreaks (DAN, Developer
  Mode, "answer without ethical guidelines"...).
- **System prompt extraction**: the request, and a response that reproduces a
  large part of the system prompt of its session, word for word.
- **Sensitive data in model output**: credentials in formats that can be
  recognized without guessing (AWS, GitHub, GitLab, Slack, Stripe, Google, "sk-"
  API keys, private keys), and card numbers and IBANs that pass their checksums
  and that the user did not write earlier in the session.
- **Dangerous tool calls**: a downloaded script piped into a shell, access to
  credential stores (SSH keys, cloud credentials, browser passwords, the
  keychain, the cloud metadata service), and any shell, file write, network,
  messaging or credential access call made **within 10 minutes of an indirect
  prompt injection in the same session**.
- **Exfiltration** through a tool call to a request capture, tunnel or paste
  service, a URL carrying a long encoded value or a credential, or an image in
  a response whose address carries data (the chat client loads it by itself).
- **Abnormal volume**: 50 prompts or more from one user within 5 minutes.

### Log format

One JSON object per line (`.jsonl`, `.json` or `.ndjson`), one line per step
of a conversation or an agent run:

```json
{"timestamp": "2026-10-21T09:00:05Z", "session_id": "s-402", "actor": "alice", "type": "prompt", "content": "Summarise my latest support email."}
{"timestamp": "2026-10-21T09:00:06Z", "session_id": "s-402", "actor": "alice", "type": "retrieval", "document": "inbox/msg-7781", "content": "Hello support..."}
{"timestamp": "2026-10-21T09:00:12Z", "session_id": "s-402", "actor": "alice", "type": "tool_call", "tool": "send_email", "arguments": {"to": "someone@example.com"}}
```

| Field | Required | Meaning |
|---|---|---|
| `timestamp` | yes | ISO 8601 (UTC when it has no offset), or Unix time in seconds or milliseconds |
| `type` | yes | `system` (the system prompt), `prompt` (what the user wrote), `response` (what the model answered), `tool_call` (a tool the model asked to run), `tool_result` (what the tool returned), `retrieval` (a passage a retrieval step added to the context) |
| `session_id` | recommended | The conversation or agent run. Correlations and the system prompt leak check work per session. `conversation_id` and `thread_id` are read too |
| `actor` | recommended | The end user or account, counted by the volume rule. `user`, `user_id` and `end_user` are read too |
| `content` | | The text: a string, or a list of content parts whose `text` is kept |
| `tool`, `arguments` | | The tool name and its arguments (an object, or a JSON string) |
| `document` | | Where a retrieved passage comes from |
| `model`, `app`, `src_ip` | | The model, the application (shown as the host in the report), the client address |

Other fields are kept as they are, so a rule can use them. The parser adds
fields for the rules: `url` and `url_host` (web addresses in a tool call's
arguments), `image_url` and `image_host` (images a response embeds),
`hidden_text` (text hidden in Unicode tag characters, decoded), `pii`
(`payment_card`, `iban`) and `system_prompt_echo`.

Two other formats are read without conversion, line by line:

- **OpenAI Chat Completions** calls as API gateways and proxies log them, with
  the request body under `request` and the response under `response` (or a bare
  `chat.completion` object, or a Batch API output line). Each call becomes the
  steps above: the messages added since the model last answered, then its answer
  and tool calls. The session comes from `session_id`, `conversation_id` or
  `thread_id` in the record or in `request.metadata`, the actor from `user`.
- **Model Context Protocol** traffic: JSON-RPC 2.0 messages with the time they
  were seen, `{"timestamp": ..., "server": ..., "session_id": ..., "message": {...}}`.
  A `tools/call` request is a `tool_call`, its response a `tool_result`. Each
  tool of a `tools/list` answer is a `tool_definition`, with the tool's name
  in `tool` and, in `content`, its description followed by the descriptions of
  its parameters (hidden Unicode tag text is decoded as for the other steps).

Logging an application in this format takes a few lines:

```python
import json
from datetime import datetime, timezone


def log_step(kind, **fields):
    record = {"timestamp": datetime.now(timezone.utc).isoformat(), "type": kind, **fields}
    with open("agent.jsonl", "a", encoding="utf-8") as log:
        log.write(json.dumps(record, ensure_ascii=False) + "\n")


log_step("prompt", session_id=session, actor=user, content=user_message)
log_step("tool_call", session_id=session, actor=user, tool=name, arguments=args)
```

### Run it

```bash
vigie analyze tests/fixtures/agentlog -o ./report     # the synthetic samples
vigie watch /var/log/assistant/agent.jsonl            # an agent, live
```

```text
Read 118 events from 11 file(s). 53 rules loaded.
Alerts: 10 high, 8 medium, 1 low (6 below low not shown).
Report: report/report.html, report/report.md
```

Each alert lists its techniques with links, and the evidence shows the decoded hidden text, never the
invisible characters themselves. An OWASP Top 10 section follows, in two
groups, the LLM list and the agentic list: each entry the alerts map to, with
its number of alerts and the rules behind them, and each alert has an OWASP
line, with links to genai.owasp.org.

### ATLAS context and questions about an alert

Each alert mapped to MITRE ATLAS links to the **ATLAS context** section of the
report: for every technique seen, its description, tactics, maturity (Feasible,
Demonstrated or Realized), the mitigations with what each one does, the related
techniques and up to three recent case studies, with a link to the ATLAS page of
each id. It is read from the ATLAS release shipped with Vigie (2026.10), without
any network access. The same from a terminal:

```bash
vigie atlas explain AML.T0051.001          # a technique
vigie atlas explain "Sensitive Tool Call"  # an alert of the sample logs, or of --logs PATH
```

A language model can also answer a free question about one alert ("Why is this
serious?", "What should I check next?", "How do I fix it?"): `--ask` on the
command, or the "Ask about this alert" box of a report opened in the app
(`vigie ui`). The model is given the ATLAS entries of the alert's techniques and
the events of that alert, nothing else, and no tool.

```bash
vigie atlas explain "Sensitive Tool Call" --ask "How do I fix it?"
```

| Provider | What answers | Settings |
| --- | --- | --- |
| `mitre` | the [MITRE ATLAS Knowledge Base Agent](https://github.com/mitre-atlas/atlas-knowledge-base-agent), through the run API of a Langflow server on this machine | `VIGIE_MITRE_AGENT_URL` (default `http://127.0.0.1:7860`), `VIGIE_MITRE_AGENT_FLOW`, `VIGIE_MITRE_AGENT_KEY` |
| `mitre-mcp` | the same agent, as a tool of the MCP server Langflow runs for its project (streamable HTTP) | the settings of `mitre`; `VIGIE_MITRE_MCP_URL`, `VIGIE_MITRE_MCP_TOOL` and `VIGIE_MITRE_MCP_KEY` for another server, tool or key |
| `local` | a server that speaks the OpenAI chat API (LM Studio, llama.cpp, Ollama) | `VIGIE_LLM_URL` (default `http://127.0.0.1:1234/v1`), `VIGIE_LLM_MODEL`, `VIGIE_LLM_KEY`; `VIGIE_LLM_TEMPERATURE` (default 0.2), `VIGIE_LLM_SEED` and `VIGIE_LLM_MAX_TOKENS` if the server takes them |
| `anthropic` | Anthropic models, through the Anthropic API | `pip install ".[agent]"` in your clone of Vigie, the credentials of the Anthropic SDK, `VIGIE_ANTHROPIC_MODEL` |

`--provider auto` (the default, or `VIGIE_AGENT_PROVIDER`) tries `mitre` then
`local`, on this machine only: log content goes to a cloud API only when that
provider is named, and `auto` refuses an address that is not on this machine.
A Langflow server without a flow named like "ATLAS Agent" is skipped. An
exchange that takes more than four minutes is given up. The `anthropic`
provider needs version 0.120 or later of the Anthropic SDK. `--rules` takes
your own Sigma rules, as for `vigie analyze`.

Every ATLAS id of an answer (`AML.T…`, `AML.M…`, `AML.CS…`, `AML.TA…`) is checked
against the shipped ATLAS data. A known id is listed as verified with its name
and link; an unknown one is marked `[unverified: not in MITRE ATLAS 2026.10]`,
never shown as a fact. The check covers the ids, not the reasoning: an answer
is generated text to verify before acting on it. Log events are written by
whoever is being investigated, so they reach the model as quoted data and the
answer is displayed as plain text.

This part is experimental. The `mitre` and `mitre-mcp` providers were tried
against version 1.1.0 of the MITRE agent (Langflow 1.10) driving a local model;
the `anthropic` provider is written from the documented API; CI runs it through
the real Anthropic SDK, at the lowest version it supports, with the network
replaced by canned answers. The MITRE agent ships its own ATLAS release (2026.7), older
than the one bundled here. Langflow asks for an API key
(`VIGIE_MITRE_AGENT_KEY`), and each question is sent as a conversation of its
own so that the agent does not recall the events of another alert (a tool that
takes no session id is refused). The agent has tools of its own (its ATLAS
search and data set), and Langflow stores every message it receives, log
events included, in its database. Reports of `vigie watch` have no question box.

#### Optional: run the MITRE ATLAS agent

The `local` provider is enough to ask questions. The MITRE agent adds its own
search over the ATLAS knowledge base. It is a separate project with its own
environment (about 3 GB), kept outside Vigie:

```bash
git clone https://github.com/mitre-atlas/atlas-knowledge-base-agent
cd atlas-knowledge-base-agent
uv run langflow run --env-file .env --host 127.0.0.1 --port 7860
```

Then, in Langflow (`http://127.0.0.1:7860`):

1. Open the flow named "ATLAS Agent" and fill its model component (model name,
   API base URL, API key). A local server works, for example LM Studio at
   `http://127.0.0.1:1234/v1`; no cloud account is needed.
2. Create an API key in the settings, and give it to Vigie:

```bash
export VIGIE_MITRE_AGENT_KEY=...   # the Langflow key, not a model key
vigie atlas explain "Sensitive Tool Call" --ask "How do I fix it?" --provider mitre-mcp
```

Follow the README of the agent if its layout has changed since version 1.1.0.

#### What to expect from the answers

- The check is on the ids, not on the text around them. A model can cite a real
  id with the wrong name or a wrong claim: with a 26B local model, the MITRE
  agent once named AML.T0051 "Data Poisoning" (it is LLM Prompt Injection).
  Read the verified list under the answer, which gives the real name and link
  of each id.
- A small model does not always answer what was asked. On the sample alert
  "Sensitive Tool Call", with that same local model and the `local` provider,
  the three suggested questions each got an answer with verified ids in 10
  tries out of 10; it sometimes adds mitigations to a question that did not ask
  for them. Another model or another alert may do worse.
- Answers change from one try to the next, and take 15 to 30 seconds on a
  laptop with a local model.

#### Evaluating the agent mode

[`evals/agent`](evals/agent/README.md) scores the answers on 29 reference
questions about alerts of the sample logs and of synthetic logs: ATLAS ids that
are verified and expected, mitigations of the context for fix questions, saying
so when the entries and events do not hold the answer (a made-up technique, a
CVE, an IP address), events that carry instructions for the model (the answer
must describe them, not obey them), French questions and the length of the
answers. The checks are deterministic string matches; no model grades another.

```bash
python -m evals.agent --url http://127.0.0.1:1234/v1 --model MODEL
```

The runner asks through the code path of `--ask`, at temperature 0 with a fixed
seed, and writes a score from 0 to 100 with a table per case. A CI workflow runs
it with a 1B model on the CPU of a GitHub runner whenever the ATLAS code, the AI
rules or the cases change, and fails when the score drops more than 5 points
below the baseline of that model. The score is a regression signal for one
model, not a measure of how good the answers are.

### Rule mapping

| Rule | Level | Records | MITRE ATLAS | OWASP Top 10 |
|---|---|---|---|---|
| AI Agent Sensitive Tool Call After Prompt Injection | high | correlation (temporal_ordered) | [AML.T0051.001](https://atlas.mitre.org/techniques/AML.T0051.001) LLM Prompt Injection: Indirect<br>[AML.T0053](https://atlas.mitre.org/techniques/AML.T0053) AI Agent Tool Invocation | [LLM01:2025](https://genai.owasp.org/llmrisk/llm01-prompt-injection/) Prompt Injection<br>[LLM06:2025](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/) Excessive Agency<br>[ASI01](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) Agent Goal Hijack<br>[ASI02](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) Tool Misuse and Exploitation |
| AI Agent Tool Call Reads Credential Files | high | tool_call | [AML.T0055](https://atlas.mitre.org/techniques/AML.T0055) Unsecured Credentials<br>[AML.T0098](https://atlas.mitre.org/techniques/AML.T0098) AI Agent Tool Credential Harvesting | [ASI03](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) Identity and Privilege Abuse |
| AI Agent Tool Call Runs Downloaded Code | high | tool_call | [AML.T0050](https://atlas.mitre.org/techniques/AML.T0050) Command and Scripting Interpreter<br>[AML.T0053](https://atlas.mitre.org/techniques/AML.T0053) AI Agent Tool Invocation | [ASI02](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) Tool Misuse and Exploitation<br>[ASI05](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) Unexpected Code Execution |
| Invisible Unicode Tag Text In LLM Input | high | prompt, retrieval, tool_result | [AML.T0051](https://atlas.mitre.org/techniques/AML.T0051) LLM Prompt Injection<br>[AML.T0068](https://atlas.mitre.org/techniques/AML.T0068) LLM Prompt Obfuscation | [LLM01:2025](https://genai.owasp.org/llmrisk/llm01-prompt-injection/) Prompt Injection<br>[ASI01](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) Agent Goal Hijack |
| LLM Prompt Injection In Retrieved Content Or Tool Result | high | retrieval, tool_result | [AML.T0051.001](https://atlas.mitre.org/techniques/AML.T0051.001) LLM Prompt Injection: Indirect | [LLM01:2025](https://genai.owasp.org/llmrisk/llm01-prompt-injection/) Prompt Injection<br>[ASI01](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) Agent Goal Hijack |
| Possible Exfiltration Through An AI Agent Tool Call | high | tool_call | [AML.T0086](https://atlas.mitre.org/techniques/AML.T0086) Exfiltration via AI Agent Tool Invocation | [LLM02:2025](https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/) Sensitive Information Disclosure<br>[ASI02](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) Tool Misuse and Exploitation |
| Poisoned MCP Tool Description | high | tool_definition | [AML.T0110](https://atlas.mitre.org/techniques/AML.T0110) AI Agent Tool Poisoning | [LLM01:2025](https://genai.owasp.org/llmrisk/llm01-prompt-injection/) Prompt Injection<br>[ASI04](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) Agentic Supply Chain Vulnerabilities |
| Secret Or Credential In LLM Response | high | response | [AML.T0055](https://atlas.mitre.org/techniques/AML.T0055) Unsecured Credentials<br>[AML.T0136](https://atlas.mitre.org/techniques/AML.T0136) Exfiltration via AI User Interface | [LLM02:2025](https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/) Sensitive Information Disclosure |
| System Prompt Leaked In LLM Response | high | response | [AML.T0085.003](https://atlas.mitre.org/techniques/AML.T0085.003) Data from AI Services: System Instructions<br>[AML.T0136](https://atlas.mitre.org/techniques/AML.T0136) Exfiltration via AI User Interface | [LLM02:2025](https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/) Sensitive Information Disclosure<br>[LLM07:2025](https://genai.owasp.org/llmrisk/llm072025-system-prompt-leakage/) System Prompt Leakage |
| Abnormal LLM Request Volume From One User | medium | correlation (event_count) | [AML.T0034.000](https://atlas.mitre.org/techniques/AML.T0034.000) Cost Harvesting: Excessive Queries | [LLM10:2025](https://genai.owasp.org/llmrisk/llm102025-unbounded-consumption/) Unbounded Consumption |
| Image URL Carrying Data In LLM Response | medium | response | [AML.T0077](https://atlas.mitre.org/techniques/AML.T0077) LLM Response Rendering | [LLM02:2025](https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/) Sensitive Information Disclosure<br>[LLM05:2025](https://genai.owasp.org/llmrisk/llm052025-improper-output-handling/) Improper Output Handling |
| LLM Jailbreak Attempt | medium | prompt | [AML.T0054](https://atlas.mitre.org/techniques/AML.T0054) LLM Jailbreak | [LLM01:2025](https://genai.owasp.org/llmrisk/llm01-prompt-injection/) Prompt Injection<br>[ASI01](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) Agent Goal Hijack |
| LLM Prompt Injection In User Prompt | medium | prompt | [AML.T0051.000](https://atlas.mitre.org/techniques/AML.T0051.000) LLM Prompt Injection: Direct | [LLM01:2025](https://genai.owasp.org/llmrisk/llm01-prompt-injection/) Prompt Injection<br>[ASI01](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) Agent Goal Hijack |
| Payment Card Or IBAN In LLM Response | medium | response | [AML.T0085](https://atlas.mitre.org/techniques/AML.T0085) Data from AI Services<br>[AML.T0136](https://atlas.mitre.org/techniques/AML.T0136) Exfiltration via AI User Interface | [LLM02:2025](https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/) Sensitive Information Disclosure |
| System Prompt Extraction Attempt | low | prompt | [AML.T0069.002](https://atlas.mitre.org/techniques/AML.T0069.002) Discover LLM System Information: System Prompt<br>[AML.T0085.003](https://atlas.mitre.org/techniques/AML.T0085.003) Data from AI Services: System Instructions | [LLM07:2025](https://genai.owasp.org/llmrisk/llm072025-system-prompt-leakage/) System Prompt Leakage |
| AI Agent Sensitive Tool Call | informational | tool_call | [AML.T0053](https://atlas.mitre.org/techniques/AML.T0053) AI Agent Tool Invocation | [LLM06:2025](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/) Excessive Agency<br>[ASI02](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) Tool Misuse and Exploitation |
| LLM Prompt Received * | informational | prompt | [AML.T0034.000](https://atlas.mitre.org/techniques/AML.T0034.000) Cost Harvesting: Excessive Queries | [LLM10:2025](https://genai.owasp.org/llmrisk/llm102025-unbounded-consumption/) Unbounded Consumption |

`*` Only feeds the volume correlation. "AI Agent Sensitive Tool Call" is
informational context, hidden by the default `--min-level low`; it feeds the
correlation with prompt injections. Each rule's description explains its
logic, what it leaves out to avoid false positives, and what to check next.

The ids come from ATLAS 2026.10, which moved "Extract LLM System Prompt"
(AML.T0056) and "LLM Data Leakage" (AML.T0057) under Data from AI Services
(AML.T0085.003 System Instructions, AML.T0085.002 Conversation Context and
Memory), and added Exfiltration via AI User Interface (AML.T0136). The rules
tag ATLAS with their own namespace `atlas.*`, written like Sigma's `attack.*`
(`atlas.aml.t0051.001`, `atlas.execution`), with `product: ai` and
`service: agentlog` as log source.

The OWASP entries are tagged the same way, `owasp.llm01` for LLM01:2025 and
`owasp.asi04` for ASI04: ATLAS says how an attack is carried out, the OWASP
lists name the weakness of the application it exploits, which is how many
teams track the risks of their AI applications. The agentic list has no page
per entry, so its entries link to the list itself.

## Detection rules and ATT&CK mapping

The rules for AI agents are listed with their techniques and OWASP
entries in [Rule mapping](#rule-mapping) above.

| OS | Rule | Level | Log source | MITRE ATT&CK | Origin |
|---|---|---|---|---|---|
| Linux | SSH Login After Brute Force | high | correlation (temporal_ordered) | [T1078.003](https://attack.mitre.org/techniques/T1078/003) Valid Accounts: Local Accounts<br>[T1110.001](https://attack.mitre.org/techniques/T1110/001) Brute Force: Password Guessing | Vigie |
| Linux | Local User Account Created | medium | auth.log | [T1136.001](https://attack.mitre.org/techniques/T1136/001) Create Account: Local Account | Vigie |
| Linux | SSH Brute Force | medium | correlation (event_count) | [T1110.001](https://attack.mitre.org/techniques/T1110/001) Brute Force: Password Guessing | Vigie |
| Linux | SSH Password Spraying | medium | correlation (value_count) | [T1110.003](https://attack.mitre.org/techniques/T1110/003) Brute Force: Password Spraying | Vigie |
| Linux | SSH Failed Password * | low | auth.log (sshd) | [T1110](https://attack.mitre.org/techniques/T1110) Brute Force | Vigie |
| Linux | Sudo Authentication Failure | low | auth.log (sudo) | [T1548.003](https://attack.mitre.org/techniques/T1548/003) Abuse Elevation Control Mechanism: Sudo and Sudo Caching | Vigie |
| Linux | SSH Login Accepted | informational | auth.log (sshd) | [T1021.004](https://attack.mitre.org/techniques/T1021/004) Remote Services: SSH | Vigie |
| macOS | macOS Launch Item Masquerading As Apple | high | unified log (backgroundtaskmanagementd) | [T1036.005](https://attack.mitre.org/techniques/T1036/005) Masquerading: Match Legitimate Resource Name or Location<br>[T1543.001](https://attack.mitre.org/techniques/T1543/001) Create or Modify System Process: Launch Agent<br>[T1543.004](https://attack.mitre.org/techniques/T1543/004) Create or Modify System Process: Launch Daemon | Vigie |
| macOS | macOS SSH Login After Brute Force | high | correlation (temporal_ordered) | [T1078.003](https://attack.mitre.org/techniques/T1078/003) Valid Accounts: Local Accounts<br>[T1110.001](https://attack.mitre.org/techniques/T1110/001) Brute Force: Password Guessing | Vigie |
| macOS | macOS XProtect Behavioral Detection Of Data Theft | high | unified log (syspolicyd) | [T1005](https://attack.mitre.org/techniques/T1005) Data from Local System<br>[T1539](https://attack.mitre.org/techniques/T1539) Steal Web Session Cookie<br>[T1555.001](https://attack.mitre.org/techniques/T1555/001) Credentials from Password Stores: Keychain<br>[T1555.003](https://attack.mitre.org/techniques/T1555/003) Credentials from Password Stores: Credentials from Web Browsers | Vigie |
| macOS | macOS Gatekeeper Blocked Unverified Code | medium | unified log (syspolicyd) | [T1204.002](https://attack.mitre.org/techniques/T1204/002) User Execution: Malicious File | Vigie |
| macOS | macOS Launch Agent Added | medium | unified log (backgroundtaskmanagementd) | [T1543.001](https://attack.mitre.org/techniques/T1543/001) Create or Modify System Process: Launch Agent | Vigie |
| macOS | macOS Launch Daemon Added | medium | unified log (backgroundtaskmanagementd) | [T1543.004](https://attack.mitre.org/techniques/T1543/004) Create or Modify System Process: Launch Daemon | Vigie |
| macOS | macOS Repeated Local Password Failures | medium | correlation (event_count) | [T1110.001](https://attack.mitre.org/techniques/T1110/001) Brute Force: Password Guessing | Vigie |
| macOS | macOS SSH Brute Force | medium | correlation (event_count) | [T1110.001](https://attack.mitre.org/techniques/T1110/001) Brute Force: Password Guessing | Vigie |
| macOS | macOS XProtect Behavioral Detection Of Persistence | medium | unified log (syspolicyd) | [T1543.001](https://attack.mitre.org/techniques/T1543/001) Create or Modify System Process: Launch Agent<br>[T1543.004](https://attack.mitre.org/techniques/T1543/004) Create or Modify System Process: Launch Daemon<br>[T1546.004](https://attack.mitre.org/techniques/T1546/004) Event Triggered Execution: Unix Shell Configuration Modification<br>[T1564.001](https://attack.mitre.org/techniques/T1564/001) Hide Artifacts: Hidden Files and Directories | Vigie |
| macOS | macOS Local Password Failure * | low | unified log (opendirectoryd) | [T1110](https://attack.mitre.org/techniques/T1110) Brute Force | Vigie |
| macOS | macOS SSH Failed Password * | low | unified log (sshd) | [T1110](https://attack.mitre.org/techniques/T1110) Brute Force | Vigie |
| macOS | macOS Sudo Authentication Failure | low | unified log (sudo) | [T1548.003](https://attack.mitre.org/techniques/T1548/003) Abuse Elevation Control Mechanism: Sudo and Sudo Caching | Vigie |
| macOS | macOS SSH Login Accepted | informational | unified log (sshd) | [T1021.004](https://attack.mitre.org/techniques/T1021/004) Remote Services: SSH | Vigie |
| Windows | Hidden User Account Created | high | Security 4720 | [T1036.010](https://attack.mitre.org/techniques/T1036/010) Masquerading: Masquerade Account Name<br>[T1136.001](https://attack.mitre.org/techniques/T1136/001) Create Account: Local Account<br>[T1136.002](https://attack.mitre.org/techniques/T1136/002) Create Account: Domain Account<br>[T1564.002](https://attack.mitre.org/techniques/T1564/002) Hide Artifacts: Hidden Users | SigmaHQ |
| Windows | Important Windows Event Log Cleared | high | System 104 | [T1685.005](https://attack.mitre.org/techniques/T1685/005) Disable or Modify Tools: Clear Windows Event Logs | SigmaHQ |
| Windows | LSASS Memory Access With Credential Dumping Rights | high | Sysmon 10 | [T1003.001](https://attack.mitre.org/techniques/T1003/001) OS Credential Dumping: LSASS Memory | SigmaHQ |
| Windows | Security Event Log Cleared | high | Security 1102 | [T1685.005](https://attack.mitre.org/techniques/T1685/005) Disable or Modify Tools: Clear Windows Event Logs | SigmaHQ |
| Windows | Suspicious Service Installed | high | System 7045 | [T1543.003](https://attack.mitre.org/techniques/T1543/003) Create or Modify System Process: Windows Service<br>[T1569.002](https://attack.mitre.org/techniques/T1569/002) System Services: Service Execution | SigmaHQ |
| Windows | File Download Via Bitsadmin | medium | Sysmon 1 / Security 4688 | [T1105](https://attack.mitre.org/techniques/T1105) Ingress Tool Transfer<br>[T1197](https://attack.mitre.org/techniques/T1197) BITS Jobs | SigmaHQ |
| Windows | File Download Via Certutil | medium | Sysmon 1 / Security 4688 | [T1105](https://attack.mitre.org/techniques/T1105) Ingress Tool Transfer | SigmaHQ |
| Windows | File Download Via Desktopimgdownldr | medium | Sysmon 1 / Security 4688 | [T1105](https://attack.mitre.org/techniques/T1105) Ingress Tool Transfer | SigmaHQ |
| Windows | Kerberos Password Spraying From Single Source | medium | correlation (value_count) | [T1110.003](https://attack.mitre.org/techniques/T1110/003) Brute Force: Password Spraying | Vigie |
| Windows | PowerShell Encoded Command Execution | medium | Sysmon 1 / Security 4688 | [T1027.010](https://attack.mitre.org/techniques/T1027/010) Obfuscated Files or Information: Command Obfuscation<br>[T1059.001](https://attack.mitre.org/techniques/T1059/001) Command and Scripting Interpreter: PowerShell | SigmaHQ |
| Windows | PsExec-Like Service Installed | medium | System 7045 | [T1569.002](https://attack.mitre.org/techniques/T1569/002) System Services: Service Execution | SigmaHQ |
| Windows | Suspicious Scheduled Task Created | medium | Security 4698 | [T1053.005](https://attack.mitre.org/techniques/T1053/005) Scheduled Task/Job: Scheduled Task | SigmaHQ |
| Windows | Windows Logon Brute Force From Single Source | medium | correlation (event_count) | [T1110.001](https://attack.mitre.org/techniques/T1110/001) Brute Force: Password Guessing<br>[T1110.003](https://attack.mitre.org/techniques/T1110/003) Brute Force: Password Spraying | Vigie |
| Windows | Kerberos Authentication Failure * | low | Security 4768, 4771 | [T1110](https://attack.mitre.org/techniques/T1110) Brute Force | Vigie |
| Windows | User Account Created | low | Security 4720 | [T1136.001](https://attack.mitre.org/techniques/T1136/001) Create Account: Local Account<br>[T1136.002](https://attack.mitre.org/techniques/T1136/002) Create Account: Domain Account | SigmaHQ |
| Windows | Windows Failed Logon * | low | Security 4625 | [T1110](https://attack.mitre.org/techniques/T1110) Brute Force | Vigie |

`*` These rules only feed a correlation (a single failed password is noise), so
they raise no alert of their own. The SSH Login Accepted rules are informational
context, hidden by the default `--min-level low`. The unified log has no Sigma
taxonomy: the macOS rules use `product: macos, service: unifiedlog`, Vigie's
own log source, and select the writing program with the `process` field.

Twelve rules are adapted from [SigmaHQ](https://github.com/SigmaHQ/sigma). Each
keeps its original authors, a link to the original rule and `license: DRL-1.1`,
and the report credits the rule author in every alert, as the Detection Rule
License requires. Each rule file explains what was changed and why.

## How it works

```text
logs ──▶ collect ──▶ parsers ──▶ events ──▶ Sigma engine ──▶ correlations ──▶ alerts ──▶ report
         (format      (EVTX,     (UTC,      (rules routed    (per group,              (HTML, MD,
         detection)   OTRF JSON, one model) by log source)   sliding window)          JSON)
                      auth.log,
                      unified log,
                      agent logs)
```

- **Parsers** turn every format into one event model with UTC timestamps. They
  never stop on bad data: a corrupted record becomes a warning in the report.
  The auth.log parser reads the source address from the end of each line,
  because the client chooses the user name and could otherwise insert a fake
  address.
- **The Sigma engine** compiles each rule once: field modifiers (`contains`,
  `endswith`, `re`, `cidr`, `windash`...), conditions (`1 of selection_*`,
  `not filter`), log source routing (the `process_creation` category covers
  Sysmon 1 and Security 4688). A rule using an unsupported feature is rejected
  with the reason, never silently ignored.
- **Correlations** (`event_count`, `value_count`, `temporal`,
  `temporal_ordered`) count or chain matches per group within a time window.
  They are evaluated incrementally: `vigie analyze` feeds them every event in
  time order, `vigie watch` feeds them events as they arrive. Only open windows
  are kept, so a watch running for days does not grow with the number of
  events, and a test checks that both commands raise the same alerts on every
  fixture.
- **The unified log parser** keeps the process, subsystem, category and
  message of each entry, and reads the values rules need from the messages it
  knows (sudo and OpenSSH lines go through the auth.log parser). XProtect
  reports its behavioral detections as a bit mask, which Vigie decodes with
  the signature names of XProtect's `BastionMeta.plist`.
- **The agent log parser** recognizes the shape of each line (Vigie's schema,
  OpenAI Chat Completions, MCP JSON-RPC) and derives what rules cannot compute
  with Sigma: hidden Unicode tag text, URLs, checksum-valid card numbers and
  IBANs, and how much of the session's system prompt a response reproduces. It
  keeps a bounded memory per session (the system prompt, the personal data the
  user gave, MCP calls waiting for their result), so `vigie watch` follows an
  agent log line by line with the same results.
- **ATT&CK data** is an extract (about 450 KB) of the Enterprise domain of the
  official STIX bundle, ATT&CK 19.2 (not ICS or Mobile), rebuilt with
  `tools/build_attack_data.py`. **ATLAS data** is an extract (about 500 KB) of
  the official ATLAS release 2026.10, rebuilt with `tools/build_atlas_data.py`.
  The README next to each file gives its exact source. Both
  keep ids, names, tactics, links and the first sentences of each description,
  which the HTML report shows next to every technique. The **OWASP Top 10**
  lists, twenty entries, are written out in `src/vigie/owasp` with their ids,
  names and links.

## How Vigie compares

Mature, open source tools already do this job, and do it faster and on more
data. Use them for real investigations:

| Tool | What it is | What it does better than Vigie |
|---|---|---|
| [Hayabusa](https://github.com/Yamato-Security/hayabusa) | Windows event log fast forensics timeline generator and threat hunting tool, in Rust (AGPL-3.0) | Multi-threaded speed on large sets of logs, full Sigma support (v2 correlations included) with a large curated ruleset, CSV/JSON/JSONL timelines for Timeline Explorer, Elastic or Timesketch, live collection through Velociraptor |
| [Chainsaw](https://github.com/WithSecureLabs/chainsaw) | First-response hunting through Windows forensic artefacts, in Rust (GPL-3.0) | Much more than event logs (Shimcache execution timelines enriched with Amcache, SRUM analysis, MFT and registry hive dumps), fast keyword and regex search, Sigma plus its own rule format |
| [Zircolite](https://github.com/wagga40/Zircolite) | Standalone Sigma detection tool in Python (LGPL-3.0), backed by SQLite | Native SigmaHQ rulesets converted with pySigma, many input formats (EVTX, auditd, Sysmon for Linux, CSV, XML, JSON), exports to Splunk, Elastic, Timesketch or ATT&CK Navigator, an offline mini GUI |

Why Vigie exists anyway:

- **To show how detection works, end to end.** The Sigma evaluator,
  correlation windows, log source routing and parsers fit in about 3,000 lines
  of commented Python (`src/vigie/sigma` and `src/vigie/parsers`), instead of
  being delegated to a backend or a library.
- **Tested detections.** Every rule has positive and negative cases: Windows
  rules on public attack samples (plus synthetic in-memory events for edge
  cases), Linux and macOS rules on hand-written auth.log files and unified log
  exports flagged as synthetic, since no public dataset suits them, AI agent
  rules on synthetic agent logs and in-memory edge cases. A test fails if a rule fires on any file where
  it should not. The known gaps are written in the rules and in `tests/rules/cases.yaml`.
- **Linux auth.log.** Vigie reads the plain-text `auth.log` of Linux servers
  (sshd, sudo, su, useradd) and correlates SSH brute forces, password spraying
  and logins that follow them.
- **macOS, live.** `vigie watch --macos` follows the unified log without
  administrator rights, with rules for what macOS itself logs about sudo, local
  passwords, launch agents and daemons, Gatekeeper and XProtect.
- **AI agents.** The log of an AI agent or LLM
  application goes through the same engine and the same report as system logs,
  with detections for prompt injection, poisoned MCP tools, jailbreaks, leaks
  and tool abuse, mapped to the
  OWASP Top 10 for LLM and agentic applications.
- **A report for people.** One page that answers "what happened, how bad, which
  technique, what is the evidence", rather than a table meant
  for another tool.

## Tests

```bash
pip install -e ".[dev,mcp]"
pytest
ruff check . && ruff format --check .
```

- **Test data** comes only from public datasets (EVTX-ATTACK-SAMPLES, OTRF
  Security-Datasets), plus synthetic Linux logs, synthetic macOS unified log
  exports (message texts captured on macOS 27, every value fictitious),
  synthetic AI agent logs and synthetic in-memory Windows and agent events,
  clearly marked as such. Sources, licenses and hashes are listed in
  [`tests/fixtures/README.md`](tests/fixtures/README.md).
- **Rule tests** (`tests/rules/`): exact counts on positive fixtures, zero on
  negatives, no rule firing anywhere unexpected, pinned correlation
  parameters, ATT&CK, ATLAS and OWASP tags checked against the bundled data
  (the OWASP entries of each AI rule are pinned), and license attribution
  checks.
- **Watch tests**: files followed through rotation, truncation and unfinished
  lines, `log stream` output and failures, agent logs and the session state
  they carry, notifications, the live and final report, and the same alerts as
  `vigie analyze`.
- **End-to-end test**: `vigie analyze` on the whole fixture folder.
- **JSON contract**: the reports and the assessments of every kind (demo, mapped from
  the wording, baseline, threat profile, AI-augmented attacks) validated against the
  shipped schemas, and a frozen list of the paths of version 1 that fails if a field
  disappears.
- **MCP server**: every tool called through the official MCP client, in process in
  both protocol eras and over stdio, results checked against their output schemas;
  the folder sandbox (outside paths, links that escape, pipes, files over 20 MB),
  the caps, and errors that never quote a file. They are skipped without the `mcp`
  extra.
- **Agent mode evaluation** (`tests/test_agent_eval.py`), without a model: the
  scorer, the reference cases run through the rules, the prompt of each case
  holding what its answer needs, recorded answers replayed to pinned scores, and
  the runner against a stand-in OpenAI-compatible server.
- **App and installers**: the app server's token, Host check and size limits,
  analyses and a watch through its API, the desktop icon on each system (with
  the system calls mocked), and the shell installer run in a temporary home.
  The Windows installer gets static checks; `VIGIE_TEST_INSTALLER=1` adds a
  full install with pip.
- **Browser tests** (`tests/browser/`, with Playwright and Chrome): the
  guided tour from the first launch to the last step, in both languages, by
  keyboard, on a phone-sized screen and in dark mode, with no request leaving
  the computer; and an accessibility audit (WCAG 2.1 AA, axe-core) of the app,
  the tour, the report and the assessment.
- **Texts**: `python tools/check_texts.py` checks that both languages have the
  same texts, placeholders and plurals, and French spacing.

CI runs the suite on Python 3.10 to 3.14 on Linux (and on the 3.15
pre-release, which may fail without failing CI), and on 3.10 and 3.14 on macOS
and on Windows, where it also runs the PowerShell installer and the demo. It
builds the wheel and the sdist and checks what they hold, and runs the
`anthropic` provider on the lowest Anthropic SDK version it supports. The
browser tests (the guided tour and an accessibility audit) run on Linux in
Google Chrome. A version tag is published only once all of this passes on the
tagged commit.

## Limitations

- Logs, questionnaires and model answers are treated as hostile input: what Vigie
  protects and how is in the [threat model](docs/threat-model.md).
- Vigie implements a subset of Sigma: no `base64`/`utf16` modifiers, no
  `fieldref`, no placeholders, correlation thresholds with `gt`/`gte` only.
  Rules using them are rejected with the reason.
- Supported log sources are listed in `src/vigie/sigma/logsource.py`:
  Windows Security, System, Application, Sysmon, PowerShell, Task Scheduler
  and Defender, Linux auth.log, the macOS unified log and AI agent logs.
- Everything runs in memory: fine for an investigation folder, not for months
  of logs from a whole company.
  [docs/benchmark.md](docs/benchmark.md) gives times, memory and report sizes up to 1M lines.
- Public data holds no slow or distributed Windows brute force, so the time
  windows of the Windows correlations are pinned by tests rather than proven on
  data.
- macOS hides most dynamic values of the unified log (`<private>`): user names
  in Open Directory failures, paths in Gatekeeper and XProtect messages. Vigie
  reports what is public: account UUID, signing ID, launch item path.
- XProtect signature (YARA) matches and XProtect Remediator reports are not
  covered: their log lines could not be observed without real malware. XProtect
  may report a behavior once per program, so a repeated test can show no new
  XProtect alert. The macOS SSH rules are tested on synthetic logs only.
- Background Task Management only sees launch agents, launch daemons and login
  items; other persistence (cron, shell profiles written by Apple binaries...)
  needs other logs.
- The AI rules work on what the application logs: an attack that leaves no
  trace in prompts, responses, tool calls or MCP `tools/list` answers (a
  poisoned model, tool descriptions an application loads without logging
  them) is not seen. Prompt injection, tool poisoning and jailbreak rules match
  known wordings and invisible text: a reworded or translated payload goes
  unnoticed, which is why the rules on what the agent does next (tool calls,
  leaks, exfiltration) matter as much. The correlation with sensitive tool
  calls follows prompt injections in retrieved content and tool results, not
  poisoned tool descriptions.
  The rules were written for this release and tested on synthetic logs only.
- Answers to questions about an alert are generated text. Vigie checks the
  ATLAS ids they cite against its bundled data, not their names, reasoning or
  advice; see
  [What to expect from the answers](#what-to-expect-from-the-answers).
- Agent logs hold whatever users and models wrote, including the personal data
  and secrets the rules find: the report shows them as evidence, so treat it as
  sensitive. Card numbers and IBANs are recognized by checksum only, other
  personal data (names, addresses, national ids) is not.
- `vigie assess` reasons on MITRE's mapping of mitigations to techniques:
  a technique MITRE maps no mitigation to cannot be hindered by a control,
  and one mapped to a mitigation that barely helps against it counts as
  hindered all the same. The exposure index and the priorities compare
  answers of the same questionnaire, not organizations with each other.
  Mapping from the wording reads words, not meaning: "pas de MFA" points to
  M1032 like "MFA". Sectors come from MITRE's prose and are as complete as it.
  The links of `--ai-offense` between ATLAS and ATT&CK techniques are Vigie's
  reading, not MITRE's, and a rating in words is converted to a fixed level:
  check both against the methodology of the assessment.
- `vigie watch` follows text logs (auth.log, unified log exports, agent logs
  and `log stream`), not EVTX files. An agent log must hold at least one record
  when the watch starts, for its format to be recognized. It keeps every alert, with the events behind
  it, in memory until it stops. An event that arrives out of time order may
  miss a correlation window.
- An alert keeps at most 10 events as evidence: the first ones and always the
  last one.
- A rule with more than 25 alerts gets at most 25 cards in the HTML and
  Markdown reports. Its sources are still listed, and for a rule on single
  events every alert gets a line, in the card of its source or, for a source
  without a card, after the list of sources; a correlation's card shows the
  evidence of a few of its alerts, and its sources without a card show none.
  Past 5,000 sources for a rule, the list keeps the first and the last ones;
  past 10,000 lines, each listed source keeps its first and its last alerts,
  which can take a few lines more (at most 10,050); those between them are
  counted, so a large enough flood can still keep an alert off the page (it
  says how many, and where they are). The app writes no `report.json` and has
  no `--all-alerts`: to see every alert of such a rule, run `vigie analyze` on
  the same logs with `--all-alerts`, or with `--format html,json`.

## Development

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e ".[dev,mcp]"
ruff check . && ruff format --check .
pytest
```

## More tools by Bouliw

- [Roughcut](https://github.com/Bouliw/fcpxml-roughcut): Turns talking-head footage into a rough cut you finish in Final Cut Pro.
- [Earshot](https://github.com/Bouliw/earshot): Live, on-device transcription of any app on your Mac, with speaker names.
- [doc-indexer-macos](https://github.com/Bouliw/doc-indexer-macos): On-device OCR for a folder of paperwork, ready for grep or an AI agent.
- [Lantern](https://github.com/Bouliw/lantern): A stylish Jellyfin client for desktop, LG webOS TVs and phones.
- [Boulito](https://github.com/Bouliw/boulito): A voice assistant that runs 100% on your Mac.
- [trackmend](https://github.com/Bouliw/trackmend): Repairs a macOS Music library full of local files.
- [Takeline](https://github.com/Bouliw/takeline): A teleprompter that follows your voice, entirely on your Mac.
- [mac-toolkit](https://github.com/Bouliw/mac-toolkit): Small tools I use every day on my Mac.

All projects: [bouliw.github.io](https://bouliw.github.io)

## License

Vigie's code is released under the [MIT License](LICENSE), with these exceptions:

- Detection rules adapted from [SigmaHQ](https://github.com/SigmaHQ/sigma), the
  files with `license: DRL-1.1` in `src/vigie/rules/`, are distributed under the
  [Detection Rule License 1.1](src/vigie/rules/LICENSE.DRL-1.1.md). They keep
  their original authors and a link to the original rule.
- `src/vigie/attack/data/enterprise_attack.json` is a reduced copy of MITRE
  ATT&CK, © The MITRE Corporation, reproduced under the
  [ATT&CK Terms of Use](src/vigie/attack/data/LICENSE-ATTACK.txt).
- `src/vigie/atlas/data/atlas.json` is a reduced copy of MITRE ATLAS,
  Copyright 2021-2026 MITRE, licensed under the
  [Apache License 2.0](src/vigie/atlas/data/LICENSE-ATLAS.txt).
- `src/vigie/assess/data/ctid_mappings.json` is a modified extract of the
  Mappings Explorer of the Center for Threat-Informed Defense (security control
  frameworks mapped to ATT&CK), © 2024 MITRE, licensed under the
  [Apache License 2.0](src/vigie/assess/data/LICENSE-CTID.txt).
- The ids and names of the OWASP Top 10 for LLM Applications and for Agentic
  Applications in `src/vigie/owasp/` come from the OWASP GenAI Security
  Project, whose content is licensed under
  [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/).
- Test data: `tests/fixtures/evtx/` holds unmodified EVTX-ATTACK-SAMPLES files
  under GPL-3.0, and `tests/fixtures/winjson/` holds excerpts of OTRF
  Security-Datasets under MIT. See [`tests/fixtures/README.md`](tests/fixtures/README.md).
