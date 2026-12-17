# Benchmark

How fast Vigie analyzes logs, how much memory it takes and how large its reports
get, measured with [`tools/benchmark.py`](../tools/benchmark.py) on generated
inputs. The tables compare two commits, on the same inputs and the same machine:

- **before**: Vigie 0.8.1 as released, `main` at commit `711f42d`;
- **after**: the performance branch at commit `ebc11d3`, its last change to the
  code, which holds all the work merged on `main` after 0.8.1 (up to `79ece43`),
  the security work included, and the performance changes (see
  [What "after" includes](#what-after-includes)).

Both commits were measured on the same machine with
[`tools/benchmark.py`](../tools/benchmark.py), one after the other. The cells
marked TBD are measured again on the final code and filled in then.

## Method

`tools/benchmark.py` writes each input to a temporary folder, then runs Vigie on
it as a child process:

```bash
vigie analyze <folder> -o <report> --plain --year 2026 --format html,md,json
vigie assess <questionnaire.csv> -o <report> --plain --no-open --format html,md,json
```

With `--runs 3`, as here, it runs each input three times and gives the median of
each measure. The inputs are fictitious and deterministic (fixed seed: two runs
write the same bytes). Addresses come from the IPv4 documentation ranges
(RFC 5737), names are examples, keys and hashes only look like secrets.

| Input | What it holds |
|---|---|
| auth.log | A month of a routine Linux server: cron and SSH sessions, sudo, and scanners passing by (brute force bursts, password spraying, a few successful logins after them) |
| auth.log, hammered | One address trying `root` about ten times a second: one correlation window that never closes |
| AI agent JSONL | Chat sessions with tool calls, tool results and retrievals; about 5% of the sessions carry an attack (prompt injection, jailbreak, leaked secrets, download and run) |
| Windows JSON | Security, System and Sysmon events as OTRF-style JSON lines, with failed logon bursts, Kerberos spraying and a few malicious command lines |
| Hostile agent records | Eight tool calls whose arguments repeat a download command (`curl curl curl ...`, 64 KiB each), the worst case of one rule's regular expressions |
| Questionnaire | 2,000 controls for `vigie assess`, the demo questionnaire repeated per site with random maturity levels |

For each input the script records, as the median of its runs:

- **CPU time**: user plus system time of the child, from the kernel's accounting
  (`os.wait4`);
- **wall time**;
- **peak RSS**: the child's resident memory high-water mark (`ru_maxrss`), the
  Python interpreter included;
- **events per CPU second**;
- the size of the HTML, Markdown and JSON reports, the alerts, and the cards of
  the HTML report (after: the alert cards, and for each rule whose alerts are
  grouped, the card that lists its sources).

## Machine

| | |
|---|---|
| CPU | Intel Xeon Processor @ 2.10GHz, 2 virtual cores |
| RAM | 7.8 GB, no swap |
| OS | Linux 6.18 x86_64 (glibc 2.39), a cloud virtual machine |
| Python | 3.13.18 |
| Vigie | 0.8.1 at `711f42d` (before) and `ebc11d3` (after); both report version 0.8.1 |
| Date | 2026-12-17 |

The machine may be shared with other jobs while it runs (load average from TBD
to TBD), so wall times are noisy. Compare CPU times: the three runs of an input
differ by at most TBD%.

## Results

Three runs per input, the median, both commits on the same machine with
`tools/benchmark.py`. CPU and wall times in seconds, sizes in MB (10^6 bytes).

| Input | Size | CPU s before | CPU s after | Change | Wall s before | Wall s after | Peak RSS MB before | Peak RSS MB after | Events / CPU s before | Events / CPU s after |
|---|---|---|---|---|---|---|---|---|---|---|
| auth.log, 100,000 lines | 10.4 MB | TBD | TBD | TBD | TBD | TBD | TBD | TBD | TBD | TBD |
| auth.log, 1,000,000 lines | 104.2 MB | TBD | TBD | TBD | TBD | TBD | TBD | TBD | TBD | TBD |
| auth.log hammered, 100,000 lines | 9.4 MB | TBD | TBD | TBD | TBD | TBD | TBD | TBD | TBD | TBD |
| AI agent JSONL, 100,000 records | 75.4 MB | TBD | TBD | TBD | TBD | TBD | TBD | TBD | TBD | TBD |
| Windows JSON, 100,000 events | 51.1 MB | TBD | TBD | TBD | TBD | TBD | TBD | TBD | TBD | TBD |
| Hostile agent records, 8 x 64 KiB | 0.5 MB | TBD | TBD | TBD | TBD | TBD | TBD | TBD | - | - |
| `vigie assess`, 2,000 controls | 0.6 MB | TBD | TBD | TBD | TBD | TBD | TBD | TBD | - | - |

Reports:

| Input | Alerts | HTML MB before | HTML MB after | Markdown MB before | Markdown MB after | JSON MB before | JSON MB after | Cards before | Cards after |
|---|---|---|---|---|---|---|---|---|---|
| auth.log, 100,000 lines | 7,590 | TBD | TBD | TBD | TBD | TBD | TBD | 7,590 | TBD |
| auth.log, 1,000,000 lines | 75,815 | TBD | TBD | TBD | TBD | TBD | TBD | 75,815 | TBD |
| auth.log hammered, 100,000 lines | 10,000 | TBD | TBD | TBD | TBD | TBD | TBD | 10,000 | TBD |
| AI agent JSONL, 100,000 records | 350 | TBD | TBD | TBD | TBD | TBD | TBD | 350 | TBD |
| Windows JSON, 100,000 events | 11,685 | TBD | TBD | TBD | TBD | TBD | TBD | 11,685 | TBD |
| Hostile agent records, 8 x 64 KiB | 2 | TBD | TBD | TBD | TBD | TBD | TBD | 2 | TBD |
| `vigie assess`, 2,000 controls | - | TBD | TBD | TBD | TBD | TBD | TBD | - | - |

`vigie assess` does more work after: each result of an assessment now comes with
its explanation (commit `abd28de` on `main`), which its reports carry. None of
the performance changes touches it.

Results do not change. For the five `vigie analyze` inputs at their default
sizes, the `report.json` of the two commits (kept with `--keep`) lists the same
alerts, field for field, and the same values apart from the generation time and
the timeline. The timeline differs on purpose: past `--timeline-limit`, it keeps
its first 2,500 events, the same as before, then its last 2,500 rather than the
next ones, and the new `timeline_head` field says where the last ones start.

## What "after" includes

The performance changes, the commits of this branch after `79ece43`:

- **Bounded alert cards.** A rule with more than 25 alerts has its alerts
  grouped by source (the values a correlation groups by, such as a source
  address, or the host of a single-event alert) and at most 25 cards in the HTML
  and Markdown reports, given in turn to the source with the most alerts, the one
  active last, the one active first and the one with the fewest alerts. A list
  before the rule's cards names its sources with their alerts and times, and a
  grouped card of a rule on single events lists its alerts, one line each, so
  that none drops out of the page; past 5,000 sources or 10,000 lines for a
  rule, a page keeps the first and the last ones and counts those between them.
  Each page says where every alert is: `report.json` lists them all, and
  `--all-alerts` gives each one its own card. Reports where no rule has more
  than 25 alerts are unchanged.
- **Running counts in correlation windows.** `value_count` and `temporal`
  correlations no longer rebuild a set over their whole window for every event
  (the hammered auth.log).
- **A faster JSON writer**, written as it is rendered, like the HTML and Markdown
  files.
- **Literal prefilters for `|re` values**: an expression whose required words are
  absent from a text is not run on it (the AI agent rules).
- **A linear download-and-run rule** on hostile tool arguments.
- **No cyclic garbage collection during `vigie analyze`**, a cached rule path, and
  syslog timestamps built without `strptime`.
- **The timeline keeps its first and its last events** when it is capped, rather
  than its first ones.

The work merged on `main` after 0.8.1 and before them, `711f42d..79ece43`:
the hardened agent mode, bounded readers of untrusted files, the threat model,
explained assessments, visible escape sequences and hidden characters in the
terminal and the reports, private report files written then renamed into place,
Windows programs started by their full path, the hash-pinned installer
dependencies, bounded warnings of followed sources, the app opened with a
one-time code and its log pages sandboxed, and linear long-query expressions in
two AI rules. `git log --oneline 711f42d..ebc11d3` lists every commit.

## Reproduce

The script runs whatever Vigie its interpreter imports, or the source tree given
with `--src`. Run it from the newer tree, on each version in turn:

```bash
git worktree add /tmp/bench-base 711f42d
python tools/benchmark.py --src /tmp/bench-base/src --runs 3 --json before.json
python tools/benchmark.py --src src --runs 3 --json after.json
git worktree remove /tmp/bench-base

# 1M auth.log lines alone (about TBD GB of memory for 0.8.1)
python tools/benchmark.py --auth 1000000 --hammer 0 --agent 0 --windows 0 --hostile 0 --assess 0 --runs 3
```

Sizes are arguments (`--auth`, `--hammer`, `--agent`, `--windows`, `--hostile`,
`--assess`; 0 leaves an input out). One run of the defaults takes about TBD s of
CPU time with 0.8.1 and TBD s with `ebc11d3`, plus the time to write the inputs:
with `--runs 3`, TBD and TBD minutes on the machine above. `--keep DIR` keeps
the inputs and the reports, to compare them; `--json FILE` saves the results,
every run included, with a description of the machine. Peak memory is not
measured on Windows.

## Known limits

- **Memory grows with the input.** `vigie analyze` still reads every event into
  memory before it runs the rules (about TBD KB per auth.log line), so peak memory
  grows with the input: TBD GB for 1M auth.log lines. A streaming analysis, which
  keeps only the events behind alerts, is the next step.
- **The JSON report lists every alert.** At 1M auth.log lines it is TBD MB. It is
  written as it is rendered and no longer held as one string, but it is as large
  as before; `--min-level` or the HTML and Markdown reports keep the output small.
- **The HTML and Markdown reports grow with the alerts of rules on single
  events**: a grouped card lists each of its alerts, one line each, up to 10,000
  lines per rule, so that none is hidden; a flood of such alerts makes a page of
  a few MB per rule, not of hundreds.
- **AI agent logs** spend most of their time reading JSON and matching rules
  against long texts; the prefilters remove more than a third of the matching
  time, not all of it.
- **Three runs per input**, on a shared virtual machine: treat differences under
  about 10% as noise.
