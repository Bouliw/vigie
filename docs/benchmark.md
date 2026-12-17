# Benchmark

How fast Vigie analyzes logs, how much memory it takes and how large its reports
get, measured with [`tools/benchmark.py`](../tools/benchmark.py) on generated
inputs. The tables compare two commits, on the same inputs and the same machine:

- **before**: Vigie 0.8.1 as released, `main` at commit `711f42d`;
- **after**: the `performance-main` branch at commit `aa4025d`, which holds all
  the work merged after 0.8.1, the security work included (see
  [What "after" includes](#what-after-includes)).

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
| Vigie | 0.8.1 at `711f42d` (before) and `aa4025d` (after); both report version 0.8.1 |
| Date | 2026-12-17 |

The machine was shared with other jobs while it ran (load average from 0.2 to
2.3), so wall times are noisy. Compare CPU times: the three runs of an input
differ by at most 10%.

## Results

Three runs per input, the median. CPU and wall times in seconds, sizes in MB
(10^6 bytes).

| Input | Size | CPU s before | CPU s after | Change | Wall s before | Wall s after | Peak RSS MB before | Peak RSS MB after | Events / CPU s before | Events / CPU s after |
|---|---|---|---|---|---|---|---|---|---|---|
| auth.log, 100,000 lines | 10.4 MB | 7.87 | 3.77 | -52% | 8.07 | 3.84 | 397 | 205 | 12,707 | 26,527 |
| auth.log, 1,000,000 lines | 104.2 MB | 90.10 | 31.24 | -65% | 92.39 | 31.88 | 3,478 | 1,668 | 11,099 | 32,011 |
| auth.log hammered, 100,000 lines | 9.4 MB | 31.73 | 3.97 | -87% | 32.02 | 4.03 | 495 | 220 | 3,152 | 25,189 |
| AI agent JSONL, 100,000 records | 75.4 MB | 14.27 | 10.66 | -25% | 14.41 | 10.86 | 319 | 321 | 7,008 | 9,381 |
| Windows JSON, 100,000 events | 51.1 MB | 11.03 | 5.24 | -52% | 11.17 | 5.53 | 645 | 331 | 9,066 | 19,084 |
| Hostile agent records, 8 x 64 KiB | 0.5 MB | 5.63 | 0.53 | -91% | 5.69 | 0.55 | 46 | 51 | - | - |
| `vigie assess`, 2,000 controls | 0.6 MB | 0.66 | 0.80 | +21% | 0.67 | 0.89 | 50 | 56 | - | - |

Reports:

| Input | Alerts | HTML MB before | HTML MB after | Markdown MB before | Markdown MB after | JSON MB before | JSON MB after | Cards before | Cards after |
|---|---|---|---|---|---|---|---|---|---|
| auth.log, 100,000 lines | 7,590 | 62.66 | 2.54 | 14.47 | 0.98 | 42.14 | 42.14 | 7,590 | 66 |
| auth.log, 1,000,000 lines | 75,815 | 613.83 | 2.64 | 139.43 | 1.01 | 407.52 | 407.53 | 75,815 | 66 |
| auth.log hammered, 100,000 lines | 10,000 | 86.49 | 1.52 | 19.10 | 0.62 | 58.39 | 58.39 | 10,000 | 2 |
| AI agent JSONL, 100,000 records | 350 | 2.93 | 1.73 | 0.65 | 0.43 | 1.55 | 1.55 | 350 | 179 |
| Windows JSON, 100,000 events | 11,685 | 97.23 | 3.22 | 23.11 | 1.48 | 58.03 | 58.04 | 11,685 | 82 |
| Hostile agent records, 8 x 64 KiB | 2 | 0.12 | 0.12 | 0.02 | 0.02 | 0.03 | 0.03 | 2 | 2 |
| `vigie assess`, 2,000 controls | - | 1.25 | 1.88 | <0.01 | 0.03 | 0.56 | 0.80 | - | - |

`vigie assess` takes more time and writes larger reports after: each result of
an assessment now comes with its explanation (commit `204f91d`). None of the
performance changes touches it.

Results do not change. For the five `vigie analyze` inputs at their default
sizes, the `report.json` of the two commits (kept with `--keep`) lists the same
alerts, field for field, and the same values apart from the generation time and
the timeline. The timeline differs on purpose: past `--timeline-limit`, it keeps
its first 2,500 events, the same as before, then its last 2,500 rather than the
next ones, and the new `timeline_head` field says where the last ones start.

## What "after" includes

The performance changes, in commits `13ec13e` to `aa4025d`:

- **Bounded alert cards.** A rule with more than 25 alerts has its alerts
  grouped by source (the values a correlation groups by, such as a source
  address, or the host of a single-event alert) and at most 25 cards in the HTML
  and Markdown reports, given in turn to the source with the most alerts, the one
  active last, the one active first and the one with the fewest alerts. A list
  before the rule's cards names every source with its alerts and times (up to
  5,000), so that none drops out of the page. Each page says where every alert
  is: `report.json` lists them all, and `--all-alerts` gives each one its own
  card. Reports where no rule has more than 25 alerts are unchanged.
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

The work merged after 0.8.1 and before them, in commits `586a45b` to `e411ab1`:
the hardened agent mode, bounded readers of untrusted files, the threat model,
explained assessments, visible escape sequences and hidden characters in the
terminal and the reports, private report files written then renamed into place,
Windows programs started by their full path, the hash-pinned installer
dependencies, bounded warnings of followed sources, the app opened with a
one-time code and its log pages sandboxed, and linear long-query expressions in
two AI rules. `git log --oneline 711f42d..aa4025d` lists every commit.

## Reproduce

The script runs whatever Vigie its interpreter imports, or the source tree given
with `--src`. Run it from the newer tree, on each version in turn:

```bash
git worktree add /tmp/bench-base 711f42d
python tools/benchmark.py --src /tmp/bench-base/src --runs 3 --json before.json
python tools/benchmark.py --src src --runs 3 --json after.json
git worktree remove /tmp/bench-base

# 1M auth.log lines alone (about 3.5 GB of memory for 0.8.1)
python tools/benchmark.py --auth 1000000 --hammer 0 --agent 0 --windows 0 --hostile 0 --assess 0 --runs 3
```

Sizes are arguments (`--auth`, `--hammer`, `--agent`, `--windows`, `--hostile`,
`--assess`; 0 leaves an input out). One run of the defaults takes about 70 s of
CPU time with 0.8.1 and 25 s with `aa4025d`, plus the time to write the inputs:
with `--runs 3`, 3.7 and 1.4 minutes on the machine above. `--keep DIR` keeps
the inputs and the reports, to compare them; `--json FILE` saves the results,
every run included, with a description of the machine. Peak memory is not
measured on Windows.

## Known limits

- **Memory grows with the input.** `vigie analyze` still reads every event into
  memory before it runs the rules (about 1.1 KB per auth.log line), so peak memory
  grows with the input: 1.7 GB for 1M auth.log lines. A streaming analysis, which
  keeps only the events behind alerts, is the next step.
- **The JSON report lists every alert.** At 1M auth.log lines it is 408 MB. It is
  written as it is rendered and no longer held as one string, but it is as large
  as before; `--min-level` or the HTML and Markdown reports keep the output small.
- **AI agent logs** spend most of their time reading JSON and matching rules
  against long texts; the prefilters remove more than a third of the matching
  time, not all of it.
- **Three runs per input**, on a shared virtual machine: treat differences under
  about 10% as noise.
