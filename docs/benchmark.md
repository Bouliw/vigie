# Benchmark

How fast Vigie analyzes logs, how much memory it takes and how large its reports
get, measured with [`tools/benchmark.py`](../tools/benchmark.py) on generated
inputs. The tables compare Vigie 0.8.1 as released (`main`, commit `711f42d`)
with the performance changes that followed it, on the same inputs and the same
machine.

## Method

`tools/benchmark.py` writes each input to a temporary folder, then runs Vigie on
it as a child process:

```bash
vigie analyze <folder> -o <report> --plain --year 2026 --format html,md,json
vigie assess <questionnaire.csv> -o <report> --plain --no-open --format html,md,json
```

The inputs are fictitious and deterministic (fixed seed: two runs write the same
bytes). Addresses come from the IPv4 documentation ranges (RFC 5737), names are
examples, keys and hashes only look like secrets.

| Input | What it holds |
|---|---|
| auth.log | A month of a routine Linux server: cron and SSH sessions, sudo, and scanners passing by (brute force bursts, password spraying, a few successful logins after them) |
| auth.log, hammered | One address trying `root` about ten times a second: one correlation window that never closes |
| AI agent JSONL | Chat sessions with tool calls, tool results and retrievals; about 5% of the sessions carry an attack (prompt injection, jailbreak, leaked secrets, download and run) |
| Windows JSON | Security, System and Sysmon events as OTRF-style JSON lines, with failed logon bursts, Kerberos spraying and a few malicious command lines |
| Hostile agent records | Eight tool calls whose arguments repeat a download command (`curl curl curl ...`, 64 KiB each), the worst case of one rule's regular expressions |
| Questionnaire | 2,000 controls for `vigie assess`, the demo questionnaire repeated per site with random maturity levels |

For each run the script records:

- **CPU time**: user plus system time of the child, from the kernel's accounting
  (`os.wait4`);
- **wall time**;
- **peak RSS**: the child's resident memory high-water mark (`ru_maxrss`), the
  Python interpreter included;
- **events per CPU second**;
- the size of the HTML, Markdown and JSON reports, the alerts and the alert cards
  of the HTML report.

Results do not change: for every input above, `report.json` of the two versions
was compared line by line and is identical apart from the generation time and the
timeline (13.3 million lines at 1M auth.log lines). The timeline differs on
purpose: it now keeps the first and the last events instead of the first ones.

## Machine

| | |
|---|---|
| CPU | Intel Xeon Processor @ 2.10GHz, 2 virtual cores |
| RAM | 7.8 GB, no swap |
| OS | Linux 6.18 x86_64 (glibc 2.39), a cloud virtual machine |
| Python | 3.13.18 |
| Vigie | 0.8.1 (`main`) and the `performance` branch |
| Date | 2026-12-15 |

The machine was shared with other jobs while it ran, so wall times are noisy.
Compare CPU times: differences under about 10% are within the noise. The 1M-line
run was repeated: `main` took 98 and 112 s of CPU, the branch 34 and 36 s.

## Results

One run per input. CPU and wall times in seconds, sizes in MB (10^6 bytes).

| Input | Size | CPU s before | CPU s after | Change | Peak RSS MB before | Peak RSS MB after | Events / CPU s before | Events / CPU s after |
|---|---|---|---|---|---|---|---|---|
| auth.log, 100,000 lines | 10.4 MB | 9.56 | 3.99 | -58% | 398 | 206 | 10,461 | 25,064 |
| auth.log, 1,000,000 lines | 104.2 MB | 98.39 | 33.83 | -66% | 3,466 | 1,668 | 10,164 | 29,560 |
| auth.log hammered, 100,000 lines | 9.4 MB | 34.99 | 4.33 | -88% | 495 | 219 | 2,858 | 23,095 |
| AI agent JSONL, 100,000 records | 75.4 MB | 17.36 | 12.85 | -26% | 320 | 320 | 5,760 | 7,782 |
| Windows JSON, 100,000 events | 51.1 MB | 13.88 | 5.74 | -59% | 645 | 327 | 7,205 | 17,422 |
| Hostile agent records, 8 x 64 KiB | 0.5 MB | 12.45 | 0.53 | -96% | 47 | 48 | - | - |
| `vigie assess`, 2,000 controls | 0.6 MB | 0.74 | 0.75 | - | 50 | 51 | - | - |

Reports:

| Input | Alerts | HTML MB before | HTML MB after | Markdown MB before | Markdown MB after | JSON MB (both) | Cards before | Cards after |
|---|---|---|---|---|---|---|---|---|
| auth.log, 100,000 lines | 7,590 | 62.66 | 2.39 | 14.47 | 0.92 | 42.1 | 7,590 | 62 |
| auth.log, 1,000,000 lines | 75,815 | 613.83 | 2.39 | 139.43 | 0.92 | 407.5 | 75,815 | 62 |
| auth.log hammered, 100,000 lines | 10,000 | 86.49 | 1.52 | 19.10 | 0.62 | 58.4 | 10,000 | 1 |
| AI agent JSONL, 100,000 records | 350 | 2.93 | 1.64 | 0.65 | 0.40 | 1.55 | 350 | 174 |
| Windows JSON, 100,000 events | 11,685 | 97.23 | 2.84 | 23.11 | 1.32 | 58.0 | 11,685 | 75 |
| Hostile agent records, 8 x 64 KiB | 2 | 0.12 | 0.12 | 0.02 | 0.02 | 0.03 | 2 | 2 |
| `vigie assess`, 2,000 controls | - | 1.25 | 1.25 | 0.004 | 0.004 | 0.56 | - | - |

What the "after" column includes:

- **Bounded alert cards.** A rule with more than 25 alerts gets at most 25 cards in
  the HTML and Markdown reports: its alerts are grouped by key (the values a
  correlation groups by, such as a source address, or the host of a single-event
  alert), the busiest groups first. The report says what it grouped or left out;
  `report.json` still lists every alert, and `--all-alerts` gives each one its own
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

## Reproduce

The script runs whatever Vigie its interpreter imports, or the source tree given
with `--src`. Run it from the newer tree, on each version in turn:

```bash
python tools/benchmark.py --json after.json          # the installed Vigie, default sizes
git worktree add ../vigie-0.8.1 711f42d
python tools/benchmark.py --src ../vigie-0.8.1/src --json before.json

# 1M auth.log lines alone (about 3.5 GB of memory for 0.8.1)
python tools/benchmark.py --auth 1000000 --hammer 0 --agent 0 --windows 0 --hostile 0 --assess 0
```

Sizes are arguments (`--auth`, `--hammer`, `--agent`, `--windows`, `--hostile`,
`--assess`; 0 leaves an input out). The defaults take under a minute with the
branch and about two with 0.8.1 on the machine above. `--keep DIR` keeps the inputs
and the reports, to compare them; `--json FILE` saves the results with a
description of the machine. Peak memory is not measured on Windows.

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
- **One run per input**, on a shared virtual machine: treat differences under
  about 10% as noise.
