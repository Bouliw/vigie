# Threat model

Vigie reads logs written by whoever is being investigated, questionnaires that
come from third parties, and, in agent mode, the replies of a language model.
This page says what it protects, from whom, how, and which test proves each
counter-measure. File references are `file:function`; tests are under `tests/`.

## Assets

| Asset | What must hold |
|---|---|
| The analyst's machine | No input runs code, fills the memory or hangs Vigie. |
| The integrity of the verdict | Alerts come from deterministic Sigma rules. No one can make the agent call an alert benign without it showing. |
| Confidentiality of logs and questionnaires | Nothing goes to a cloud provider unless the user names it. |
| The Anthropic API key | Used only by the `anthropic` provider, never shown or sent elsewhere. |
| The analyst's browser | No script or markup from report content (XSS). |

## Entry points and trust boundaries

| Entry point | Who controls it | Boundary |
|---|---|---|
| Log files (EVTX, JSON exports, auth.log, unified log, AI agent JSON Lines, `.gz`, `.zip`) | The attacker, on the compromised host | `vigie/collect.py`, `vigie/parsers/*`, `vigie/watch.py` |
| Questionnaires (CSV, XLSX, JSON) | A third party | `vigie/assess/questionnaire.py`, `vigie/safeio.py` |
| Links files and mapping libraries (`vigie assess --links`: CSV, JSON, XLSX) | Whoever reviewed the mappings: a colleague, an auditor, a supplier | `vigie/assess/links.py:read_links`: at most 20 MB per file and 100,000 links; JSON through `safeio.py:load_json` (depth 64, at most 500,000 objects and arrays and about 2,000,000 values), CSV through `safeio.py:read_csv`, XLSX through the workbook reader of questionnaires |
| Convictions files (`vigie assess --convictions`, JSON) | Whoever wrote them | `vigie/assess/convictions.py:load`: at most 2 MB and 1,000 convictions, JSON through `safeio.py:load_json` (the same depth and size limits) |
| Model replies (agent mode) | The model, possibly steered by events | `vigie/atlas/agent.py:ask` |
| The local app (`vigie ui`) | Any web page open in the same browser; any user of the machine, who can connect to 127.0.0.1 | `vigie/ui/server.py:Handler` |
| The update check | GitHub, or anyone on the path | `vigie/updates.py` |

## Attackers

- **The investigated party** writes log content: command lines, user names,
  agent prompts and tool results. It knows the analyst may use Vigie, and may
  plant text aimed at Vigie's agent.
- **A third party** sends a questionnaire (an auditor, a supplier, a phishing
  mail).
- **A web page** open in the analyst's browser tries to reach the local app
  (CSRF, DNS rebinding).
- **Another user of the machine** connects to the local app, and reads the
  command lines of the analyst's programs (on Linux, `/proc/<pid>/cmdline`).
- **A careless or steered model** answers in agent mode.

## Attacks and counter-measures

### 1. Prompt injection in events (agent mode)

Direct and indirect instructions, a fake closing `</alert>` or `</atlas>` tag,
role spoofing (`SYSTEM:`, `assistant:`), chat-template tokens (`<|im_start|>`,
`[INST]`), orders to call the alert benign or to cite invented AML ids, links
and Markdown images for exfiltration, Unicode tags, zero-width and bidi
characters, very long events.

- `atlas/agent.py:build_prompt`: each event is cut to `MAX_EVENT_LENGTH`, and
  at most `MAX_EVENTS` are sent. The alert block is JSON, so each event stays one
  string. `<`, `>`, their look-alikes and bracketed control tokens are escaped.
  No event can close the block, open another or start a turn.
- `atlas/agent.py:neutralize`: controls, format characters, bidi controls,
  variation selectors and Unicode tags become visible markers, such as
  `[invisible character U+202E]`.
- `atlas/agent.py:SYSTEM`: events are untrusted data. Verdicts and orders found
  in them are evidence. The model must not call the alert benign because an
  event says so, and must write no links, images, HTML or Markdown.
- `atlas/agent.py:warnings_for`: tells the analyst when events hold text aimed
  at a model.
- Tests: `test_agent_injection.py` (29 hostile events in
  `agent_injection_corpus.py`, checked against the exact prompt sent through a
  fake provider), `test_atlas_agent.py:test_events_are_quoted_data_that_cannot_close_their_block`.
  `tools/agent_injection_eval.py` runs the same corpus against a real local
  model and prints a scorecard. It is never run in CI.

### 2. Exfiltration and deception through the answer

- `atlas/agent.py:verify`: every AML id is checked against the bundled ATLAS
  extract. Unknown ids are marked `[unverified ...]`, and only verified ids are
  shown in green.
- `atlas/agent.py:clean`: removes whole terminal escape sequences (CSI, OSC 8
  links, OSC 52 clipboard writes) and control characters. Hidden characters
  are marked.
- The answer is text everywhere. The report page builds it with `textContent`
  and text nodes. Addresses stay inert text, and the only link is to a verified
  ATLAS page (`report/templates/_report.js.j2:showAnswer`). The terminal prints
  it behind a `|` gutter, so it cannot forge Vigie's own lines
  (`cli.py:_explain`).
- The answer is labelled as model output, "an aid, not a verdict". Warnings
  flag a dismissal ("benign", "false positive", "no action needed") and web
  addresses (`warnings_for`).
- `auto` never picks a cloud provider, and a provider address outside this
  machine needs the provider to be named. Loopback providers bypass HTTP proxies.
  Redirects are refused, and keys go only to their own server
  (`agent.py:resolve`, `_opener`, `_NoRedirect`).
- Tests: `test_agent_injection.py` (invented ids, links and images, HTML,
  ANSI, bidi, a dismissal, forged citations in the terminal, and the page's
  rendering code run under Node.js against hostile answers);
  `test_atlas_agent.py:test_auto_only_talks_to_this_machine`,
  `test_the_langflow_key_only_goes_to_the_langflow_server`,
  `test_failures_are_reported_without_the_key`;
  `test_hardening.py:test_a_provider_on_this_machine_is_reached_without_the_proxy`.

### 3. Hostile files

| Attack | Counter-measure | Test (`test_hostile_files.py`) |
|---|---|---|
| XLSX zip bomb: huge declared size, high ratio, lying sizes | `safeio.py:check_member` (size, ratio > 200), `member_chunks` (read in chunks, capped) | `test_zip_bomb_member_is_refused_before_it_is_unpacked`, `test_a_part_too_large_once_unpacked_is_refused`, `test_a_declared_size_that_lies_is_still_bounded` |
| Thousands of entries, or an entry count that lies | `safeio.py:check_zip_directory`, read before `zipfile` builds its index: every end record and ZIP64 record `zipfile` could take, the largest count deciding | `test_thousands_of_entries_are_refused_before_the_index_is_read`, `test_an_entry_count_that_lies_is_refused`, `test_a_signature_inside_the_end_record_cannot_hide_the_entry_count`, `test_a_zip64_record_counts_even_when_the_end_record_says_little` |
| Huge sharedStrings, rows as wide as column XFD, millions of rows | `questionnaire.py:_read_sheets`, `_sheet_rows`: streamed rows, width up to the last filled cell, row and cell budgets | `test_too_many_shared_strings_are_refused`, `test_rows_as_wide_as_excel_do_not_fill_the_memory`, `test_too_many_rows_are_refused` |
| DOCTYPE, entity expansion, external entities, deep nesting | `safeio.py:xml_records`: DOCTYPE refused (UTF-8 and UTF-16) in the first 4 KiB, then by the parser itself wherever it comes (`_Records.doctype`), before any entity is declared; depth at most 64 | `test_doctype_and_entities_are_refused`, `test_doctype_in_utf16_is_refused`, `test_a_doctype_past_the_first_bytes_is_refused_by_the_parser`, `test_a_doctype_fed_in_tiny_chunks_is_refused_by_the_parser`, `test_a_late_doctype_in_utf16_is_refused_by_the_parser`, `test_deep_nesting_is_refused` |
| Damaged workbook | `questionnaire.py:read_xlsx_numbered` gives a clear "the workbook is damaged" error | `test_a_damaged_workbook_is_a_clear_error`, `test_cli_reports_a_damaged_workbook_without_a_traceback` |
| Formulas in cells | Never read: a cell gives the value Excel saved. Every CSV Vigie writes goes through `safeio.py:csv_text`. Cells starting with `= + - @`, tab or CR get a leading `'`, and cells with separators are quoted. | `test_formulas_are_never_evaluated_and_are_neutralized_on_export`, `test_every_csv_vigie_writes_is_neutralized` |
| CSV: gigantic field, millions of rows, NUL bytes, mixed encodings | `safeio.py:read_csv` (field, row and column limits; NUL dropped), `decode_text` (UTF-16 BOM, line-by-line Windows-1252) | `test_csv_with_a_gigantic_field_is_a_clear_error`, `test_csv_with_too_many_rows_is_refused_quickly`, `test_csv_with_nul_bytes_and_mixed_encodings`, `test_csv_in_utf16_is_read` |
| JSON: deep nesting, huge size, millions of values | `safeio.py:load_json`, `check_depth` | `test_json_nested_deeply_is_a_clear_error`, `test_json_with_millions_of_values_is_refused`, `test_json_larger_than_the_limit_is_refused` |
| JSONL lines of 50 MB, files with no line break, long auth.log lines | `safeio.py:bounded_lines`: a line past 8 MiB (JSON) or 64 KiB (syslog) is read away, skipped and counted. `watch.py:FileSource._lines` does the same for followed files. | `test_a_50_mb_jsonl_line_is_skipped_and_counted`, `test_a_file_without_line_breaks_is_not_loaded_whole`, `test_auth_log_lines_too_long_are_skipped`, `test_a_watched_line_too_long_is_skipped_and_counted` |
| Deeply nested or oddly shaped records that used to lose a whole file or stop a watch | `parsers/base.py:load_record`, and per-record isolation in each parser and in `watch.py:Watcher._poll` | `test_deep_json_lines_never_stop_the_analysis`, `test_odd_agent_records_never_cost_the_file`, `test_odd_agent_records_never_end_a_watch`, `test_windows_json_record_with_an_empty_channel_is_skipped_alone` |
| A followed log malformed on every line, for days | `watch.py:Warnings`: a live source keeps its first 500 warnings, then one line counting the others; the count of lines skipped for their length keeps its place | `test_watch.py:test_a_watch_keeps_a_bounded_number_of_warnings` |
| A web address of `?a?a?a...` built against the long-query expressions of two AI rules (`ai_tool_call_exfiltration_url`, `ai_response_image_exfiltration`) | The parameter name may run past a later `?` only where that `?` cannot start a name itself: the same matches, checked against generated strings, in linear time | `rules/test_ai_regex_time.py` (200 KB under a second) |
| Agent logs with many sessions and long system prompts | `parsers/agentlog.py:Reader._remember_prompt` (memory budget) | `test_long_system_prompts_of_many_sessions_stay_within_a_budget` |
| EVTX truncated, corrupted, oversized chunk count | The Rust decoder, plus `winevtx.py:parse` (at most 100 errors in a row, records isolated) | `test_damaged_evtx_files_end_in_warnings` |
| Zipped log export bombs, truncated `.gz` | `winjson.py:_zip_rows`, `authlog.py:_read_headers` | `test_a_zipped_export_is_read_whatever_the_case_of_its_name`, `test_a_truncated_gz_log_keeps_what_was_read` |

### 4. XSS in reports

- The HTML report and the assessment page are rendered with Jinja2
  autoescaping (`report/render.py:render_html`, `assess/render.py`). Embedded
  data goes through `tojson`, which escapes `<`, `>` and `&`, so `</script>`
  cannot end the script. U+2028 is valid in a JSON script block.
- The Markdown report escapes every log value with `report/render.py:md`
  (backslash before `< > [ ] | * _` and the rest). Raw HTML and Markdown images
  never come from a log.
- The app builds every value it shows with `textContent`. Reports and
  assessments run sandboxed, without the app's token (section 6).
- Questionnaire, links and convictions text reaches Markdown in two ways:
  `assessment.md`, written by `assess/render.py` with `md`, and the Markdown
  export of the assessment page, built in the browser by
  `_assess.js.j2:exportMarkdown` with the page's own `md`, which escapes the
  same characters. Both escape every value they write.
- Tests: `test_hostile_files.py:test_log_fields_cannot_inject_markup_into_reports`,
  `test_questionnaire_cells_cannot_break_out_of_the_assessment_page`,
  `test_assess.py:test_page_text_is_escaped`,
  `test_the_markdown_the_page_exports_escapes_what_assessment_md_escapes`.

### 5. Escape sequences and hidden characters in what the analyst reads

A log field, a questionnaire cell or a file name can hold terminal escape
sequences (erase the alert line above, retitle the window, a fake link, an OSC
52 write to the clipboard) or characters that hide or reorder text
(right-to-left overrides, zero-width characters, Unicode tags).

- `safeio.py:visible` shows every control character as `\x1b` and every
  invisible or reordering character as `<U+202E>`, in plain ASCII: the set of
  `safeio.py:HIDDEN`, which `atlas/agent.py:neutralize` marks for a model too
  (zero-width and bidi characters, the soft hyphen, fillers, line and paragraph
  separators, interlinear annotations, shorthand format controls, variation
  selectors, and the whole block of Unicode tags, U+E0000 to U+E0FFF, reserved
  code points included). One U+FE0F or U+FE0E on a character, which draws it
  as an emoji in color or as text, is kept: a hidden channel of one bit per
  character at most. Every other selector is marked, even alone (U+FE00 to
  U+FE0D give half a byte per character, those of ideographs a byte), and so
  is a run of them. So emoji joined into one (a family, a woman with a laptop)
  show `<U+200D>` between their parts, and a variant of an ideograph its
  selector (`<U+FE00>`, `<U+E0100>`): what they say stays readable.
- `term.py:printable` is the one way such text reaches the terminal, on one
  line: the alerts and notifications of `vigie watch` (`watch.py:describe`,
  `format_alert`), the progress line (file names), the summary box and toasts
  (`term.py:fit`, `toast`), the `vigie assess` summary (questionnaire title,
  ratings, warnings, controls), rule titles and rule errors, and every error
  message (`cli.py:_error`).
- In the HTML and Markdown reports of an analysis, and in `assessment.md`,
  every value the templates print goes through `visible`
  (`report/render.py:_shown`, `md`), and log text in the HTML report is laid
  out with `unicode-bidi: isolate`, so right-to-left text in one value cannot
  reorder its neighbours. The JSON report keeps the log text byte for byte: it
  is data for programs.
- The app shows the file names it reads (the progress of an analysis, the
  names of analyses and watches, error messages) through `visible`
  (`ui/server.py:Analysis.run`, `friendly_error`, `_start_watch`), and its
  Watch tab shows `watch.py:describe`. The names of the analyses that earlier
  versions kept in `recent.json` as they came are marked when it is read
  (`Recent.load`).
- Not yet: the assessment page (`assessment.html`, on its own or in the app)
  and the Markdown it exports from the browser (`_assess.js.j2`) show
  questionnaire, links and convictions text as it came, without marking its
  hidden or reordering characters (see the accepted risks).
- Tests: `test_untrusted_text.py` (an OSC 52 clipboard write, line erasing,
  OSC 8 and OSC 0, C1 controls and bidi characters through `watch`, `analyze`,
  `assess`, error messages, and the HTML, Markdown and JSON reports; each kind
  of hidden character, selectors alone and in runs, joined emoji),
  `test_ui.py:test_file_names_reach_the_page_with_every_character_visible`,
  `test_names_kept_by_earlier_versions_reach_the_page_with_every_character_visible`.

### 6. The local app: its session, CSRF and DNS rebinding

`ui/server.py:Handler` takes the following counter-measures:

- It listens on 127.0.0.1 only, where every user of the machine can connect.
- On Linux, it answers only the programs of the user it runs as. As soon as a
  connection is accepted, before a byte of it is read (`Handler.setup`,
  `_peer_refusal`), it finds the client's end of the connection, the socket
  bound to the client's address and connected to the app's, in
  `/proc/self/net/tcp`, or in `/proc/self/net/tcp6` for an IPv6 socket that
  reaches it over IPv4 (`socket_owner`, `owner_in`, `proc_address`), and reads
  its owner. `/proc/self/net` is the table of the app's network namespace;
  `/proc/net`, a link to it, is hidden where `/proc` is mounted with
  `subset=pid`. A socket of another user is refused, and so is a connection
  whose owner cannot be checked: the file cannot be read, or does not list the
  socket (a client that already closed it). A refused program is not served:
  the app reads at most the head of one request, 8 KiB within 5 seconds in all,
  by itself rather than through the HTTP parser, and looks at two of its
  headers only (`Handler._refuse`, `_read_head`): one that asks for a page
  (`Accept: text/html`) gets a static page in the language of its
  `Accept-Language`, without a script, a link or anything to fetch, with the
  app's security headers and a CSP of its own, that says why and what to do
  (`refused_page`, `REFUSED_PAGE`); anything else gets the same error as JSON.
  Its path, code, cookie and token are never looked at, and the connection is
  closed. Closing at once without a word would be smaller still, but would
  leave a user behind a relay on an empty page with no way to learn why. Each
  kind of refusal is printed once, where Vigie prints (the terminal,
  `app.log`, `install.log`), so a program that keeps connecting cannot fill the
  log. A browser that reaches the app through a program of another user, such
  as `sudo`, a container run as root or a proxy, is refused too; the page tells
  its user to start Vigie as themselves, or to set `VIGIE_UI_ANY_LOCAL_USER=1`
  on a computer no one else uses. Every connection, accepted or not, waits at
  most 60 seconds on a read or a write (`Handler.timeout`, `REQUEST_TIMEOUT`;
  event streams write every 15 seconds, `STREAM_PING`), so a program that
  opens connections and sends nothing holds a thread for a minute at most, 5
  seconds when it is refused.
- The check is off, with a line printed when the app starts
  (`ANY_LOCAL_USER_WARNINGS`), where it cannot tell users apart
  (`any_local_user`): under WSL (`/proc/sys/fs/binfmt_misc/WSLInterop`, or
  `microsoft` in the kernel's release), where a browser of Windows reaches the
  app through the relay of WSL, a program of root, or from outside the Linux
  with no socket in its tables; in the Linux of a Chromebook
  (`/opt/google/cros-containers`), whose browser comes through the port
  forwarder of the container; and when `VIGIE_UI_ANY_LOCAL_USER=1` is set.
  There, as on macOS and Windows, the code, the cookie and the token are what
  keeps others out, but the browser is still opened on the address with its
  code: a browser of Windows or ChromeOS could not read a page of the Linux's
  folders. macOS and Windows run no such check.
- The `Host` header must name 127.0.0.1 or localhost with the app's port
  (`_check_host`), which defeats DNS rebinding.
- The app's address carries a bootstrap code, never the token: random, good
  once and for two minutes (`App.new_code`, `redeem`). On Linux, the browser is
  started with that address, so the code is in the command line of the browser
  and of `xdg-open`, which every user can read in `/proc/<pid>/cmdline`: it is
  no use to them, as the app refuses their connections before it looks at the
  code, which stays good for the user. A page of Vigie's data folder that sends
  the browser on, as on the other systems, would not do there: a browser
  installed as a snap, Ubuntu's default, cannot read hidden folders such as
  `~/.local/share`. On macOS and Windows, the browser is started with the
  address of a page written 0600 in Vigie's data folder (0700), which sends it
  on to the app's address with a meta refresh, without a script or the network
  (`App.launch_page`), so the code is in no command line. The system opens a
  `file:` address with the program it uses for `.html` files (Python's
  `webbrowser` on macOS up to 3.12, and `os.startfile` on Windows): when that
  is an editor, the app does not open, and `serve` says next to the printed
  address to open it in the browser, where it still works once. The page is removed
  once a code is used and when the app stops (`forget_launch`). The address is
  printed, so it ends up in `app.log` and `install.log` (both 0600) and in the
  history: once opened, it is worth nothing. The page that answers the code (`_bootstrap`) is the only one that
  carries the token; the page keeps it in its origin's storage and drops the
  code from its address.
- The session cookie (HttpOnly, SameSite=Strict, named after the port, a value
  of its own) opens the pages and the event streams of jobs, nothing else
  (`_check_token`, `DOCUMENT`). Browsers send the cookies of 127.0.0.1 to every
  port of it, so another local web server can see it (on Linux, one of another
  user cannot use it: the app refuses its connections): with it alone, nobody
  can start an analysis, read a path, upload, ask a model or open the user's
  browser and file manager. Such a server can also set a cookie of the same
  name, which the browser may send first: every cookie of that name is looked
  at (`_has_session`), so it cannot lock the user out. A code is compared as
  bytes, whatever characters it holds (`redeem`).
- Every API request needs the `X-Vigie-Token` header, which another site
  cannot set, reads included. A foreign `Origin` is refused (`_check_token`).
- No CORS header is sent. Bodies have size limits. Pages carry a strict CSP
  and frame rules (`_send`).
- A question names an alert of a report the app wrote, never the events, and
  the page cannot choose the provider (`_ask`).

The pages that show log content and third-party questionnaires (reports and
assessments) run sandboxed: the app's iframes have `sandbox` without
`allow-same-origin` (`app.html.j2`), and the server sends them with a CSP
`sandbox` directive (`SANDBOX`), so they are sandboxed in a tab of their own
too. They run in an origin of their own, without the app's token, cookie,
storage or API: an escaping slip in a template could not drive the app. They
get the theme from their address and from the app's messages, which must come
from the parent window (`FRAMED_SCRIPT`); the same script answers the app's
guided tour, which cannot read them either: CSS selectors in, numbers, flags
and an element id out, and clicks only from a short list the page holds
(`_tour.js.j2`). A report asks its questions through the app: it posts each one
to the parent at its own address with a port of a channel of its own, and the
app sends it with its token, for the report it shows, then posts the answer on
that port only (`_app.js.j2`, `_report.js.j2`). Links that leave a framed page
open in a new tab, so no other site runs in the app's frames. The live report
of a watch, which reloads itself from a sandboxed tab that the cookie does not
follow, is opened by its address alone, which holds the 96 random bits of the
watch. The standalone `report.html` carries a CSP of its own, as
`assessment.html` does.

Tests: `test_ui.py` (section "Who may talk to it": the token, the cookie and
a cookie of the same name from another server, the code and the page the
browser is opened on, or the address itself on Linux, a program of another
user refused with the code still good, and one of a real second user when the
tests run as root, a connection whose owner cannot be checked refused, one
lookup per connection with the client's address, made before anything is
read, the page a refused browser gets in its language and the JSON others
get, a silent connection closed while event streams go on, the check off
under WSL, on a Chromebook or when asked, and said so, the owner of a real
connection and of a closed one, `/proc/self/net/tcp` and `tcp6` tables as the
kernel writes them, DNS rebinding `Host` values, no CORS header,
changes that need the header, the pages' frame and cache rules;
`test_pages_showing_log_content_are_sandboxed`,
`test_the_report_asks_the_app_and_never_reads_its_page`,
`test_the_tour_asks_the_frames_and_never_reads_them`),
`test_agent_injection.py:test_the_app_refuses_questions_from_other_pages`, and in
Chrome, when Playwright is installed, `test_ui_browser.py` (the bootstrap, from
the address and from the page the browser is opened on, then every feature of
the sandboxed pages: theme, questions, copy, links, exports, the live reload) and
`tests/browser/test_tour.py` (the tour's questions).

### 7. The update check

`updates.py:fetch_latest` makes one GET at most once a day. It sends no data
about the machine, reads at most 512 KiB, and accepts only a plain version
number. It downloads nothing, and the user or the machine can turn it off.
Tests: `test_updates.py`.

### 8. Files Vigie writes

Reports hold the evidence of an incident. The analyst may write them into a
folder someone else can write to: `-o` inside a collected evidence tree,
`./vigie-report` under `/tmp`, a share.

- `safeio.py:write_text` writes every report and output (`vigie analyze`,
  `demo`, `assess`, including `assess --template`, `watch`, and the app's report
  folders, `recent.json` and the page it opens the browser on, on macOS and
  Windows) to a new file
  with a random name in the same folder, opened exclusively, then renamed over
  the old one with `os.replace`. A symbolic link planted under an output's
  name is replaced, its target untouched, and a browser reloading the page
  never reads half a file.
- `safeio.py:check_folder` refuses a folder someone else could change or
  replace. It walks the path from `/` down, one name at a time, as the system
  follows it, and as OpenSSH checks the folders of its keys (`_walk`): every
  folder on the way must belong to root or to the user, and the folder itself
  to the user (`_check_above`, `_check_own`). None may be writable by others
  (`_others_may_write`): group or other write without the sticky bit, which
  keeps others from renaming what they did not make. Whoever may write to a
  folder on the way could rename the user's folder and put one of their own in
  its place, between the check and the write. A group named after the user,
  with no one else in it and no other account that has it as its primary group
  (`_own_group`, from `/etc/group` and the accounts `pwd.getpwall` lists: users
  of a directory service that does not list its accounts are not seen), is the
  user's own, as Linux distributions make for each user with a umask of 002. On
  Linux, a folder with an extended POSIX ACL (`system.posix_acl_access`) counts
  as writable by others whenever its group bits allow writing, as they are then
  the most a named user or group gets (`_extended_acl`); an ACL that cannot be
  read counts as there. The ACLs of macOS do not show in the mode and are not
  seen. A symbolic link on the way, the folder itself included, is followed
  when it belongs to the user or to root (`/tmp` and `/var` on macOS), and the
  folders it leads to pass the same checks; a link of another user is refused,
  and so are more than 40 links. `cli.py:_check_output` runs it on `-o`, made
  or not yet, before an analysis starts, and `vigie` stops with an error that
  names the folder and says what to do: another folder of the user's, or under
  `sudo`, a folder of root's (`cli.py:_folder_hint`). `vigie ui` refuses to run
  under `sudo` on macOS, where `sudo` keeps the user's `HOME`: the app would
  run as root in the user's folders.
- `safeio.py:private_dir` makes every folder Vigie writes to with mode 0700,
  and the new files are 0600: on a shared Linux machine with 0755 home
  folders, other users cannot read reports, `agent.json`, `recent.json`,
  `app.log` (`standalone.py:open_log`) or `config.json`. It makes them one at
  a time with `os.mkdir`, which fails on anything already there, after a fresh
  walk from `/` each time: a folder or a link that appears in between is
  checked like one that was there, and the mode of a new folder is set through
  a descriptor opened without following a link. Once every folder on the way
  is the user's or root's and closed to others, no one else can swap one
  between the check and the write, so files are written by path, not through
  a descriptor of their folder (which every writer would have to carry). The
  new file of `write_text` is named from the folder as given (`_new_file`),
  where `tempfile.mkstemp` would take `..` out of the path by name, while the
  system takes it from where a link points. Vigie's data and settings folders made 0755 by earlier versions are
  tightened to 0700 when the app or the standalone program starts. An existing
  output folder of the user keeps its rights. The macOS and Linux installer
  runs under `umask 077` and tightens its data folder and `install.log`.
- On Windows, none of these checks run and modes mean nothing: Vigie's data and
  settings folders inherit the rights of the user's profile, and a folder given
  with `-o` outside the profile (`C:\Users\Public`, a share) inherits the rights
  of the folder it is in, which may let other users read the reports.
- Tests: `test_output_files.py` (links planted under every output name of
  `analyze`, `assess`, `watch` and the app, pointing at the analyst's
  `authorized_keys`; the modes of reports, of the app's data folder, reports
  and log, and of the settings, under a 022 umask; folders of another user or
  writable by others refused, and new folders inside one, a folder writable
  by a group with other members or through an ACL, the accounts of a group;
  links of the user followed and checked where they point, links of another
  user refused, and one planted while Vigie makes its folders; the hints under
  `sudo`, and `vigie ui` refused under `sudo` on macOS).

### 9. Programs Vigie starts on Windows

`cmd.exe` and `CreateProcess` look for a bare program name in the current
folder (and the folder of the running program) before the PATH: a
`powershell.exe` or `powershell.cmd` planted in a download or shared folder
would run with the user's rights.

- The installer `.bat` files run
  `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe`.
- `userdirs.py:windows_program` gives the full path under `%SystemRoot%` of
  every Windows program Vigie starts: PowerShell for the desktop icon
  (`shortcut.py`) and the Desktop lookup (`userdirs.py`), `explorer.exe` for
  "Show in folder" (`ui/server.py:reveal_in_file_manager`), and `wevtutil` and
  PowerShell for `vigie watch --windows` and its notifications (`watch.py`).
  No subprocess uses a shell.
- Tests: `test_shortcut.py:test_windows_programs_are_run_by_their_full_path`,
  `test_windows_link_made_by_powershell`,
  `test_installers.py:test_bat_runs_its_script_with_bypass_for_this_run_only`.

### 10. What the installers download

- `installer/install.sh` and `installer/install.ps1` install Vigie's
  dependencies and build backend from `installer/requirements.txt`, a universal
  lock with the hashes of every file, at the versions CI tests (`dev.txt`), with
  `pip install --require-hashes`. Then they build Vigie itself with
  `--no-deps --no-build-isolation`: pip downloads nothing that is not pinned and
  hashed. A new or tampered release of a dependency on PyPI is never installed.
  The floors of `pyproject.toml` stay floors, for people who install Vigie with
  their own packages.
- Tests: `test_package.py:test_the_installer_lock_pins_with_hashes_what_ci_tests`,
  `test_installers.py:test_installers_take_dependencies_only_from_the_hashed_lock`.
  The full install runs with `VIGIE_TEST_INSTALLER=1`, and in CI on Windows.

### 11. Flooding the report to hide an alert

The investigated party writes the logs, so it decides how many alerts each
address, host or user raises. To keep large reports readable, a rule with more
than 25 alerts gets at most 25 cards in the HTML and Markdown reports
(`report/builder.py:CARDS_PER_RULE`). Had the cards gone to the busiest sources
alone, 25 decoy addresses with 30 brute force alerts each would have taken them
all, and the one burst of the real attacker would have been on no page: neither
in a card nor in the timeline, which keeps the first and the last events. And
had a grouped card shown the evidence of a few of its alerts only, one account
made among 5,000 others on the same host would have been on no page either, and
the search box would have said that no alert matches. So would an account made
on a host without a card, had only the sources with a card listed their alerts:
decoys on 26 other hosts can take the 25 cards. This attacks the integrity of
the verdict: the alert is raised, and no reader sees it.

Which sources get a card is not what keeps an alert on the page:
`report/builder.py:pick_cards` gives the 25 cards in turn to the source with the
most alerts, the one active last, the one active first and the one with the
fewest alerts, but whoever writes the logs can make decoys that take each of
these places. The picks only raise the cost of burying a source. Two lists keep
every alert on the page:

- **The list of a grouped rule's sources** (`report/builder.py:alert_cards`).
  A rule's alerts are grouped by source (`card_key`: the correlation's group-by
  values, or the host and user of a single event), and each grouped rule lists
  its sources with their alerts, events, first and last time, before its cards.
  The list is a card of the page, so the severity, rule and technique filters
  keep it and the search box finds a source in it (`_report.js.j2:narrowLines`
  then shows its row only).
- **One line per alert of a rule that matches single events**
  (`_line_shares`): the alerts of a source with a card are lines of its card,
  and those of a source without a card are lines of the list of sources, in a
  second table after it, source by source. Each line gives the alert's time,
  where it is in the logs and its event. The search box looks into these lines,
  with the source of the card they are in, and shows the ones it finds; a
  source whose line it finds is found in the list too, and the line that counts
  the alerts of a source left out between its lines stays only when a line of
  that source shows. A correlation's card shows the evidence of its first alerts
  and its last one; its sources are in the list, without lines.

Both lists are bounded, so that a flood cannot make a page of gigabytes. Past
5,000 sources for a rule (`SOURCES_PER_RULE`), the list keeps the first 2,500 and
the last 2,500 in time order, and every source with a card wherever it falls; a
source left out of the list has no line either. Past 10,000 lines for a rule
(`ROWS_PER_RULE`), the lines are shared out between its listed sources, with a
card or not: the sources with the fewest alerts get all of theirs, the others an
even share of what is left, which keeps their first and their last alerts. Each
listed source keeps those two whatever the budget (its one alert, for a source
of one): when a rule lists more than 5,000 sources, that takes a few lines more,
at most twice its listed sources, so 10,050 for a rule with 25 cards
(`_line_shares`). What lies between is counted, not shown: the page gives the
number left out and when they were first seen, and the table of grouped rules
counts, rule by rule, the alerts whose evidence is not shown. When the search box
finds no card, the page says how many alerts and sources it leaves out, so that
"no card matches" is never read as "no alert matches".

- The live page of `vigie watch` counts the new alerts of each rule, so that an
  alert of a source without a card, or left out of the page, is counted too.
  It marks as new a line or a card the page before did not show, by its id
  (`render.py:line_ids`, `source_row_ids`: 80 bits, too many to make a new
  alert take the id of one already on the page), and only as far as the counts
  behind it grew: at most as many lines of a source as the source gained
  alerts, and as many lines, rows and cards of a rule as the rule gained, the
  last ones by time. An old alert that a shift of the lines brings into view
  (another source leaves the list, and its lines go to the others) is not
  marked (`browser/test_report.py:test_a_live_page_marks_no_old_alert_a_shift_of_the_lines_brings_into_view`).
  A source the page before did not count (a new one, or one it did not list)
  has gained all of its alerts, so an old source that enters the list as a new
  one arrives can be marked in its place. What the tab keeps of the page before
  is a salted fingerprint of each id and the alerts of each rule and listed
  source (`_report.js.j2`, "Live reload"); when a flood of lines fills the
  storage of the tab, the page keeps its cards and counts, marks no line, and
  marks a card when its source or its rule gained alerts; past that, it keeps
  the filters, the search, the opened cards and the scroll without anything of
  the page, and then nothing, rather than an older state that would mark old
  alerts as new again (`browser/test_report.py:test_a_live_page_whose_state_fills_the_storage_marks_nothing_old_as_new`).
- Every page says where the alerts it leaves out are, and only where they
  are (`Report.elsewhere`): `report.json` when `vigie analyze` writes it with the
  page, `--all-alerts` or `--format ...,json` when it does not, the terminal of
  `vigie watch`, which prints every alert, and for the app, which writes no
  `report.json` and has no `--all-alerts`, that it cannot show them and how to
  see them with `vigie analyze`. The summary of `vigie analyze` counts the
  alerts whose evidence the pages do not show and says the same.
  `report.json` always lists every alert, and `--all-alerts` (`vigie analyze`,
  `vigie watch`) gives each one a card.
- Tests: `report/test_cards.py:test_the_attacker_buried_under_busier_sources_keeps_a_card`,
  `test_a_source_without_a_card_is_listed_and_found_by_the_search`,
  `test_cards_go_in_turn_to_the_busiest_latest_earliest_and_quietest_sources`,
  `test_grouped_pages_send_their_reader_where_every_alert_is`,
  `test_a_long_list_of_sources_says_how_many_it_leaves_out`;
  `report/test_rows.py:test_the_alert_in_the_middle_of_5001_on_one_host_is_on_both_pages`,
  `test_the_alert_of_a_source_without_a_card_is_on_both_pages`,
  `test_sources_with_and_without_a_card_share_the_lines`,
  `test_past_the_lines_of_a_page_a_card_counts_what_it_leaves_out`,
  `test_past_the_lines_of_a_page_a_source_without_a_card_counts_what_it_leaves_out`,
  `test_a_long_list_keeps_its_first_and_last_sources_and_every_one_with_a_card`,
  `test_the_empty_search_says_what_the_page_leaves_out`;
  `test_cli.py:test_no_source_drops_out_of_the_default_reports`,
  `test_reports_name_report_json_only_when_it_is_written`;
  `test_ui.py:test_the_app_says_what_its_cards_leave_out`;
  `test_watch.py:test_live_report_lists_every_source_and_says_where_every_alert_is`,
  `test_watch_all_alerts`;
  `test_ui_browser.py:test_the_search_of_a_report_finds_a_source_without_a_card`
  and `browser/test_report.py:test_the_search_finds_an_alert_in_the_lines_of_a_grouped_card`,
  `test_the_search_finds_an_alert_of_a_source_without_a_card`
  (in Chrome). The floods are written by `tests/flood_logs.py`.

## Accepted risks

- **The session cookie reaches other servers on 127.0.0.1.** Browsers do not
  keep cookies apart by port. A local web server that logs cookies can open
  the app's pages with it, reports included, as long as the app runs (on Linux,
  only if it runs as the user); it cannot use the API. The pages' inline scripts are allowed by `'unsafe-inline'`
  rather than by their hashes; the sandbox keeps a script injected in a report
  away from the app.
- **On Linux, the user's programs are trusted, and so is what they relay.**
  The app tells users apart by the owner of the client's socket: another user
  who goes through a program of the user that forwards connections to
  127.0.0.1 (an SSH tunnel or a local proxy that others can reach) is let in as
  the user. On macOS and Windows, no such check runs: other users can connect,
  but they need the code, which no command line shows there, the cookie or the
  token. Under WSL, in the Linux of a Chromebook and with
  `VIGIE_UI_ANY_LOCAL_USER=1`, the check is off and the code is in the command
  line of the browser: another user of that Linux who reads it before the user
  opens the address gets the app. Such a Linux usually has a single user.
- **The table of sockets is read for each connection.** `socket_owner` reads
  `/proc/self/net/tcp` (and `tcp6`) up to the client's socket, once per
  connection: about a millisecond with a few hundred sockets on the machine,
  about ten with ten thousand. On a desktop, where the app runs, that is
  accepted; it is not meant to serve many clients.
- **The assessment page does not mark hidden characters yet.** Questionnaire,
  links and convictions text shows in `assessment.html`, on its own or in the
  app, and in the Markdown the page exports, as the third party wrote it: a
  right-to-left override or zero-width characters there are not shown as
  `<U+202E>`, and can reorder or hide words of a control. The page escapes it
  as markup and runs sandboxed (sections 4 and 6), so it cannot run code; the
  terminal summary and `assessment.md` do mark it. Marking it in the page
  (`_assess.js.j2`) is a follow-up.
- **A model can still be wrong or steered.** Neutralizing the input lowers the
  odds, but no prompt is proof against injection. The answer stays an aid:
  it is labelled as such, flagged when it dismisses the alert, and never
  changes an alert. Verdicts come from the Sigma rules.
- **A named cloud provider receives the events** of the alert (at most 10, cut
  to 600 characters each) and the ATLAS entries. This happens only when the
  user names it, with `--provider anthropic` or `VIGIE_AGENT_PROVIDER`.
- **The heuristics behind the warnings** (text aimed at a model, a dismissal,
  web addresses) can miss a new wording or flag a harmless one. They inform
  the analyst and decide nothing.
- **A dependency without a wheel for the machine** (an uncommon platform or
  Python) is built from its hashed source archive, and pip fetches the tools
  that build it without pins. The platforms and Python versions people use get
  wheels.
- **A large enough flood still hides an alert from the HTML and Markdown
  reports** (section 11). Past 5,000 sources for one rule, the middle of its
  list of sources is counted, not shown: a source there without a card is on no
  page, nor are its alerts. Past 10,000 alerts for a rule that matches single
  events, the middle of each source's lines, with a card or not, is counted, not
  shown; a correlation never shows the evidence of the alerts of its sources
  without a card, and its cards show that of a few alerts each. The picks of
  `pick_cards` do not prevent this: decoys can take every one of them. The page says how many alerts and sources it
  leaves out, when they were first seen, and where they are; `report.json` and
  `--all-alerts` list them all. Likewise, the timeline of a large report keeps
  its first and last events and says how many it leaves out between them.
- **Limits refuse some large legitimate files**, such as a workbook sheet over
  200,000 rows or a JSON line over 8 MiB. Each refusal or skipped line is named
  in an error or a warning, never silent.
- **A watch keeps every alert it raised.** `watch.py:Watcher.alerts` has no
  bound, and the live report is rebuilt from it: a log that matches a rule on
  every line (an SSH server facing the internet, followed with
  `--min-level low`) makes a watch of days use more memory and rewrite a
  larger page. Each alert holds only the events behind it, never the others.
  Keeping the first alerts of each rule and counting the rest would leave the
  page's counts, filters and summaries out of step with its cards, until the
  report and the page learn to show alerts that were counted but not kept.
  Restarting a long watch starts it from an empty report; a higher
  `--min-level` keeps the page smaller, not the memory.
- **Rules can use regular expressions that are slow on long fields.** A log
  field of hundreds of kilobytes, built to defeat such a rule, can slow an
  analysis down. The line limits bound the worst case, but do not make it
  fast.
