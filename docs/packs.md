# Packs

A pack holds a team's own settings for Vigie: the colors, font and logo of the
app, the reports and the assessment page, how its client reports look, the
language the pages open in and its own wording or languages, the questionnaires
it interviews with, the mappings to MITRE its experts have checked, and presets
for the kinds of assessment it runs. The core of Vigie stays the same for
everyone; a pack is data only, and Vigie never runs anything from it. Vigie
ships none.

[`examples/pack`](../examples/pack) is a complete pack to copy.

## Using a pack

| Where | How |
|---|---|
| Command line | `--pack PATH` on `vigie ui`, `analyze`, `demo`, `watch`, `assess`, `web build` and `mcp` |
| Everywhere on a computer | the `VIGIE_PACK` environment variable |
| For one user | a `pack` folder (or `pack.zip`) in Vigie's data folder |
| A standalone app | built with the pack inside (`VIGIE_BUNDLE_PACK=path` when running the PyInstaller spec) |

Vigie takes the first of these: `--pack`, then `VIGIE_PACK`, then the data
folder's pack, then the one bundled in the app. `--pack` and `VIGIE_PACK` name
a folder, a .zip, or the `vigie-pack.json` of a folder. A pack named by `--pack` or
`VIGIE_PACK`, or bundled, that cannot be used stops the command with the reason;
one in the data folder is left aside with a warning, so that a bad file there
never stops Vigie. The pages, and the Markdown summary of `vigie assess`, are
written in the pack's `default_locale` and with its texts, unless `--lang` (or,
in the app, the user's choice) says otherwise.

```bash
vigie pack check ./my-pack            # what it holds; --strict also fails on warnings
vigie pack messages fr.json --pack ./my-pack --from my-pack/locales/fr.json   # the texts to translate
vigie ui --pack ./my-pack             # the app, its reports and its assessment pages
vigie assess --pack ./my-pack --preset ransomware-review
vigie assess --pack ./my-pack --questionnaire short-interview -o out
vigie web build --pack ./my-pack -o site
vigie mcp --pack ./my-pack --allow-dir ./audits   # the MCP tools take its mapping library
```

An earlier, unreleased design read a `pack.json`: a folder that holds one
without a `vigie-pack.json` is refused with how to convert it (its `name` and
`lang` go to the manifest as `name` and `default_locale`, its colors, font and
logos to the theme).

## Layout

```
my-pack/
  vigie-pack.json          the manifest
  theme/theme.json         colors, font and logos of the pages; client report theme
  theme/logo.png
  theme/template.pptx      optional
  locales/fr.json          texts by key, one file per language
  questionnaires/*.csv     or .xlsx, .json: the formats vigie assess reads
  mappings/library.csv     validated mappings
  mappings/keywords.json   extra words for mapping from wording
  downloads/*              files the page offers to download
```

Every path is relative to the root and stays inside it, with `/` between
folders, and names the same file on every system: no `:` (a drive or a
stream on Windows), no `< > " | ? *` or control character, no device name
such as `NUL`, `CON` or `COM1` (with an extension too), no name that ends with
a dot or a space. A pack can be zipped;
the root may be the top folder of the .zip, the one that holds `vigie-pack.json`,
and then what lies beside it is not part of the pack. What the Finder of macOS
adds to a .zip (`__MACOSX/`, `._` files) is left out.

## vigie-pack.json

| Entry | Required | What it is |
|---|---|---|
| `pack_format` | yes | `1`. A pack made for a newer format is refused with a message to update Vigie. |
| `id` | yes | lowercase letters, digits, `.`, `_`, `-` |
| `name` | yes | shown on the page |
| `version` | | the pack's own version, shown on the page |
| `description` | | one paragraph |
| `default_locale` | | the language the pages open in: `en`, `fr`, or one of the pack's locales (`en` when absent) |
| `locales` | | `{"fr": "locales/fr.json", "de": "locales/de.json"}`: texts by key, over Vigie's |
| `theme` | | path of the theme file, or the theme itself as an object |
| `questionnaires` | | `[{"id", "title", "file", "description"}]` |
| `mappings` | | a path or a list of paths of mapping libraries, each named once |
| `keywords` | | path of extra words for mapping from wording |
| `presets` | | `[{"id", "title", "description", "rule", "sector", "groups", "ai_offense", "questionnaire"}]` |
| `downloads` | | `[{"title", "file", "description"}]`: .xlsx, .docx, .pptx, .pdf, .csv, .md or .txt, checked (see below) |

Unknown entries are reported as warnings and ignored, so a newer pack still
loads in an older Vigie of the same format.

The page offers the `downloads` as the team's own files, so each one is checked
when the pack is loaded, and `vigie pack check` reports what it finds. A file
listed several times is checked once, and the checks of a pack share their
budgets: the object streams of all its PDFs expand to 64 MB at most, and the XML
of all its documents is read up to 32 MB.

- Its name is letters, digits, spaces, `.`, `-` and `_`, so that it shows as it
  is (with a character that reverses the text, `x<U+202E>gnp.md` shows as
  `xdm.png`).
- A workbook, a document or a presentation holds no link to a file or address
  outside it, but hyperlinks to web pages and e-mail addresses (`http`,
  `https`, `mailto`); no embedded object (a chart's data included: make it a
  picture), ActiveX control, attached template, imported document (`altChunk`),
  macro, link to another workbook, DDE link or data connection; no macro-enabled
  type; no two parts whose names differ only by case.
- A document also holds no field that brings in a file, a picture or data from
  elsewhere, or that runs something: `DDE`, `DDEAUTO`, `INCLUDEPICTURE`,
  `INCLUDETEXT`, `INCLUDE`, `IMPORT`, `LINK`, `DATABASE`, `RD`, `MACROBUTTON`;
  no field whose type, or whose `HYPERLINK` target, another field writes; no
  `HYPERLINK` field to anything but a web page or an e-mail address; and no
  `updateFields` in its settings, which has Word update every field when it
  opens. Page numbers, tables of contents, references and formulas are kept. To
  keep what a refused field shows, unlink it in Word (select it, Ctrl+Shift+F9).
  Fields are read in every XML part, in Word's namespaces only, and may not begin
  or end across content Word may leave out (`mc:AlternateContent`, ignorable
  markup). Its parts are UTF-8 or UTF-16.
- A PDF names no `/JavaScript`, `/JS`, `/Launch`, `/EmbeddedFile`,
  `/EmbeddedFiles`, `/OpenAction`, `/AA`, `/GoToE`, `/GoToR`, `/RichMedia`,
  `/XFA`, `/SubmitForm` or `/ImportData`, and no thread action (`/S /Thread`,
  which may open another file), written with `#xx` escapes or not (`/JS` and
  `/AA` where a value follows them), in its objects or in its object streams; its
  links (`/URI`) go to web pages or e-mail addresses. Its object
  streams are found by their dictionary (`/Type /ObjStm`, or `/N` and `/First`)
  and must inflate whole with one Flate filter alone: their dictionary holds only
  `/Type`, `/N`, `/First`, `/Length`, `/DL`, `/Extends` and `/Filter`, with plain
  values, so no second filter (such as `/ASCIIHexDecode`), no predictor, and no
  comment, string or nested array a reader could read otherwise. A string, hex string or comment that holds
  `endobj` or `endstream`, a stream shorter than its `/Length`, inside a
  dictionary or whose keyword no end of line follows, and an `/ObjStm` outside
  the dictionary of a stream Vigie read, are refused: Vigie would not read the
  file as a reader does.
- A CSV holds no cell a spreadsheet would run as a formula: one that starts with
  `=`, `+`, `-` or `@` and is not a number, whether the spreadsheet splits lines
  on commas, semicolons or tabs. Start such a cell with an apostrophe to keep it
  as text.

A preset's `sector` is a sector key (`financial`) or its name, or the start of
its name (`Banking`): it is read as its key, and `vigie pack check` reports one
that ATT&CK does not know. With `groups` too, the threat profile is the groups
that target the sector and the groups named, together, as with `vigie assess
--sector ... --group ...`.

## Theme

```json
{
  "name": "Example",
  "light": {"accent": "#0f766e", "accent-on": "#ffffff"},
  "dark": {"accent": "#5eead4", "accent-on": "#0d1721"},
  "font": "\"Segoe UI\", Arial, sans-serif",
  "logo": {"file": "theme/logo.png", "box": [852, 18, 72, 18]},
  "logo_dark": "theme/logo-white.svg",
  "colors": {"primary": "#13212e", "accent": "#0f766e", "facilitated": "#b42318",
             "partial": "#fdb022", "partial_text": "#13212e"},
  "fonts": {"heading": "Arial", "body": "Arial"},
  "min_font_pt": 8,
  "footer": "Example team · For the client only",
  "pptx": {"template": "theme/template.pptx", "layout": "Title Only",
           "title_box": [36, 24, 888, 48], "content_box": [36, 84, 888, 420]}
}
```

The pages (the app, the HTML reports, the live report of a watch, the
assessment page, also inside the app):

- `light` and `dark` override the design tokens of the pages
  (`_tokens.css.j2`) by name: `paper`, `surface`, `ink`, `muted`, `line`,
  `accent`, `accent-on`, the severity colors... Only colors are accepted, as
  hexadecimal or `rgb()`/`rgba()`/`hsl()`/`hsla()`, each read in one way only, so
  that a wrong value fails at once.
- `font` replaces the text font: font names, letters, digits and quotes only.
- `logo` and `logo_dark` show beside the name of Vigie: a file name (SVG, PNG or
  JPEG of at most 256 KB), or, for `logo`, the PNG of the client report below,
  which the pages show too. They are shown as images, where an SVG cannot run
  scripts or load anything.

The client report (PowerPoint and PDF, built in the assessment page):

- Colors are `#rrggbb`: `primary`, `accent`, `ink`, `muted`, `paper`, `line`,
  one per status (`facilitated`, `unpreventable`, `partial`, `hindered`,
  `uncovered`, `unassessed`) and, for each status, the color of text written on
  it (`facilitated_text`, ...; white by default).
- `min_font_pt` (7 to 12) is the smallest text the client report may use: under
  7 pt is unreadable, over 12 pt a slide no longer holds its content.
- Boxes are `[x, y, width, height]` in points on a 960 x 540 pt slide (16:9).
- `logo` as `{"file", "box"}` is a PNG of at most 256 KB, placed in the box.
- `pptx.template` is a PowerPoint file (at most 15 MB) whose slide master,
  layouts and theme the client report reuses; its slides, if any, are dropped.
  `pptx.layout` names the layout the report's slides are put on; its title
  placeholder takes the slide title and `content_box` must leave room for what
  the master draws (logo, footer). What the report keeps of the template (its
  master, layouts, theme and what they use) may not link to a file or an address
  outside it, nor hold an embedded object, an ActiveX control or macros: a
  template that does is refused, since every client would open it. Its own
  slides, dropped, are not checked. Two parts whose names differ only by case
  are refused too (PowerPoint reads them as one), and so is a part name neither
  ASCII nor marked as UTF-8 in the .zip. The page writes every relationships
  part it keeps from the relationships it read, never as a copy.

Text and background pairs that read below 4.5:1 (WCAG 2.1 AA) are reported as
warnings: on the pages, in both modes, and in the client report, its text on its
paper and the text written on each status color.

## Languages and wording

Vigie's pages are in English and French (`src/vigie/i18n/`). A pack's locale
file gives texts by the keys of those catalogs:

```json
{
  "_name": "Deutsch",
  "assess.undo": "Rückgängig",
  "assess.pack.controls": {"one": "{n} Kontrolle", "other": "{n} Kontrollen"},
  "assess.method.controls_1_html": "... <b>...</b> ..."
}
```

- For a language Vigie has (`en`, `fr`), the pack's texts replace Vigie's where
  it gives one: its own wording. A new language (`de`, `pt-BR`) is added to the
  language menu of every page under its `_name`, and shows English where the
  pack gives no text.
- The manifest's own texts, its `name` and `description`, the `title` and
  `description` of each questionnaire, preset and download, and the theme's
  `footer`, are written in the pack's `default_locale` and stand for every
  language that does not translate them. A locale gives them in its language by
  their keys: `pack.name`, `pack.description`, `pack.questionnaires.<id>.title`,
  `pack.presets.<id>.description`, `pack.downloads.<n>.title` (`n` counts the
  downloads from 1), `pack.footer`... `examples/pack/locales/fr.json` gives the
  example's in French.
- `vigie pack messages de.json --pack my-pack --from my-pack/locales/de.json`
  writes every key a pack can give, its own with `--pack`, with the texts the
  locale file already has; `_english` gives each key's English (the manifest's
  words for the pack's own). `vigie pack check` counts, for each locale, the
  texts that neither Vigie nor the pack gives in that language; `--strict` fails
  on them.
- A text keeps the `{placeholders}` of its English; a count keeps its two forms,
  `one` and `other` (in French, 0 and 1 take `one`). Only keys ending in
  `_html` may hold markup, the tags of the catalogs (`<b>`, `<i>`, `<em>`,
  `<strong>`, `<code>`, `<kbd>`, `<br>`, `<span>`) without attributes; their
  values are written in, escaped. A text that breaks these rules, or a key Vigie
  does not have, is left out with a warning.
- MITRE's names and descriptions (tactics, techniques, mitigations) are not
  texts of Vigie: they stay in English, or in Vigie's French translation when
  the reader asks for it.

## Mapping library

The library of `vigie assess --links`, as the page exports it (Export,
*Mapping review*): one row per link, with the columns `control`, `title`,
`target`, `status`, `source`, `confidence`, `basis`, `ref`, `role`,
`validated_by`, `validated_on` (YYYY-MM-DD) and `notes` (CSV, JSON or Excel, by the suffix of
the file; see [the assessment method](assessment-method.md)). A pack's library comes first:
its links are applied before the links files given on the command line, then
the official framework mappings and the wording rules propose for what people
did not map. A row finds its control by its id, else by its wording (`title`),
compared without case, accents, punctuation or plural marks; leave `control`
empty in a library meant for several questionnaires. Rows that do not say who
made them come from the library, as validated links. The page applies the
pack's library to a questionnaire it starts from or imports, and keeps who
validated each link.

A library in the wide format, one row per control wording with its ids in
`mitigations` and `techniques` columns (`control`, `mitigations`, `techniques`,
`validated_by`, `validated_on`, `source`, `notes`), is read as rows of validated
links that follow the wording.

A cell that a spreadsheet would run as a formula is written with an apostrophe
first, and read back without it (`vigie.safeio`), by Vigie and by the page.

## Extra words

`keywords.json` has the shape of `src/vigie/assess/data/keywords.json`
(`context`, `model_words`, `offense`, and `mitigations` with their `terms`).
Its words are added to Vigie's own.

## Limits

| What | Limit |
|---|---|
| a pack, expanded | 60 MB, 400 files |
| what a pack uses | 60 MB and 400 files; a file used twice counts twice |
| one file | 20 MB (downloads 10 MB, template 15 MB, logo 256 KB) |
| a file of a .zip | may expand at most 200 times |
| the links of all the mapping libraries | 100,000 |
| texts per locale | 10,000, of 4,000 characters at most |
| questionnaires, presets, downloads, mapping files, locales | 100 each |

A .zip may not hold links, encrypted files, absolute paths or `..`, and its
entries are counted before it is opened; a folder may not hold links or
junctions, and a file it names must be inside it once every link is resolved.
JSON files are read within the limits of `vigie.safeio.load_json` (500,000
objects and arrays, 64 levels deep), each file is parsed once, and a mapping
library named twice is refused.
