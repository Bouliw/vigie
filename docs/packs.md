# Packs

A pack holds a team's own settings for Vigie: how its client reports look,
the language of the assessment page, the questionnaires it interviews with,
the mappings to MITRE its experts have checked, and presets for the kinds of
assessment it runs. The core of Vigie stays the same for everyone; a pack is
data only, and Vigie never runs anything from it.

[`examples/pack`](../examples/pack) is a complete pack to copy.

## Using a pack

| Where | How |
|---|---|
| Command line | `--pack PATH` on `vigie assess`, `vigie ui` and `vigie web build` |
| Everywhere on a computer | the `VIGIE_PACK` environment variable |
| A standalone app | built with the pack inside (`VIGIE_BUNDLE_PACK=path` when running the PyInstaller spec) |

`--pack` wins over `VIGIE_PACK`, which wins over a bundled pack.

```bash
vigie pack check ./my-pack            # what it holds; --strict also fails on warnings
vigie assess --pack ./my-pack --preset ransomware-review
vigie assess --pack ./my-pack --questionnaire short-interview -o out
vigie web build --pack ./my-pack -o site
```

## Layout

```
my-pack/
  vigie-pack.json          the manifest
  theme/theme.json         colors, fonts, logo, footer, PowerPoint template
  theme/logo.png
  theme/template.pptx      optional
  locales/fr.json          one file per language
  questionnaires/*.csv     or .xlsx, .json: the formats vigie assess reads
  mappings/library.csv     validated mappings
  mappings/keywords.json   extra words for mapping from wording
  downloads/*              files the page offers to download
```

Every path is relative to the root and stays inside it. A pack can be zipped;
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
| `default_locale` | | the language the page opens in (`en` when absent) |
| `locales` | | `{"fr": "locales/fr.json"}`; English is built in |
| `theme` | | path of the theme file |
| `questionnaires` | | `[{"id", "title", "file", "description"}]` |
| `mappings` | | a path or a list of paths of mapping libraries |
| `keywords` | | path of extra words for mapping from wording |
| `presets` | | `[{"id", "title", "description", "rule", "sector", "groups", "ai_offense", "questionnaire"}]` |
| `downloads` | | `[{"title", "file", "description"}]`: .xlsx, .docx, .pptx, .pdf, .csv, .md or .txt |

Unknown entries are reported as warnings and ignored, so a newer pack still
loads in an older Vigie of the same format.

A preset's `sector` is a sector key (`financial`) or its name, or the start of
its name (`Banking`): it is read as its key, and `vigie pack check` reports one
that ATT&CK does not know. With `groups` too, the threat profile is the groups
that target the sector and the groups named, together, as with `vigie assess
--sector ... --group ...`.

## Theme

```json
{
  "name": "Example",
  "colors": {"primary": "#13212e", "accent": "#0f766e", "facilitated": "#b42318",
             "partial": "#fdb022", "partial_text": "#13212e"},
  "fonts": {"heading": "Arial", "body": "Arial"},
  "min_font_pt": 8,
  "logo": {"file": "theme/logo.png", "box": [852, 18, 72, 18]},
  "footer": "Example team · For the client only",
  "pptx": {"template": "theme/template.pptx", "layout": "Title Only",
           "title_box": [36, 24, 888, 48], "content_box": [36, 84, 888, 420]}
}
```

- Colors are `#rrggbb`: `primary`, `accent`, `ink`, `muted`, `paper`, `line`,
  one per status (`facilitated`, `unpreventable`, `partial`, `hindered`,
  `unassessed`) and, for each status, the color of text written on it
  (`facilitated_text`, ...; white by default). The page uses `accent` in light
  mode.
- `min_font_pt` (7 to 12) is the smallest text the client report may use: under
  7 pt is unreadable, over 12 pt a slide no longer holds its content.
- Boxes are `[x, y, width, height]` in points on a 960 x 540 pt slide (16:9).
- The logo is a PNG of at most 1 MB.
- `pptx.template` is a PowerPoint file (at most 15 MB) whose slide master,
  layouts and theme the client report reuses; its slides, if any, are dropped.
  `pptx.layout` names the layout the report's slides are put on; its title
  placeholder takes the slide title and `content_box` must leave room for what
  the master draws (logo, footer). What the report keeps of the template (its
  master, layouts, theme and what they use) may not link to a file or an address
  outside it, nor hold an embedded object, an ActiveX control or macros: a
  template that does is refused, since every client would open it. Its own
  slides, dropped, are not checked.

## Translations

A locale file maps English text to its translation:

```json
{
  "Weakest link": "...",
  "{n} control": "...",
  "{n} controls": "...",
  "method.levels": "... *m* ... {scale} ... **facilitated** ..."
}
```

- `vigie pack messages fr.json --from my-pack/locales/fr.json` writes every
  text of the page and of its exports, with the translations the locale file
  already has; empty entries are left to translate. `vigie pack check` counts
  what a locale leaves in English.
- Keep every `{placeholder}`: an entry that loses or adds one is dropped with a
  warning.
- A count comes in two entries, one and many (`{n} control`, `{n} controls`).
  In French, 0 and 1 take the first.
- Paragraphs with markup have a key (`method.levels`) instead of their English
  text, which the catalog gives under `_paragraphs`. Their translation may use
  `**bold**`, `*italic*`, `` `code` ``, `[text](1)` for the first link of the
  paragraph (a translation cannot add a link of its own) and the values
  `{scale}`, `{facilitated}`, `{hindered}`, `{detection}`, `{rules}`,
  `{version}`, `{date}`. The page builds this markup as text nodes, never as HTML.
- MITRE's names (tactics, techniques, mitigations) stay in English.

## Mapping library

A CSV with the columns `control`, `mitigations`, `techniques`, `validated_by`,
`validated_on` (YYYY-MM-DD), `source` and `notes`, one row per control wording.
A control of a questionnaire that names no MITRE id takes the mapping of the
row whose wording matches its title, compared without case, accents,
punctuation or plural marks. The page exports a questionnaire's mappings in
this format (Export, *Mappings to MITRE, for a library*): a mapping proposed
from wording is marked as such in `notes`, to check before it joins a library.
A cell that starts with `=`, `+`, `-`, `@`, a tab or a carriage return is
written with an apostrophe first, so that a spreadsheet never runs it as a
formula; Vigie drops that apostrophe when it reads the file back.

## Extra words

`keywords.json` has the shape of `src/vigie/assess/data/keywords.json`
(`context`, `model_words`, `offense`, and `mitigations` with their `terms`).
Its words are added to Vigie's own.

## Limits

| What | Limit |
|---|---|
| a pack, expanded | 60 MB, 400 files |
| what a pack uses | 60 MB and 400 files; a file used twice counts twice |
| one file | 20 MB (downloads 10 MB, template 15 MB, logo 1 MB) |
| a file of a .zip | may expand at most 200 times |
| messages per locale | 10,000 |
| questionnaires, presets, downloads, mapping files, locales | 100 each |

A .zip may not hold links, encrypted files, absolute paths or `..`; a folder
may not hold links.
