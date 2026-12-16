# Accessibility

Vigie's app, its guided tour, the HTML report and the assessment page aim at
[WCAG 2.1](https://www.w3.org/TR/WCAG21/) level AA, in English and in French,
in light and dark mode, on a desktop screen and on a phone.

## How it is checked

**Automated audit, in CI.** `tests/browser/` drives the app in Google Chrome
with Playwright and runs [axe-core](https://github.com/dequelabs/axe-core)
4.14.1 (pinned by hash) on four screens: the welcome dialog over the home
screen, the tour's first step, a report and an assessment, each in English,
in French and in dark mode with animations on. The rules are those of WCAG 2.0
and 2.1, levels A and AA, plus axe's best practices, and any finding fails the
build, minor ones included. The audit waits for fades and slides to end, so
that contrast is measured on what a reader sees.

**Behaviour, in CI.** The same tests go through the whole tour by mouse and by
keyboard, check that focus stays in the tour while it runs and comes back to
the *Guided tour* button when it ends, that a screen reader is told each step,
that the tour works on a 390-pixel screen, and that no request leaves the
computer.

**During development.** The same audit was also run on the first steps of the
tour, on a phone-sized screen, on reports and assessments opened on their own
and with a sample brand pack in both themes; each screen was checked at 320
CSS pixels wide (the reflow criterion).

## What a user can count on

- **Keyboard.** Every control is a native button, link, field or `<dialog>`.
  The tour moves with the arrow keys and closes with Esc; Tab stays inside it
  while it runs. Menus and the definition bubbles close with Esc and give focus
  back to what opened them. A *Skip to the content* link starts each page.
- **Focus.** Focus is always visible, and the tour gives it to its main button
  at each step, without scrolling the page under it.
- **Screen readers.** The tour is a modal dialog named by its step's title and
  described by its text; a live region says "Step 3 of 15: Bring your logs".
  Buttons are named by the words they show (WCAG 2.5.3), with any extra detail
  after them. When the page is in French and a MITRE or rule text is shown in
  English, that text carries `lang="en"`, so it is read with the right voice
  (WCAG 3.1.2), and the page's `lang` follows the language menu.
- **Words.** Technical words are buttons: focus, hover or tap one for a plain
  definition.
- **Reflow and zoom.** The app, the report and the assessment fit a 320-pixel
  window without horizontal scrolling of the page; the tour's bubble docks at
  the bottom of small screens.
- **Motion.** With *reduce motion* set in the system, nothing slides, fades or
  scrolls smoothly.
- **Colour.** Text meets 4.5:1 against its background in both themes; status
  colours always come with a word (*Facilitated*, *High*…), never alone. A brand
  pack whose colours fall below 4.5:1 is reported when it is loaded. In Windows
  high-contrast mode, the tour's light and bubble use the system colours.

## Known limits

- The audit runs in Chrome only.
- No test runs a real screen reader: what one announces is checked through the
  accessible names, roles and live regions the browser computes.
- An automated audit finds part of the problems only; a review with people who
  use assistive technology has not been done yet.
- In the report, rows of filter chips scroll sideways on narrow screens rather
  than wrapping, to keep the alerts in view.
- A brand pack can lower contrast below 4.5:1: Vigie warns but does not refuse
  it.

Found something that gets in the way? Please
[open an issue](https://github.com/Bouliw/vigie/issues).
