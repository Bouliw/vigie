"""The guided tour of the app, driven in a real browser."""

from __future__ import annotations

import json

import pytest

STEPS = 15
# Steps that explain a part of a page, by number (1-based); the others are centered.
LIT = {2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14}
FRENCH = {"locale": "fr-FR"}
PHONE = {"viewport": {"width": 390, "height": 844}, "is_mobile": True, "has_touch": True}
DARK = {"color_scheme": "dark", "reduced_motion": "no-preference"}


def count(page) -> str:
    return page.locator("#tour-count").text_content().strip()


def settle(page) -> None:
    """Wait until the tour has moved to its step and can go on."""
    page.wait_for_function(
        "() => { const n = document.getElementById('tour-next');"
        " const pop = document.querySelector('.tour-pop');"
        " return n && !n.disabled && VigieTour.running() && !VigieTour.moving()"
        " && !pop.getAnimations({subtree: true}).some(a => a.playState === 'running'); }",
        timeout=30000,
    )


def forward(page) -> None:
    before = count(page)
    page.click("#tour-next")
    page.wait_for_function(
        "before => document.getElementById('tour-count').textContent !== before",
        arg=before,
        timeout=30000,
    )
    settle(page)


def spot(page) -> dict:
    return page.evaluate(
        "() => { const s = document.querySelector('.tour-spot');"
        " const r = s.getBoundingClientRect();"
        " return {w: r.width, h: r.height, x: r.left, y: r.top,"
        " empty: s.classList.contains('is-empty')}; }"
    )


def bubble(page) -> dict:
    return page.evaluate(
        "() => { const r = document.querySelector('.tour-pop').getBoundingClientRect();"
        " return {x: r.left, y: r.top, right: r.right, bottom: r.bottom,"
        " vw: innerWidth, vh: innerHeight}; }"
    )


def inside_viewport(box: dict) -> bool:
    return (
        box["x"] >= 0 and box["y"] >= 0 and box["right"] <= box["vw"] and box["bottom"] <= box["vh"]
    )


def test_first_launch_offers_the_tour_then_never_again(session):
    page = session.open()
    welcome = page.locator("#welcome")
    assert welcome.evaluate("d => d.open")
    assert page.locator("#welcome-tour").inner_text() == "Take the tour"
    assert page.locator("#welcome-skip").inner_text() == "Skip"
    assert page.evaluate("document.activeElement.id") == "welcome-tour"
    page.click("#welcome-skip")
    assert not welcome.evaluate("d => d.open")
    for _ in range(30):  # the dialog's close event comes a moment later
        if page.evaluate("document.activeElement && document.activeElement.id") == "tour-start":
            break
        page.wait_for_timeout(50)
    assert page.evaluate("document.activeElement.id") == "tour-start"
    page.reload()
    page.wait_for_timeout(600)
    assert not page.locator("#welcome").evaluate("d => d.open")
    settings = json.loads(page.evaluate("fetch('/api/settings', {headers: {'X-Vigie-Token': localStorage.getItem('vigie-token')}}).then(r => r.text())"))
    assert settings["tour_seen"] is True


def test_the_whole_tour_from_home_to_the_assessment(session):
    page = session.open()
    page.click("#welcome-tour")
    settle(page)
    seen = []
    for step in range(1, STEPS + 1):
        assert count(page) == f"Step {step} of {STEPS}"
        title = page.locator("#tour-title").inner_text()
        assert title and page.locator("#tour-body").inner_text()
        seen.append(title)
        lit = spot(page)
        if step in LIT:
            assert not lit["empty"] and lit["w"] > 20 and lit["h"] > 10, (step, title, lit)
            assert page.locator("#tour-note").is_hidden(), (step, title)
        else:
            assert lit["empty"], step
        assert inside_viewport(bubble(page)), (step, title)
        if step == 4:
            assert page.locator("#tour-next").inner_text() == "Analyze the example"
        if step == 5:
            assert page.evaluate("VigieApp.view()") == "results"
        if step == 10:
            assert page.evaluate("VigieApp.view()") == "assess"
        if step == 12:
            drawer = page.frame_locator("#assess-frame").locator("#drawer")
            assert drawer.is_visible()
        if step < STEPS:
            forward(page)
    assert len(set(seen)) == STEPS
    # The last step invites to try an example.
    assert page.locator("#tour-try").inner_text() == "Try with an example"
    assert page.locator("#tour-next").inner_text() == "Finish"
    page.click("#tour-next")
    assert page.locator(".tour").is_hidden()
    # Leaving the tour closed what it opened.
    assert page.frame_locator("#assess-frame").locator("#drawer").is_hidden()


def test_the_keyboard_drives_the_tour(session):
    page = session.open(wait_welcome=False)
    page.evaluate(
        "document.getElementById('welcome').open && document.getElementById('welcome').close()"
    )
    page.focus("#tour-start")
    page.keyboard.press("Enter")
    settle(page)
    assert count(page) == f"Step 1 of {STEPS}"
    page.keyboard.press("ArrowRight")
    settle(page)
    page.keyboard.press("ArrowRight")
    settle(page)
    assert count(page) == f"Step 3 of {STEPS}"
    page.keyboard.press("ArrowLeft")
    settle(page)
    assert count(page) == f"Step 2 of {STEPS}"
    # Focus stays in the tour's dialog.
    for _ in range(8):
        page.keyboard.press("Tab")
        assert page.evaluate("!!document.activeElement.closest('.tour-pop')")
    page.keyboard.press("Escape")
    assert page.locator(".tour").is_hidden()
    assert page.evaluate("document.activeElement.id") == "tour-start"
    # It starts again from the beginning.
    page.keyboard.press("Enter")
    settle(page)
    assert count(page) == f"Step 1 of {STEPS}"


def test_the_dialog_is_described_for_screen_readers(session):
    page = session.open(wait_welcome=False)
    page.evaluate("VigieTour.start()")
    settle(page)
    pop = page.locator(".tour-pop")
    assert pop.get_attribute("role") == "dialog"
    assert pop.get_attribute("aria-modal") == "true"
    assert page.locator("#tour-title").inner_text() == pop.evaluate(
        "p => document.getElementById(p.getAttribute('aria-labelledby')).textContent"
    )
    page.keyboard.press("ArrowRight")
    settle(page)
    assert page.locator("#tour-live").inner_text().startswith(f"Step 2 of {STEPS}:")
    assert page.locator("#tour-exit").get_attribute("aria-label") == "Exit the guided tour"


@pytest.mark.parametrize("session", [FRENCH], indirect=True)
def test_the_tour_in_french(session):
    page = session.open()
    assert page.locator("#welcome-tour").inner_text() == "Voir la visite"
    assert page.locator("#welcome-skip").inner_text() == "Passer"
    page.click("#welcome-tour")
    settle(page)
    assert count(page) == f"Étape 1 sur {STEPS}"
    assert page.locator("#tour-next").inner_text() == "Suivant"
    assert page.locator("#tour-prev").inner_text() == "Précédent"
    assert page.locator("#tour-exit").inner_text() == "Quitter"
    # Switching language while the tour runs rewrites it at once.
    page.evaluate("VigieI18n.set('en')")
    assert count(page) == f"Step 1 of {STEPS}"


def test_the_welcome_dialog_switches_language(session):
    page = session.open()
    page.check('#welcome input[value="fr"]')
    assert page.locator("#welcome-title").inner_text().startswith("Vigie montre")
    assert page.evaluate("document.documentElement.lang") == "fr"
    settings = json.loads(page.evaluate("fetch('/api/settings', {headers: {'X-Vigie-Token': localStorage.getItem('vigie-token')}}).then(r => r.text())"))
    assert settings["lang"] == "fr"


@pytest.mark.parametrize("session", [PHONE], indirect=True)
def test_on_a_phone_the_bubble_stays_on_screen(session):
    page = session.open(wait_welcome=False)
    page.evaluate(
        "document.getElementById('welcome').open && document.getElementById('welcome').close()"
    )
    page.evaluate("VigieTour.start()")
    settle(page)
    for _ in range(6):
        box = bubble(page)
        assert inside_viewport(box), box
        forward(page)


@pytest.mark.parametrize("session", [DARK], indirect=True)
def test_dark_theme_and_motion(session):
    page = session.open(wait_welcome=False)
    page.evaluate(
        "document.getElementById('welcome').open && document.getElementById('welcome').close()"
    )
    page.evaluate("VigieTour.start()")
    settle(page)
    surface = page.evaluate(
        "getComputedStyle(document.documentElement).getPropertyValue('--surface')"
    )
    background = page.evaluate(
        "getComputedStyle(document.querySelector('.tour-pop')).backgroundColor"
    )
    assert surface.strip() == "#132130" and background == "rgb(19, 33, 48)"
    forward(page)
    forward(page)


def test_try_with_an_example_opens_the_chosen_one(session):
    page = session.open(wait_welcome=False)
    page.evaluate(
        "document.getElementById('welcome').open && document.getElementById('welcome').close()"
    )
    page.evaluate("VigieTour.start()")
    settle(page)
    page.evaluate(f"VigieTour.go({STEPS - 1})")
    settle(page)
    page.check('.tour-picks input[value="health"]')
    page.click("#tour-try")
    page.wait_for_function("() => VigieApp.view() === 'results'", timeout=60000)
    assert page.locator("#results-title").inner_text() == "Example: hospital"


def run_axe(script, page, frame_selector: str | None = None) -> list[dict]:
    if script is None:
        pytest.skip("VIGIE_AXE is not set: no axe-core to audit with")
    if frame_selector:
        target = page.locator(frame_selector).element_handle().content_frame()
    else:
        target = page.main_frame
    # Contrast is measured once fades and slides have ended (spinners loop forever).
    target.wait_for_function(
        "() => document.getAnimations().every(a => a.playState !== 'running'"
        " || a.effect.getTiming().iterations === Infinity)"
    )
    target.evaluate(script)
    result = target.evaluate(
        "() => axe.run(document, {runOnly: {type: 'tag',"
        " values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'best-practice']}})"
    )
    return [
        {"id": v["id"], "impact": v["impact"], "nodes": [n["target"] for n in v["nodes"]][:5]}
        for v in result["violations"]  # every finding, whatever its impact
    ]


@pytest.mark.parametrize("session", [{}, FRENCH, DARK], indirect=True)
def test_accessibility_of_the_app_and_its_pages(session, axe):
    page = session.open()
    assert run_axe(axe, page) == []  # the welcome dialog over the home screen
    page.click("#welcome-tour")
    settle(page)
    assert run_axe(axe, page) == []  # the tour's first step
    for _ in range(4):
        forward(page)  # to the report
    page.evaluate("VigieTour.stop()")
    assert run_axe(axe, page, "#report-frame") == []
    page.evaluate("location.hash = '#/assess/' + VigieTour.report().id")
    page.wait_for_function("() => VigieApp.view() === 'assess'")
    page.frame_locator("#assess-frame").locator("#chain-list .node").first.wait_for()
    assert run_axe(axe, page, "#assess-frame") == []
