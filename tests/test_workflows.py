"""The GitHub workflows and Dependabot keep their properties, checked without GitHub."""

import re
from pathlib import Path

import pytest
import yaml

WORKFLOWS = Path(__file__).parent.parent / ".github" / "workflows"
pytestmark = pytest.mark.skipif(not WORKFLOWS.is_dir(), reason="needs the repository")


def load(name):
    return yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))


def triggers(workflow):
    return workflow.get("on", workflow.get(True))  # YAML 1.1 reads a bare `on` as true


def steps():
    for path in sorted(WORKFLOWS.glob("*.yml")):
        for name, job in load(path.name)["jobs"].items():
            for step in job.get("steps", []):
                yield f"{path.name}:{name}", step


def test_actions_are_pinned_to_a_commit():
    for where, step in steps():
        if "uses" in step:
            assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", step["uses"]), where


def test_checkouts_do_not_keep_the_token():
    checkouts = [
        (where, s) for where, s in steps() if s.get("uses", "").startswith("actions/checkout@")
    ]
    assert checkouts
    for where, step in checkouts:
        assert step.get("with", {}).get("persist-credentials") is False, where


def test_only_the_signing_jobs_can_mint_an_oidc_token():
    minting = {
        f"{path.name}:{name}"
        for path in WORKFLOWS.glob("*.yml")
        for name, job in load(path.name)["jobs"].items()
        if (job.get("permissions") or {}).get("id-token") == "write"
    }
    assert minting == {
        "apps.yml:provenance",
        "sign-releases.yml:sign",
        "scorecard.yml:analysis",
        # GitHub Pages deploys with an OIDC token; the job runs deploy-pages only.
        "pages.yml:deploy",
    }
    deploy = load("pages.yml")["jobs"]["deploy"]
    assert [step["uses"].split("@")[0] for step in deploy["steps"]] == ["actions/deploy-pages"]
    apps = load("apps.yml")["jobs"]
    for build in ("windows", "macos"):
        assert apps[build]["permissions"] == {"contents": "read"}
    assert apps["provenance"]["if"].startswith("github.event_name == 'push' && startsWith(")


def test_a_release_waits_for_ci_and_its_signatures():
    assert "workflow_call" in triggers(load("ci.yml"))
    jobs = load("apps.yml")["jobs"]
    assert jobs["tests"]["uses"] == "./.github/workflows/ci.yml"
    assert set(jobs["release"]["needs"]) == {
        "plan", "tests", "gate", "windows", "macos", "provenance",
    }  # fmt: skip
    # Nothing is attested or signed before CI and the gate passed (in this repository: a
    # repository that calls the workflow builds a commit CI checked here).
    assert set(jobs["provenance"]["needs"]) == {"plan", "tests", "gate", "windows", "macos"}
    own = "(needs.tests.result == 'success' && needs.gate.result == 'success')"
    for job in ("provenance", "release"):
        condition = " ".join(jobs[job]["if"].split())
        assert own in condition, job
        assert "needs.windows.result == 'success' && needs.macos.result == 'success'" in condition
    assert jobs["tests"]["if"] == "needs.plan.outputs.own-release == 'true'"
    gate = "\n".join(step.get("run", "") for step in jobs["gate"]["steps"])
    assert 'git merge-base --is-ancestor "$GITHUB_SHA" origin/main' in gate
    assert jobs["gate"]["permissions"] == {"contents": "read"}
    script = "\n".join(step.get("run", "") for step in jobs["release"]["steps"])
    assert "sigstore.json" in script  # uploaded with the zips, never left behind


def test_signing_by_hand_runs_from_main_only():
    workflow = load("sign-releases.yml")
    assert set(triggers(workflow)) == {"release", "workflow_dispatch"}
    from_main = "github.event_name == 'release' || github.ref == 'refs/heads/main'"
    assert workflow["jobs"]["tags"]["if"] == from_main
    job = workflow["jobs"]["sign"]
    assert job["if"] == f"({from_main}) && needs.tags.outputs.tags != '[]'"
    script = job["steps"][-1]["run"]
    assert "cosign verify-blob" in script and "already signed" in script


def test_signing_waits_for_the_release_job_of_the_same_tag():
    """apps.yml replaces the files of a release in the group release-<tag>; signing takes the
    group of the tag it signs, one job per tag, whatever the number of tags asked for."""
    release = load("apps.yml")["jobs"]["release"]
    assert release["concurrency"] == {"group": "release-${{ github.ref_name }}"}
    jobs = load("sign-releases.yml")["jobs"]
    sign = jobs["sign"]
    assert sign["needs"] == "tags"
    assert sign["strategy"]["matrix"] == {"tag": "${{ fromJSON(needs.tags.outputs.tags) }}"}
    assert sign["strategy"]["fail-fast"] is False
    assert sign["concurrency"] == {"group": "release-${{ matrix.tag }}"}
    script = sign["steps"][-1]["run"]
    assert sign["steps"][-1]["env"]["TAG"] == "${{ matrix.tag }}"
    assert "for tag in" not in script and "$TAGS" not in script
    listing = jobs["tags"]["steps"][-1]
    assert listing["env"]["TAGS"] == "${{ github.event.release.tag_name || inputs.tags }}"
    assert "gh release list --exclude-drafts --limit 5" in listing["run"]
    assert jobs["tags"]["outputs"] == {"tags": "${{ steps.list.outputs.tags }}"}


def test_builds_use_the_pinned_backend():
    commands = [step["run"] for _, step in steps() if "run" in step]
    builds = [
        line
        for c in commands
        for line in c.splitlines()
        if re.search(r"pip (wheel|install).* (-e )?\.$", line)
    ]
    assert builds
    for line in builds:
        assert "--no-build-isolation" in line, line


def test_newer_pythons_are_tested():
    matrix = load("ci.yml")["jobs"]["test"]["strategy"]["matrix"]
    assert "3.14" in matrix["python-version"]
    prereleases = [entry for entry in matrix["include"] if entry["prerelease"]]
    assert [entry["python-version"] for entry in prereleases] == ["3.15"]
    assert load("ci.yml")["jobs"]["test"]["continue-on-error"] == "${{ matrix.prerelease }}"


def test_the_anthropic_floor_runs_in_ci():
    job = load("ci.yml")["jobs"]["agent-floor"]
    run = [step for step in job["steps"] if "run" in step]
    assert run[0]["run"] == "pip install --require-hashes -r .github/requirements/agent-floor.txt"
    assert run[-1]["env"] == {"VIGIE_REQUIRE_ANTHROPIC": "1"}
    assert "tests/test_anthropic_sdk.py" in run[-1]["run"]


def test_dependabot_keeps_the_floors_and_updates_the_locks():
    config = yaml.safe_load((WORKFLOWS.parent / "dependabot.yml").read_text(encoding="utf-8"))
    updates = {
        (u["package-ecosystem"], tuple(u.get("directories") or [u["directory"]])): u
        for u in config["updates"]
    }
    assert updates[("pip", ("/",))]["versioning-strategy"] == "increase-if-necessary"
    # The installer must pin the versions of dev.txt (test_package.py): its lock and CI's
    # move in one pull request, from one entry and one group by dependency name (a group
    # alone makes one pull request per directory), or each fails on its own.
    locks = updates[("pip", ("/.github/requirements", "/installer"))]
    assert locks.get("versioning-strategy") is None
    assert {"dependency-name": "anthropic"} in locks["ignore"]
    assert list(locks["groups"].values()) == [{"group-by": "dependency-name"}]
    pip = [u for u in config["updates"] if u["package-ecosystem"] == "pip"]
    assert len(pip) == 2


def test_the_browser_job_runs_the_tests_of_the_app_in_a_run_of_their_own():
    runs = [step["run"] for step in load("ci.yml")["jobs"]["browser"]["steps"] if "run" in step]
    tour = [run for run in runs if run.startswith("pytest tests/browser")]
    app = [run for run in runs if run.startswith("pytest tests/test_ui_browser.py")]
    assert len(tour) == len(app) == 1
    assert "tests/test_ui_browser.py" not in tour[0] and "tests/browser" not in app[0]


def test_tags_given_by_hand_are_never_expanded_as_file_names():
    lines = load("sign-releases.yml")["jobs"]["tags"]["steps"][-1]["run"].splitlines()
    split = next(i for i, line in enumerate(lines) if "printf '%s\\n' $TAGS" in line)
    assert any(line.startswith("set -f ") for line in lines[:split])
