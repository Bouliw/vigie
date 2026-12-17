"""``python -m evals.agent``: ask the reference questions and score the answers.

The questions go through :func:`vigie.atlas.agent.ask`, the code path of ``vigie atlas
explain --ask`` and of the app: the system prompt, the ATLAS entries, the alert as quoted
data and the check of the cited ids are the ones users get. ``--replay`` scores answers
recorded by an earlier run instead, without any model.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from evals.agent.cases import CASES_FILE, CasesError, Prepared, load_cases, prepare
from evals.agent.scorer import (
    CaseResult,
    compare,
    dumps,
    markdown,
    score_case,
    summarize,
    with_baseline,
)
from vigie import __version__
from vigie.atlas import agent, default_atlas_data

PROVIDERS = tuple(p for p in agent.PROVIDERS if p != "auto")
MAX_RESULTS_BYTES = 16 * 1024 * 1024
DEFAULT_SEED = 7
DEFAULT_MAX_TOKENS = 600


def parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m evals.agent",
        description="Ask the reference questions of the agent mode and score the answers.",
        epilog="Exit codes: 0 done, 1 the score dropped beyond --max-drop below the baseline "
        "of the same model, that baseline was made with another build of the model (see "
        "--model-digest), or no case got an answer, 2 wrong usage or cases file.",
    )
    parser.add_argument(
        "--provider",
        choices=PROVIDERS,
        default="local",
        help="who answers, as for vigie atlas explain (default: local, an OpenAI-compatible "
        "server); the settings of the provider come from the environment",
    )
    parser.add_argument("--url", help="address of the provider (VIGIE_LLM_URL for local)")
    parser.add_argument("--model", help="model to ask (VIGIE_LLM_MODEL for local)")
    parser.add_argument(
        "--model-digest",
        default="",
        help="digest of the model build, kept with its baseline: a run whose digest differs "
        "from the one of the baseline fails, until --update-baseline records the new build",
    )
    parser.add_argument("--cases", type=Path, default=CASES_FILE, help="cases file (YAML)")
    parser.add_argument(
        "--only", help="comma-separated case ids to run, for a quick look (not for baselines)"
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("out/agent-eval"),
        help="folder for results.json and results.md (default: out/agent-eval)",
    )
    parser.add_argument("--temperature", type=float, default=0.0, help="default: 0")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED, help=f"default: {DEFAULT_SEED}")
    parser.add_argument(
        "--max-tokens",
        type=int,
        default=DEFAULT_MAX_TOKENS,
        help=f"longest answer, in tokens (default: {DEFAULT_MAX_TOKENS})",
    )
    parser.add_argument("--baseline", type=Path, help="baseline file (JSON), per model")
    parser.add_argument(
        "--max-drop",
        type=float,
        default=5.0,
        help="points the score may lose against the baseline (default: 5)",
    )
    parser.add_argument(
        "--update-baseline",
        action="store_true",
        help="write the score and the model digest of this run as the baseline of its model",
    )
    parser.add_argument(
        "--replay",
        type=Path,
        metavar="RESULTS",
        help="score the answers of a results.json instead of asking a model",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = parser().parse_args(argv)
    if args.update_baseline and not args.baseline:
        return _usage("--update-baseline needs --baseline FILE")
    if args.update_baseline and args.only:
        return _usage("a baseline is made from every case: drop --only")
    if args.max_drop < 0:
        return _usage("--max-drop expects a number of points, 0 or more")
    atlas = default_atlas_data()
    try:
        cases = load_cases(args.cases)
        if args.only:
            wanted = {part.strip() for part in args.only.split(",") if part.strip()}
            unknown = wanted - {c.id for c in cases}
            if unknown:
                raise CasesError(f"no case named {', '.join(sorted(unknown))}")
            cases = [c for c in cases if c.id in wanted]
        prepared = prepare(cases, atlas, args.cases.parent)
        baseline = _read_json(args.baseline) if args.baseline and args.baseline.exists() else None
    except (CasesError, ValueError, OSError) as exc:
        return _usage(str(exc))

    about: dict[str, Any] = {
        "provider": args.provider,
        "atlas_version": atlas.version,
        "vigie_version": __version__,
        "cases_file": args.cases.name,
        "cases_sha256": hashlib.sha256(args.cases.read_bytes()).hexdigest(),
    }
    if args.replay:
        try:
            recorded = _read_json(args.replay)
            results, model = _replay(prepared, recorded, atlas)
        except (ValueError, OSError) as exc:
            return _usage(f"cannot replay {args.replay}: {exc}")
        about["provider"] = str(recorded.get("provider") or args.provider)
        about["model"] = args.model or str(recorded.get("model") or "")
        about["model_digest"] = args.model_digest or str(recorded.get("model_digest") or "")
        about["settings"] = recorded.get("settings") or {}
        about["replayed"] = True
    else:
        settings = {
            "temperature": args.temperature,
            "seed": args.seed,
            "max_tokens": args.max_tokens,
        }
        env = dict(os.environ)
        if args.provider == "local":
            env |= {
                "VIGIE_LLM_TEMPERATURE": str(args.temperature),
                "VIGIE_LLM_SEED": str(args.seed),
                "VIGIE_LLM_MAX_TOKENS": str(args.max_tokens),
            }
            if args.model:
                env["VIGIE_LLM_MODEL"] = args.model
            if args.url:
                env["VIGIE_LLM_URL"] = args.url
        elif args.url:
            env["VIGIE_MITRE_AGENT_URL"] = args.url
        results, model = _ask(prepared, atlas, args.provider, env)
        about["model"] = model or args.model or ""
        about["model_digest"] = args.model_digest
        # Only the local provider takes them; the others keep their own.
        about["settings"] = settings if args.provider == "local" else {}

    summary = summarize(results, **about)
    verdict = compare(summary, baseline, args.max_drop) if args.baseline else None
    if verdict is not None:
        summary["baseline"] = {
            "file": args.baseline.name,
            "score": verdict.baseline,
            "drop": verdict.drop,
            "max_drop": args.max_drop,
            "passed": verdict.passed,
            "message": verdict.message,
        }
    report = markdown(summary, verdict)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "results.json").write_text(dumps(summary), encoding="utf-8")
    (args.out / "results.md").write_text(report, encoding="utf-8")
    print(report)
    print(f"Results written to {args.out / 'results.json'} and {args.out / 'results.md'}")

    if args.update_baseline:
        if not summary["model"]:
            return _usage("no model name to keep the baseline under: give --model")
        before = ((baseline or {}).get("models") or {}).get(summary["model"])
        args.baseline.write_text(dumps(with_baseline(baseline, summary)), encoding="utf-8")
        print(f"Baseline of {summary['model']} set to {summary['score']} in {args.baseline}")
        if isinstance(before, dict) and (before.get("model_digest") or "") != (
            summary["model_digest"] or ""
        ):
            print(
                f"Model build changed: {before.get('model_digest') or '(none named)'} -> "
                f"{summary['model_digest'] or '(none named)'}"
            )
        return 0
    if summary["counts"]["errors"] == len(results):
        print("error: no case got an answer: is the provider running?", file=sys.stderr)
        return 1
    return 0 if verdict is None or verdict.passed else 1


def _ask(
    prepared: Sequence[Prepared], atlas: Any, provider: str, env: dict[str, str]
) -> tuple[list[CaseResult], str]:
    """Ask every question in the order of the file: questions about the same alert follow
    each other, so a server that keeps the start of the last prompt reuses it."""
    results, model = [], ""
    for n, item in enumerate(prepared, 1):
        started = time.monotonic()
        text, error = "", ""
        try:
            answer = agent.ask(
                item.case.question,
                atlas=atlas,
                contexts=item.contexts,
                alert=item.alert,
                provider=provider,
                env=env,
            )
            text, model = answer.text, model or answer.model
        except agent.AgentError as exc:
            error = agent.clean(str(exc))[:500]
        seconds = round(time.monotonic() - started, 1)
        result = score_case(
            item.case,
            text,
            atlas=atlas,
            mitigations=item.mitigations,
            error=error,
            seconds=seconds,
        )
        results.append(result)
        print(
            f"[{n}/{len(prepared)}] {item.case.id}: {result.score} ({seconds} s)"
            + (f" error: {error}" if error else ""),
            file=sys.stderr,
            flush=True,
        )
    return results, model


def _replay(
    prepared: Sequence[Prepared], recorded: dict[str, Any], atlas: Any
) -> tuple[list[CaseResult], str]:
    entries = recorded.get("cases")
    if not isinstance(entries, list):
        raise ValueError("expected the results.json of a run, with its cases")
    answers = {
        str(e.get("id")): e for e in entries if isinstance(e, dict) and isinstance(e.get("id"), str)
    }
    results = []
    for item in prepared:
        entry = answers.get(item.case.id, {})
        answer, error = entry.get("answer"), entry.get("error")
        results.append(
            score_case(
                item.case,
                answer if isinstance(answer, str) else "",
                atlas=atlas,
                mitigations=item.mitigations,
                error=error
                if isinstance(error, str) and error
                else ("" if entry else "not recorded"),
                seconds=entry.get("seconds")
                if isinstance(entry.get("seconds"), (int, float))
                else None,
            )
        )
    return results, str(recorded.get("model") or "")


def _read_json(path: Path) -> dict[str, Any]:
    if path.stat().st_size > MAX_RESULTS_BYTES:
        raise ValueError(f"{path} is larger than {MAX_RESULTS_BYTES} bytes")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path}: expected a JSON object")
    return data


def _usage(message: str) -> int:
    print(f"error: {message}", file=sys.stderr)
    return 2
