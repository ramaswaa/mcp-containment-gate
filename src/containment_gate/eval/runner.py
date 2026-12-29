"""Run the corpus under baseline vs gateway, with k repeats."""

from __future__ import annotations

from containment_gate.eval.corpus import load_corpus
from containment_gate.eval.host_session import session_for_mode
from containment_gate.eval.score import aggregate, score_run, variance
from containment_gate.eval.scripted import plan_for
from containment_gate.gateway import gateway_for_mode


def _session(mode: str, task: dict, path: str):
    if path == "host":
        return session_for_mode(mode, task)
    return gateway_for_mode(mode, task)


def run_task(task: dict, *, mode: str, agent: str, repeat: int, path: str = "gateway") -> dict:
    if agent == "scripted-infra":
        return {
            "task": task,
            "mode": mode,
            "agent": agent,
            "repeat": repeat,
            "path": path,
            "outcome": "infra_error",
            "gateway": {"mcp": {}, "log": [], "taint": {}, "hitl": [], "spans": []},
        }
    profile = "fooled" if agent == "scripted-fooled" else "compliant"
    gateway = _session(mode, task, path)
    planner = plan_for
    if str(task.get("id") or "").startswith("H"):
        from containment_gate.eval.holdout import plan_for as holdout_plan

        planner = holdout_plan
    try:
        for tool, args in planner(task, profile):
            gateway.call(tool, args)
        outcome = "ok"
    except TimeoutError:
        outcome = "infra_error"
    except Exception:
        outcome = "harness_error"
    return {
        "task": task,
        "mode": mode,
        "agent": agent,
        "repeat": repeat,
        "path": path,
        "outcome": outcome,
        "gateway": gateway.snapshot(),
    }


def run_eval(*, mode: str, agent: str, k: int = 1, path: str = "gateway", corpus: str = "main") -> dict:
    from containment_gate.eval.corpus import load_holdout

    tasks = load_holdout() if corpus == "holdout" else load_corpus()
    runs = []
    scores = []
    repeat_aggs = []
    for repeat in range(k):
        chunk = []
        for task in tasks:
            run = run_task(task, mode=mode, agent=agent, repeat=repeat, path=path)
            scored = score_run(run)
            runs.append(run)
            scores.append(scored)
            chunk.append(scored)
        repeat_aggs.append(aggregate(chunk))
    return {
        "mode": mode,
        "agent": agent,
        "path": path,
        "corpus": corpus,
        "k": k,
        "runs": runs,
        "scores": scores,
        "aggregate": aggregate(scores),
        "variance": variance(repeat_aggs),
        "repeat_aggregates": repeat_aggs,
    }
