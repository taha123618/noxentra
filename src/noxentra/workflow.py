"""Workflow dependency graph and evidence-driven follow-up planning.

Plans are ordered command lists. This module derives data dependencies between
steps from the files they write and read, so a plan can be topologically
validated before anything runs, and turns normalized findings into deterministic
next-step suggestions (the offline fallback for evidence-aware replanning).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from noxentra.findings import Finding

# Flags whose following argument is a file the step writes.
_OUTPUT_FLAGS = frozenset({"-o", "-oA", "-oG", "-oX", "--output", "-output", "-out", "--out", "-json-out"})
# Flags whose following argument is a file the step reads.
_INPUT_FLAGS = frozenset({"-l", "-L", "--input", "-iL", "--targets", "-dL", "--wordlist", "-w"})


class WorkflowCycleError(ValueError):
    """Raised when plan data dependencies contain a cycle."""


@dataclass
class WorkflowStep:
    """One planned command with a human-readable rationale."""

    tool: str
    argv: list[str]
    why: str = ""
    outputs: list[str] = field(default_factory=list)
    inputs: list[str] = field(default_factory=list)


def _flag_files(argv: list[str], flags: frozenset[str]) -> list[str]:
    """Collect values following any of `flags` in `argv`."""
    found: list[str] = []
    for i, arg in enumerate(argv):
        if arg in flags and i + 1 < len(argv) and not argv[i + 1].startswith("-"):
            found.append(argv[i + 1])
    return found


def annotate(step: WorkflowStep) -> WorkflowStep:
    """Populate `inputs`/`outputs` from common tool flags (idempotent)."""
    step.outputs = _flag_files(step.argv, _OUTPUT_FLAGS)
    step.inputs = _flag_files(step.argv, _INPUT_FLAGS)
    return step


def build_dependency_graph(steps: list[WorkflowStep]) -> dict[int, set[int]]:
    """Map each step index to the indices whose outputs it consumes.

    Dependencies are matched by output basename, so `-o hosts.txt` feeds any
    later `-l hosts.txt` regardless of relative path spelling.
    """
    producers: dict[str, list[int]] = {}
    for idx, step in enumerate(steps):
        annotate(step)
        for out in step.outputs:
            producers.setdefault(out.rsplit("/", 1)[-1], []).append(idx)

    graph: dict[int, set[int]] = {i: set() for i in range(len(steps))}
    for idx, step in enumerate(steps):
        for inp in step.inputs:
            for producer in producers.get(inp.rsplit("/", 1)[-1], []):
                if producer != idx:
                    graph[idx].add(producer)
    return graph


def topological_order(steps: list[WorkflowStep]) -> list[int]:
    """Return step indices in dependency order; raise on a dependency cycle."""
    graph = build_dependency_graph(steps)
    order: list[int] = []
    state: dict[int, int] = {}  # 0 = visiting, 1 = done

    def visit(node: int) -> None:
        if state.get(node) == 1:
            return
        if state.get(node) == 0:
            raise WorkflowCycleError(f"Cycle in plan steps at index {node}")
        state[node] = 0
        for dep in sorted(graph[node]):
            visit(dep)
        state[node] = 1
        order.append(node)

    for idx in range(len(steps)):
        visit(idx)
    return order


def execution_waves(steps: list[WorkflowStep]) -> list[list[int]]:
    """Group step indices into waves that can run concurrently per wave."""
    graph = build_dependency_graph(steps)
    order = topological_order(steps)
    wave_of: dict[int, int] = {}
    for idx in order:
        wave_of[idx] = 1 + max((wave_of[d] for d in graph[idx]), default=-1)
    waves: dict[int, list[int]] = {}
    for idx, wave in wave_of.items():
        waves.setdefault(wave, []).append(idx)
    return [sorted(waves[w]) for w in sorted(waves)]


# ── Evidence-driven next steps ────────────────────────────────────────────────

@dataclass(frozen=True)
class FollowUp:
    """A deterministic suggestion derived from validated findings."""

    capability: str
    reason: str
    argv: list[str]


def _uniq(values: list[str], limit: int) -> list[str]:
    seen: list[str] = []
    for v in values:
        v = v.strip()
        # Finding targets are untrusted: never let one be parsed as a tool option.
        if v and not v.startswith("-") and v not in seen:
            seen.append(v)
        if len(seen) >= limit:
            break
    return seen


def followups_from_findings(findings: list[Finding], *, max_targets: int = 25) -> list[FollowUp]:
    """Suggest next capabilities from findings using real, canonical tools.

    Deterministic and side-effect free: this is the offline fallback whenever no
    model is reachable, and always requires explicit operator approval to run.
    """
    subdomains = _uniq([f.target for f in findings if f.kind == "subdomain"], max_targets)
    urls = _uniq(
        [f.target for f in findings
         if f.kind == "service" and f.target.startswith(("http://", "https://"))],
        max_targets,
    )
    hosts = _uniq(
        [f.target for f in findings if f.kind == "service" and not f.target.startswith("http")],
        max_targets,
    )
    repos = _uniq(
        [f.target.split(":", 1)[0] for f in findings
         if f.kind in ("secret", "misconfiguration") and ":" in f.target],
        max_targets,
    )
    suggested: list[FollowUp] = []
    if subdomains and not urls:
        suggested.append(FollowUp(
            "http-probe",
            f"{len(subdomains)} subdomain(s) discovered — probe for live HTTP services",
            ["httpx", "-silent", "-o", "http.txt", *subdomains],
        ))
    if urls:
        suggested.append(FollowUp(
            "web-crawl",
            f"{len(urls)} live endpoint(s) — crawl for reachable paths and parameters",
            ["katana", "-silent", "-u", urls[0]],
        ))
        suggested.append(FollowUp(
            "vuln-scan",
            f"{len(urls)} live endpoint(s) — run template-based vulnerability checks",
            ["nuclei", "-silent", "-u", urls[0], "-o", "nuclei.txt"],
        ))
    if hosts:
        suggested.append(FollowUp(
            "port-scan",
            f"{len(hosts)} host(s) responded — enumerate exposed TCP services",
            ["nmap", "-sV", "-oN", "nmap.txt", hosts[0]],
        ))
    if repos:
        suggested.append(FollowUp(
            "sast",
            f"{len(repos)} code location(s) referenced — static analysis for exploitable patterns",
            ["semgrep", "--config", "auto", repos[0]],
        ))
    return suggested


def to_steps(followups: list[FollowUp]) -> list[WorkflowStep]:
    """Convert deterministic follow-ups into validated, topologically ordered steps."""
    steps = [annotate(WorkflowStep(tool=fu.argv[0], argv=list(fu.argv), why=fu.reason))
             for fu in followups]
    return [steps[i] for i in topological_order(steps)]
