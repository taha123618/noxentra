"""Pipeline runner: list-form subprocess with streaming output and optional parallel per-target execution."""
import concurrent.futures
import contextlib
import shutil
import subprocess
import threading
from datetime import datetime, timezone
from pathlib import Path

import yaml

import noxentra.findings as findings_mod
from noxentra import assets as assets_mod
from noxentra import evidence as evidence_mod
from noxentra import policy as policy_mod
from noxentra import runner
from noxentra.engagement import Engagement
from noxentra.urlutil import url_host

PIPELINES_DIR = Path(__file__).resolve().parent / "pipelines"
STEP_TIMEOUT = 1800  # 30 min per step; ponytail: bump if a step legitimately runs longer
_ORIG_SUBPROCESS_RUN = subprocess.run


def load_pipeline(name: str) -> dict:
    if not name or name in (".", "..") or "/" in name or "\\" in name:
        raise ValueError(f"Invalid pipeline name: {name!r}")
    root = PIPELINES_DIR.resolve()
    target = (root / f"{name}.yaml").resolve()
    if not target.is_relative_to(root):
        raise ValueError(f"Invalid pipeline name: {name!r}")
    try:
        text = target.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise ValueError(f"Unknown pipeline: {name!r}") from exc
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid pipeline {name!r}: {exc}") from exc
    if not isinstance(data, dict):
        raise TypeError(f"Invalid pipeline {name!r}: expected a YAML mapping")
    return data


def list_pipelines() -> list[dict[str, str]]:
    """Return available pipelines sorted by name as `{name, description}` dicts."""
    items: list[dict[str, str]] = []
    for path in sorted(PIPELINES_DIR.glob("*.yaml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        items.append({
            "name": str(data.get("name") or path.stem),
            "description": str(data.get("description") or ""),
        })
    return items


def pipeline_preflight(name: str) -> list[dict[str, object]]:
    """Return per-step tool availability `[{tool, installed, path}, ...]` for pipeline `name`."""
    steps = load_pipeline(name).get("steps", [])
    report: list[dict[str, object]] = []
    for step in steps:
        tool = str(step["tool"])
        resolved = shutil.which(tool) or ""
        report.append({"tool": tool, "installed": bool(resolved), "path": resolved})
    return report


def _resolve_wordlist() -> str:
    """Locate a standard system web wordlist, falling back to the bundled minimal list."""
    candidates = (
        Path("/usr/share/wordlists/dirb/common.txt"),
        Path("/usr/share/seclists/Discovery/Web-Content/common.txt"),
        Path("/opt/homebrew/share/wordlists/dirb/common.txt"),
        PIPELINES_DIR / "common_paths.txt",
    )
    for cand in candidates:
        if cand.is_file():
            return str(cand)
    return str(PIPELINES_DIR / "common_paths.txt")


def _expand_args(args: list[str]) -> list[str]:
    """Expand runtime placeholders such as `{wordlist}` in pipeline step args."""
    if not any("{wordlist}" in a for a in args):
        return list(args)
    wl = _resolve_wordlist()
    return [a.replace("{wordlist}", wl) for a in args]


def _host_of(line: str) -> str:
    """Extract the hostname from a forward line that may be a bare host or a URL."""
    if "://" in line:
        return url_host(line) or line
    return line.split("/")[0].split(":")[0]


_progress_tls = threading.local()


@contextlib.contextmanager
def live_progress(fn):
    """Temporarily route `run_pipeline` step status updates to `fn` on this thread."""
    prev = getattr(_progress_tls, "fn", None)
    _progress_tls.fn = fn
    try:
        yield
    finally:
        _progress_tls.fn = prev


def _run_streaming(
    cmd: list[str],
    stdin_text: str,
    tool: str,
    emit,
    stop_event: threading.Event | None = None,
) -> subprocess.CompletedProcess:
    """Run `cmd` via unified runner, streaming stdout lines live while enforcing `STEP_TIMEOUT` and `stop_event`."""
    res = runner.run_streaming(
        cmd,
        stdin_text=stdin_text,
        timeout=STEP_TIMEOUT,
        stop_event=stop_event,
        on_line=lambda clean: emit(f"[dim]  [{tool}] {clean}[/dim]"),
    )
    stdout = res.stdout + ("\n" if res.stdout else "")
    if res.timed_out:
        raise subprocess.TimeoutExpired(cmd, STEP_TIMEOUT, output=stdout, stderr=res.stderr)
    return subprocess.CompletedProcess(cmd, res.returncode, stdout=stdout, stderr=res.stderr)


def _exec_cmd(
    cmd: list[str],
    stdin_text: str,
    tool: str,
    emit,
    stream: bool,
    stop_event: threading.Event | None = None,
) -> subprocess.CompletedProcess:
    if stream and subprocess.run is _ORIG_SUBPROCESS_RUN:
        return _run_streaming(cmd, stdin_text, tool, emit, stop_event=stop_event)
    return subprocess.run(
        cmd,
        input=stdin_text,
        capture_output=True,
        text=True,
        timeout=STEP_TIMEOUT,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def run_pipeline(
    e: Engagement,
    pipeline_name: str = "recon",
    on_progress=None,
    stop_event: threading.Event | None = None,
    profile: str | None = None,
) -> list[findings_mod.Finding]:
    pipeline = load_pipeline(pipeline_name)
    e.raw_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).isoformat()
    all_findings: list[findings_mod.Finding] = []
    active_targets: list[str] = []
    for t in e.targets:
        if e.scope_out and e.is_excluded(_host_of(t)):
            e.log(f"scope-out: dropped target {t} (matches exclusion)")
        else:
            active_targets.append(t)
    forward: list[str] = list(active_targets)
    steps = pipeline["steps"]
    total = len(steps)
    cb = on_progress or getattr(_progress_tls, "fn", None)

    def _emit(msg: str) -> None:
        if cb is not None:
            cb(msg)

    if e.targets and not active_targets:
        e.log(f"scope-out: all {len(e.targets)} target(s) excluded; skipping pipeline '{pipeline_name}'")
        _emit(f"[yellow]⚠ All targets excluded by scope_out; skipping {pipeline_name}.[/yellow]")
        return findings_mod.load_findings(e.findings_file)

    for idx, step in enumerate(steps, start=1):
        if stop_event is not None and stop_event.is_set():
            e.log(f"cancelled pipeline '{pipeline_name}' before step {step['tool']}")
            _emit("[yellow]■ Pipeline cancelled.[/yellow]")
            break
        tool = step["tool"]
        if shutil.which(tool) is None:
            e.log(f"skip {tool}: not installed (install it from the menu)")
            _emit(f"[yellow][{idx}/{total}] skip {tool} (not installed)[/yellow]")
            if not step.get("fallback_to_targets"):
                forward = []
            continue
        _emit(f"[cyan][{idx}/{total}] running {tool}…[/cyan]")
        mode = step["input"]
        if mode == "hosts":
            items = [_host_of(t) for t in active_targets]
        elif mode == "targets":
            items = list(active_targets)
        else:
            items = list(forward)
            if not items and step.get("fallback_to_targets"):
                items = list(active_targets)
        workers_cap = int(step.get("workers", 4))
        if profile is not None:
            decision = policy_mod.evaluate_execution(profile, tool, items, scope_out=e.scope_out)
            if not decision.allowed:
                e.log(f"policy-block {tool}: {decision.reason}")
                _emit(f"[yellow][{idx}/{total}] blocked {tool}: {decision.reason}[/yellow]")
                if not step.get("fallback_to_targets"):
                    forward = []
                continue
            items = decision.effective_targets
            workers_cap = min(workers_cap, decision.max_concurrency)
        step_args = _expand_args(step["args"])
        per_flag = step.get("per_target_flag")
        per_pos = bool(step.get("per_target_positional"))
        per_suffix = step.get("per_target_suffix", "")
        try:
            if (per_flag or per_pos) and items:
                workers = max(1, min(workers_cap, len(items)))
                raw_chunks: list[str] = []
                with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                    futs = []
                    for item in items:
                        val = f"{item.rstrip('/')}{per_suffix}" if per_suffix else item
                        cmd = [tool, *step_args, *( [per_flag, val] if per_flag else [val] )]
                        futs.append(pool.submit(_exec_cmd, cmd, "", tool, _emit, cb is not None, stop_event))
                    for fut in concurrent.futures.as_completed(futs):
                        proc = fut.result()
                        if proc.stdout:
                            raw_chunks.append(proc.stdout)
                        if proc.returncode != 0:
                            tail = (proc.stderr or "").strip().splitlines()[-3:]
                            e.log(f"{tool}: exit {proc.returncode}; stderr: {' | '.join(tail)}")
                raw = "\n".join(raw_chunks)
            else:
                stdin = "\n".join(items)
                proc = _exec_cmd([tool, *step_args], stdin, tool, _emit, cb is not None, stop_event)
                raw = proc.stdout
                if proc.returncode != 0:
                    tail = (proc.stderr or "").strip().splitlines()[-3:]
                    e.log(f"{tool}: exit {proc.returncode}; stderr: {' | '.join(tail)}")
        except subprocess.TimeoutExpired as exc:
            raw = exc.stdout or ""                       # keep records emitted before the deadline
            if isinstance(raw, bytes):
                raw = raw.decode("utf-8", "replace")
            (e.workspace / step["output"]).write_text(raw, encoding="utf-8")
            parsed, _ = findings_mod.PARSERS[step["parser"]](raw, ts)
            all_findings.extend(parsed)
            e.log(f"timeout {tool} after {STEP_TIMEOUT}s; salvaged {len(parsed)} finding(s)")
            forward = []                                 # incomplete step → don't forward to the next
            continue
        except OSError as exc:
            e.log(f"error {tool}: {exc}")
            forward = []
            continue
        (e.workspace / step["output"]).write_text(raw, encoding="utf-8")
        ev = evidence_mod.record_evidence(
            e.workspace,
            tool=tool,
            execution_id=ts,
            raw_output=raw,
            target=",".join(items[:3]),
            timestamp=ts,
        )
        parsed, forward = findings_mod.PARSERS[step["parser"]](raw, ts)
        for pf in parsed:
            pf.details["evidence_id"] = ev.id
            pf.details["evidence_sha256"] = ev.sha256
        if e.scope_out:
            kept = []
            for line in forward:
                if e.is_excluded(_host_of(line)):
                    e.log(f"scope-out: dropped discovered {line} (matches exclusion)")
                else:
                    kept.append(line)
            forward = kept
        e.log(f"{tool}: {len(parsed)} findings, {len(forward)} forwarded")
        _emit(f"[green][{idx}/{total}] {tool}: {len(parsed)} finding(s), {len(forward)} forwarded[/green]")
        all_findings.extend(parsed)

    existing = findings_mod.load_findings(e.findings_file)
    merged, new_count = findings_mod.diff_findings(existing, all_findings)
    findings_mod.save_findings(e.findings_file, merged)
    asset_list, edge_list = assets_mod.build_assets_from_findings(e.targets, merged, timestamp=ts)
    prev_assets, _ = assets_mod.load_assets(e.workspace / "assets.json")
    asset_list = assets_mod.merge_asset_history(prev_assets, asset_list, timestamp=ts)
    assets_mod.save_assets(e.workspace / "assets.json", asset_list, edge_list)
    was_cancelled = stop_event is not None and stop_event.is_set()
    e.add_run({
        "pipeline": pipeline_name,
        "at": ts,
        "findings": len(all_findings),
        "new_findings": new_count,
        **({"cancelled": True} if was_cancelled else {}),
    })
    if was_cancelled:
        _emit(f"[yellow]■ {pipeline_name} cancelled: +{new_count} new, {len(merged)} total finding(s)[/yellow]")
    else:
        _emit(f"[green]✔ {pipeline_name}: +{new_count} new, {len(merged)} total finding(s)[/green]")
    return merged
