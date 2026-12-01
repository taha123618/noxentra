"""Regenerate docs/TOOLS.md from the live Noxentra catalog.

Run after adding, archiving, or renaming a catalog tool:

    uv run python scripts/gen_tools_doc.py
"""

from __future__ import annotations

from pathlib import Path

from noxentra.core import Noxentra, NoxentraCollection
from noxentra.toolbox import all_tools, get_all_tags, tool_definitions

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "TOOLS.md"

# The catalog uses a generic bullet for this newer category; give the docs a
# clearer icon while keeping the TUI definition untouched.
_ICON_OVERRIDES = {"Application Security & APIs": "🧪"}


def _walk(items):
    """Yield every leaf tool, recursing through nested collections."""
    for item in items:
        if isinstance(item, NoxentraCollection):
            yield from _walk(item.TOOLS)
        elif isinstance(item, Noxentra):
            yield item


def build() -> tuple[list[tuple[str, list[Noxentra]]], int, int, int]:
    sections: list[tuple[str, list[Noxentra]]] = []
    active = archived = builtin = 0
    for (full_title, icon, label), coll in zip(tool_definitions, all_tools):
        if full_title == "Update or Uninstall | Noxentra":
            builtin = sum(
                1 for tool in _walk(coll.TOOLS) if not getattr(tool, "ARCHIVED", False)
            )
            continue
        tools: list[Noxentra] = []
        for tool in _walk(coll.TOOLS):
            if getattr(tool, "ARCHIVED", False):
                archived += 1
                continue
            tools.append(tool)
            active += 1
        icon = _ICON_OVERRIDES.get(full_title, icon).strip()
        sections.append((f"{icon} {label}", tools))
    return sections, active, archived, builtin


def render(
    sections: list[tuple[str, list[Noxentra]]], active: int, archived: int, builtin: int
) -> str:
    tags = len(get_all_tags())
    lines = [
        "# Tool catalog",
        "",
        f"Every tool noxentra can install, launch, or point you at — **{active} catalog",
        f"tools across {len(sections)} categories**, plus {archived} archived entries kept out of",
        "this list (they are unmaintained or dead upstream and are hidden in the app",
        "unless you set `show_archived true` via `/config`).",
        "",
        "The in-app header also counts the built-in Update/Uninstall menu, so it shows",
        f"**{active + builtin} active entries** across {len(sections) + 1} menu entries.",
        "",
        "Tags under each entry come from the fixed taxonomy in `src/noxentra/tags.py`",
        f"({tags} tags in use). Inside the app you can filter by any of them with",
        "`@tag:<name>`, or search names/descriptions/tags with `/search <keyword>`.",
        "",
        "Entries marked as a link point at the upstream project; a few are curated",
        "reference resources (labs, cheat sheets, online services) rather than installable",
        "binaries — noxentra opens those instead of installing them.",
        "",
        "> **Authorized targets only.** Every tool here is for systems you own or have",
        "> written permission to test.",
        "",
        "Back to the [README](../README.md) · [How to use noxentra](HOW-TO-USE.md)",
        "",
        "---",
        "",
    ]
    for heading, tools in sections:
        lines.extend([f"## {heading}", ""])
        for tool in tools:
            title = str(getattr(tool, "TITLE", "") or "").strip()
            url = str(getattr(tool, "PROJECT_URL", "") or "").strip()
            tags = ", ".join(str(tag) for tag in (getattr(tool, "TAGS", []) or []))
            name = f"[{title}]({url})" if url else title
            lines.append(f"- {name} — <sub>{tags}</sub>" if tags else f"- {name}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def main() -> None:
    sections, active, archived, builtin = build()
    OUT.write_text(render(sections, active, archived, builtin), encoding="utf-8")
    print(
        f"wrote {OUT.relative_to(ROOT)} — {active} tools, {len(sections)} categories, "
        f"{archived} archived, {builtin} built-in"
    )


if __name__ == "__main__":
    main()
