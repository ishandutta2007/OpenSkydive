"""Terminal report width and hanging-indent wrapping helpers."""

from __future__ import annotations

import shutil
import textwrap

# --------------------------------------------------------------------- helpers
# The narrowest terminal the report still reads on. Below this the wrap is
# tighter than a sentence, and a hanging indent costs more than it gives.
_REPORT_MIN_WIDTH = 24


def report_width() -> int:
    """How wide to print: COLUMNS when the shell sets it, the terminal's own
    width when it has one, 80 when there is nothing to ask (a pipe, a log)."""
    try:
        columns = shutil.get_terminal_size((80, 24)).columns
    except (OSError, ValueError):
        columns = 80
    return max(_REPORT_MIN_WIDTH, columns)


def report_lines(text: str, first: str = "", rest: str | None = None) -> list[str]:
    """`text` broken into lines that fit the terminal, with the continuation
    indented under `first`. A numbered fix keeps its number on the first line
    and its words under each other, instead of running back to the margin and
    losing the list on a narrow window."""
    width = report_width()
    if first.strip() and len(first) > width - 8:
        # The columns in front of the text are already wider than the window:
        # put the text under them instead of letting it hang off the edge.
        indent = "    "
        return [first.rstrip()] + textwrap.wrap(
            text,
            width=width,
            initial_indent=indent,
            subsequent_indent=indent,
            break_long_words=False,
            break_on_hyphens=False,
        )
    out = textwrap.wrap(
        text,
        width=width,
        initial_indent=first,
        subsequent_indent=rest if rest is not None else " " * len(first),
        break_long_words=False,
        break_on_hyphens=False,
    )
    return out or [first]


def print_report(text: str, first: str = "", rest: str | None = None) -> None:
    for line in report_lines(text, first, rest):
        print(line)
