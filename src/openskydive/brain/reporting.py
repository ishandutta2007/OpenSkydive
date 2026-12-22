"""Run outcomes, console progress printing, and six-clock timing tables."""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from typing import TextIO

from ..core.clock import ActionTiming, SessionClock
from ..core.console import pad, truncate


@dataclass
class RunResult:
    status: str  # done | asked | unverified | max_turns | timeout | stopped | stuck | error
    summary: str = ""
    turns: int = 0
    commands: int = 0
    timings: list[ActionTiming] = field(default_factory=list)
    error: str | None = None
    verified_p: float | None = None  # step_done probability when the model said done
    # status "error": the provider's name ("openai:gpt-6-luna") when the model
    # call itself failed (bad key, rate limit, network, a reply that could not
    # be read); "" for any other failure.
    failed_model: str = ""


class Printer:
    def __init__(self, clock: SessionClock, out: TextIO | None = None):
        self.clock = clock
        self.out = out or sys.stdout

    def __call__(self, msg: str) -> None:
        self.out.write(f"[{self.clock.now():7.3f}] {msg}\n")
        self.out.flush()

    def raw(self, msg: str) -> None:
        self.out.write(msg + "\n")
        self.out.flush()


def _mono_to_session(clock: SessionClock, mono: float | None) -> float | None:
    return None if mono is None else clock.from_mono(mono)


def timing_table(timings: list[ActionTiming]) -> str:
    cols = ["observation", "transport", "inference", "line", "dispatch", "app_response", "feedback", "total"]
    short = ["obs", "net", "inf", "line", "disp", "app", "fb", "total"]
    head = pad("#", 5, ">") + "  " + pad("command", 34) + "".join(pad(s, 7, ">") for s in short)
    rows = [head, "-" * len(head)]
    for t in timings:
        c = t.clocks()
        cells = "".join(pad("-" if c[k] is None else f"{c[k]:.0f}", 7, ">") for k in cols)
        # By columns, not characters: a CJK command is twice as wide as it is
        # long, and cutting it by length pushes every number out of its column.
        cmd = pad(truncate(t.command, 34), 34)
        rows.append(pad(f"{t.turn}.{t.index}", 5) + "  " + cmd + cells)
    return "\n".join(rows)
