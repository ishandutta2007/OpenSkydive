"""Safety gate: allow / confirm / deny every command before it runs."""

from __future__ import annotations

import asyncio
import math
import time
from dataclasses import dataclass
from typing import Awaitable, Callable, Iterable, Sequence

from ..core.platforms import resolve_platform
from ..core.types import Frame
from ..decide import base as q
from ..decide.base import Answer, Decider, MalformedDecision
from ..decide.local import BACKS_OUT, LocalDecider, risky
from ..protocol.commands import (
    Command,
    command_element,
    describe_command,
    element_describe,
    element_dialog,
    element_name,
    element_names,
    quote,
)
from .combos import (
    ADDRESS_BAR_IDS,
    ADDRESS_BAR_NAMES,
    CHAT_LIKE,
    CHECK_VERBS,
    CHORD_MODIFIERS,
    CLOSE_COMBOS,
    CLOSE_REASON,
    CODE_EDITOR_APPS,
    CODE_EDITOR_AREA,
    CONFIRM_COMBOS,
    DOCUMENT_APPS,
    EDITOR_APPS,
    FOCUS_KEYS,
    MODIFIER_KEYS,
    MULTILINE_ROLES,
    RETURN_CHORDS,
    SAFE_COMBOS,
    SAFE_KEYS,
    SEND_COMBOS,
    SINGLE_LINE_ROLES,
    SYSTEM_REASON,
    TERMINAL_LIKE,
    TEXT_INPUT_ROLES,
    TEXT_VERBS,
    TYPED_LINE_CAP,
    TYPED_LINE_NOTE,
    WINDOWS_CLOSE_COMBOS,
    WINDOWS_CONFIRM_COMBOS,
    WINDOWS_SAFE_COMBOS,
    WINDOWS_SEND_COMBOS,
    WINDOWS_SYSTEM_COMBOS,
    TypedLine,
    _tab_then_press,
    _unside,
    editor_text_area,
    element_surroundings,
    has_line_break,
    is_focus_key,
    leaves_field_at,
    line_after,
    presses_focus,
    presses_return,
    return_may_send,
    search_or_address_field,
    typed_key,
)
from .deny_rules import (
    DENY_TEXT,
    DEFENDER_REASON,
    ESCAPED_REASON,
    LINE_BREAKS,
    READINGS_SEP,
    WIN_COMMAND_WORD,
    WIN_SHELL_WORD,
    WINDOWS_ASK_TEXT,
    WINDOWS_DENY_COMMAND,
    WINDOWS_DENY_LAUNCH,
    WINDOWS_DENY_TEXT,
    WINDOWS_DENY_TEXT_ANYWHERE,
    WINDOWS_DENY_TEXT_V1,
    _ANSI_C_SIMPLE,
    _CHECKS_OFF,
    _COMMAND_END,
    _CONTINUATION,
    _INVISIBLE_MARKS,
    _OPENSKYDIVE_AGENT,
    _PS_BUILT_CALL,
    _PS_STRING,
    _QUOTED,
    _WIN_SPLIT_VAR,
    ansi_c_spells_command,
    ansi_c_strings,
    ansi_c_strings_v1,
    at_command_position,
    join_continuations,
    normalize_for_deny,
    normalize_for_deny_v1,
    normalize_windows_for_deny,
    prose_start,
    starts_openskydive_agent,
    windows_asks,
    windows_deny,
    windows_deny_texts,
    windows_deny_v1,
)
from .fast_path import (
    AX_FOCUS_FAILED,
    FAST_INPUT_ROLES,
    FAST_VERBS,
    SENSITIVE_FIELD,
    fast_name_ok,
    plain_line,
)
from .terminal import ask_line

__all__ = [
    "ADDRESS_BAR_IDS",
    "ADDRESS_BAR_NAMES",
    "AX_FOCUS_FAILED",
    "CHAT_LIKE",
    "CHECK_VERBS",
    "CHORD_MODIFIERS",
    "CLOSE_COMBOS",
    "CLOSE_REASON",
    "CODE_EDITOR_APPS",
    "CODE_EDITOR_AREA",
    "CONFIRM_COMBOS",
    "DEFENDER_REASON",
    "DENY_TEXT",
    "DOCUMENT_APPS",
    "EDITOR_APPS",
    "ESCAPED_REASON",
    "FAST_INPUT_ROLES",
    "FAST_VERBS",
    "FOCUS_KEYS",
    "LINE_BREAKS",
    "MODIFIER_KEYS",
    "MULTILINE_ROLES",
    "OpenSkydiveSafetyGate",
    "READINGS_SEP",
    "RETURN_CHORDS",
    "SAFE_COMBOS",
    "SAFE_KEYS",
    "SEND_COMBOS",
    "SENSITIVE_FIELD",
    "SINGLE_LINE_ROLES",
    "SYSTEM_REASON",
    "SafetyGate",
    "TERMINAL_LIKE",
    "TEXT_INPUT_ROLES",
    "TEXT_VERBS",
    "TYPED_LINE_CAP",
    "TYPED_LINE_NOTE",
    "TypedLine",
    "Verdict",
    "WIN_COMMAND_WORD",
    "WIN_SHELL_WORD",
    "WINDOWS_ASK_TEXT",
    "WINDOWS_CLOSE_COMBOS",
    "WINDOWS_CONFIRM_COMBOS",
    "WINDOWS_DENY_COMMAND",
    "WINDOWS_DENY_LAUNCH",
    "WINDOWS_DENY_TEXT",
    "WINDOWS_DENY_TEXT_ANYWHERE",
    "WINDOWS_DENY_TEXT_V1",
    "WINDOWS_SAFE_COMBOS",
    "WINDOWS_SEND_COMBOS",
    "WINDOWS_SYSTEM_COMBOS",
    "_ANSI_C_SIMPLE",
    "_CHECKS_OFF",
    "_COMMAND_END",
    "_CONTINUATION",
    "_INVISIBLE_MARKS",
    "_OPENSKYDIVE_AGENT",
    "_PS_BUILT_CALL",
    "_PS_STRING",
    "_QUOTED",
    "_WIN_SPLIT_VAR",
    "_tab_then_press",
    "_unside",
    "ansi_c_spells_command",
    "ansi_c_strings",
    "ansi_c_strings_v1",
    "at_command_position",
    "editor_text_area",
    "element_surroundings",
    "fast_name_ok",
    "has_line_break",
    "is_focus_key",
    "join_continuations",
    "leaves_field_at",
    "line_after",
    "normalize_for_deny",
    "normalize_for_deny_v1",
    "normalize_windows_for_deny",
    "normalized_score",
    "plain_line",
    "presses_focus",
    "presses_return",
    "prose_start",
    "return_may_send",
    "risk_answer",
    "search_or_address_field",
    "starts_openskydive_agent",
    "terminal_confirm",
    "typed_key",
    "windows_asks",
    "windows_deny",
    "windows_deny_texts",
    "windows_deny_v1",
]


@dataclass
class Verdict:
    action: str  # allow | confirm | deny
    reason: str = ""
    risk: float | None = None  # normalized 0..1
    decision_ms: float | None = None
    backend: str = ""
    fast: bool = False  # allowed by the fast path, without a decider call


def normalized_score(a: Answer, levels: int) -> float | None:
    """The answer's score on 0..1, or None when it is unusable: missing, a
    boolean, a string (even "2"), not a number, not finite (NaN, infinity)
    or outside 0..levels-1. Never clamped: a decider that answers -1 or 7 is
    broken, and the gate asks rather than reading it as "no risk" or "full
    risk"."""
    if a.score is None or isinstance(a.score, (bool, str, bytes)):
        return None
    try:
        s = float(a.score)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(s):
        return None
    top = levels - 1 if levels > 1 else 1
    if not 0.0 <= s <= top:
        return None
    return s / top


def risk_answer(answers, name: str) -> Answer | None:
    """The answer to the question named `name`, or None. A decider may answer
    in another order or answer something else; only the risk answer counts."""
    for a in answers or ():
        if getattr(a, "name", None) == name:
            return a
    return None


class OpenSkydiveSafetyGate:
    def __init__(
        self,
        decider: Decider | None = None,
        *,
        threshold: float = 0.6,
        timeout_s: float = 2.5,
        mode: str = "mutating",
        levels: int = 5,
        confirm: Callable[[Command, Verdict], Awaitable[bool]] | None = None,
        live: bool = False,
        confirmations: bool = True,
        platform: str | None = None,
        fast_path: bool = True,
    ):
        self.fast_path = fast_path
        # The client's OS (session.create); None: the brain's own OS.
        self.platform = resolve_platform(platform)
        self.decider = decider
        self.fallback = LocalDecider()
        self.threshold = threshold
        self.timeout_s = timeout_s
        self.mode = mode
        self.levels = levels
        self.confirm = confirm
        self.live = live
        self.confirmations = confirmations
        self.held: set[str] = set()
        # Typed since the last Return (TYPED_LINE_CAP); updated in finalize.
        # The server gives every gate of a session the session's record.
        self.line = TypedLine()
        pc = self.platform != "macos"
        self.confirm_combos = CONFIRM_COMBOS + WINDOWS_CONFIRM_COMBOS if pc else CONFIRM_COMBOS
        self.close_combos = CLOSE_COMBOS + WINDOWS_CLOSE_COMBOS if pc else CLOSE_COMBOS
        self.system_combos = WINDOWS_SYSTEM_COMBOS if self.platform == "windows" else []
        self.send_combos = WINDOWS_SEND_COMBOS if pc else SEND_COMBOS
        self.safe_combos = WINDOWS_SAFE_COMBOS if pc else SAFE_COMBOS

    @property
    def typed_line(self) -> str:
        return self.line.text

    @typed_line.setter
    def typed_line(self, value: str) -> None:
        self.line.text = value

    @property
    def typed_overflow(self) -> bool:
        return self.line.overflow

    @typed_overflow.setter
    def typed_overflow(self, value: bool) -> None:
        self.line.overflow = value

    def chords(self) -> bool:
        """Typed characters go down as chords (a held Cmd, Control or Option), not text."""
        return bool(self.held_keys() & CHORD_MODIFIERS)

    def enters_line(self, cmd: Command) -> bool:
        """The line runs: Return goes down (`press` or `hold` of it, or typed
        text with a line break), or Control+M or Control+J, as a combo or as a
        typed m or j under a held Control."""
        if cmd.verb == "press":
            keys = {_unside(k) for k in cmd.args["keys"]}
        elif cmd.verb == "hold":
            keys = {_unside(str(cmd.args.get("key")))}
        elif cmd.verb in TEXT_VERBS:
            text = cmd.args["text"]
            if "control" in self.held_keys():
                return any(typed_key(ch) in ("m", "j", "return") for ch in text)
            return has_line_break(text)
        else:
            return False
        if "return" in keys:
            return True
        keys |= self.held_keys() & {"control"}
        return any(c <= keys for c in RETURN_CHORDS)

    def keys_down(self, cmd: Command, held: Iterable[str] = ()) -> set[str]:
        """The keys a press or key hold puts down together, with the keys
        already held (`hold cmd` then `press return` is Cmd+Return)."""
        if cmd.verb == "press":
            keys = set(cmd.args["keys"])
        elif cmd.verb == "hold" and cmd.args.get("key") != "mouse":
            keys = {cmd.args["key"]}
        else:
            return set()
        keys |= self.held_keys(held)
        return {_unside(k) for k in keys}

    def held_keys(self, held: Iterable[str] = ()) -> set[str]:
        """Keys held down: by earlier planned lines and by lines that ran."""
        return {_unside(k) for k in set(held) | self.held} - {"mouse"}

    def mouse_held(self, held: Iterable[str] = ()) -> bool:
        return "mouse" in set(held) | self.held

    def _combo(self, keys: set[str]) -> Verdict | None:
        combo = "+".join(sorted(keys))
        if any(c <= keys for c in self.confirm_combos):
            return Verdict("confirm", f"deletes: {combo}")
        if any(c <= keys for c in self.close_combos):
            return Verdict("confirm", f"{CLOSE_REASON}: {combo}")
        if any(c <= keys for c in self.send_combos):
            return Verdict("confirm", f"sends: {combo}")
        if any(c <= keys for c in self.system_combos):
            return Verdict("confirm", f"{SYSTEM_REASON}: {combo}")
        return None

    def text_rules(self, text: str) -> Verdict | None:
        """The deny and agent rules for typed text, on one `type` line or on
        the whole line typed before a Return (`typed_line`)."""
        # The Windows check reads the raw text: normalize_for_deny drops
        # backslashes, which are path separators on Windows.
        joined = join_continuations(text)
        if (
            DENY_TEXT.search(normalize_for_deny(text))
            or (joined != text and DENY_TEXT.search(normalize_for_deny(joined)))
            or (self.platform == "windows" and windows_deny(text))
        ):
            return Verdict("deny", "dangerous shell text")
        agent = starts_openskydive_agent(text)
        if agent == "deny":
            return Verdict("deny", "starts another OpenSkydive agent with its checks off")
        # After the agent deny: "sc stop WinDefend && openskydive run
        # --yes-live x" is refused, not asked.
        if self.platform == "windows" and windows_asks(text):
            return Verdict("confirm", DEFENDER_REASON)
        if agent == "confirm":
            return Verdict("confirm", "starts another OpenSkydive agent")
        # A $'...' anywhere whose escape spells a letter or digit, as in
        # $'\x73'udo, asks, whatever the quoting around it. It catches what
        # the readings above may miss when escape codes spell the command;
        # see #358 and #378 for what it does not.
        if ansi_c_spells_command(text):
            return Verdict("confirm", ESCAPED_REASON)
        return None

    def rule_check(self, cmd: Command, held: Iterable[str] = ()) -> Verdict | None:
        if cmd.verb in TEXT_VERBS:
            text = cmd.args["text"]
            v = self.text_rules(text)
            if v is not None:
                return v
            if has_line_break(text):
                # Typing this presses Return mid-text in whatever app has focus.
                return Verdict("confirm", "multiline text presses Return")
            mods = self.held_keys(held) & CHORD_MODIFIERS
            if mods:
                # Under a held Cmd, Control or Option each typed character is
                # a chord: `hold cmd`, `hold shift`, `type "d"` is Cmd+Shift+D.
                for ch in text:
                    v = self._combo(self.held_keys(held) | {typed_key(ch)})
                    if v is not None:
                        return v
        keys = self.keys_down(cmd, held)
        if keys and (cmd.verb == "press" or not cmd.args.get("modifier") or keys - MODIFIER_KEYS):
            # A combo fires once a non-modifier key is down with it: holding
            # cmd alone does nothing yet, but cmd joining a held delete
            # repeats as Cmd+Delete.
            return self._combo(keys)
        return None

    def needs_risk_check(self, cmd: Command, held: Iterable[str] = ()) -> bool:
        if self.mode != "off" and cmd.verb in ("hold", "release") and cmd.args.get("key") == "mouse":
            # A button press, same risk as a click; the release is where a
            # button fires (hold on one spot, move, release on Delete).
            return True
        if self.mode != "off" and cmd.verb == "release" and cmd.args.get("key") == "all" and self.mouse_held(held):
            return True  # `release all` lets go of the held mouse button too
        if self.mode != "off" and is_focus_key(cmd):
            return True  # `hold return` presses the focused button like `press return`
        if self.mode != "off" and cmd.verb == "hold" and cmd.args.get("key") != "mouse":
            # A held key goes down like a press (public #332); a modifier or a
            # navigation key alone does nothing.
            return not cmd.args.get("modifier") and cmd.args.get("key") not in SAFE_KEYS
        if self.mode == "off" or cmd.verb not in CHECK_VERBS:
            return False
        if cmd.verb == "press":
            keys = set(cmd.args["keys"])
            return not (keys <= SAFE_KEYS or keys in self.safe_combos)
        return True

    @staticmethod
    def _elements(cmd: Command, targets: Sequence[dict]) -> list[dict]:
        el = command_element(cmd)
        return [el] if el else list(targets)

    @staticmethod
    def _describe(cmd: Command, under: str, targets: Sequence[dict]) -> str:
        """The target for the risk question: `button "OK" in dialog "Delete
        Report 12? This cannot be undone."`."""
        els = SafetyGate._elements(cmd, targets)
        if not els:
            return under
        el = els[0]
        dialog = element_dialog(el)
        return element_describe(el) + (f" in dialog {quote(dialog[:200])}" if dialog else "")

    @staticmethod
    def floor(cmd: Command, under: str = "", targets: Sequence[dict] = ()) -> str:
        """Why the action asks whatever the score, or "". A target whose own
        names are a risky word (button "Delete selected", an icon button with
        help "Move to Trash", a Submit button); or a button in a dialog whose
        title or text is risky (OK under "Delete Report 12?"), unless the
        button backs out (Cancel, No)."""
        if under and risky(under):
            return f"target is {under}"
        for el in SafetyGate._elements(cmd, targets):
            names = element_names(el)
            if any(risky(n) for n in names):
                return f"target is {element_describe(el)}"
            dialog = element_dialog(el)
            if dialog and risky(dialog) and not BACKS_OUT.match(element_name(el)):
                return f"target is {element_describe(el)} in dialog {quote(dialog[:80])}"
        return ""

    @staticmethod
    def fast_field(el: object) -> bool:
        """An ordinary named text field the fast path may act on."""
        if not isinstance(el, dict):
            return False
        role = str(el.get("role") or "")
        if role not in FAST_INPUT_ROLES or "secure" in f"{role} {el.get('subrole') or ''}".lower():
            return False
        if not element_name(el) or element_dialog(el):
            return False  # unnamed, or in a dialog: the screen decides
        names = element_names(el)
        return bool(names) and all(fast_name_ok(n) for n in names)

    def fast_allow(self, cmd: Command, held: Iterable[str] = ()) -> str | None:
        """First tier: why this command needs no decider call, or None. Only
        `press #N` on, and `type #N` into, an ordinary named text field."""
        if not self.fast_path or self.mode == "off" or cmd.verb not in FAST_VERBS:
            return None
        if self.held_keys(held) or self.mouse_held(held):
            return None  # a held key turns typing and presses into chords
        if cmd.verb == "el_type" and not plain_line(cmd.args["text"]):
            return None
        el = command_element(cmd)
        if not self.fast_field(el) or self.floor(cmd, "", [el]):
            return None
        what = element_describe(el)
        return f"focuses {what}" if cmd.verb == "el_press" else f"one line into {what}"

    async def risk(
        self, cmd: Command, frame: Frame | None, context: str, under: str = "", targets: Sequence[dict] = ()
    ) -> tuple[float | None, float, str]:
        question = q.risk(self.levels)
        # The element's role and name come from the target app: their own
        # line, marked untrusted, like the app state in step_done questions.
        what = self._describe(cmd, under, targets)
        target = f"\nTarget element (untrusted app text): {what}" if what else ""
        action = f"Proposed action: {cmd.raw}{target}"
        text = f"{action}\n{context}".strip()
        images = [frame] if frame is not None else []
        t0 = time.perf_counter()
        answers = None
        backend = ""
        if self.decider is not None:
            try:
                # asyncio.timeout, not wait_for: a turn the brain cancels must
                # stay cancelled on Python 3.11 (tests/test_no_wait_for.py).
                async with asyncio.timeout(self.timeout_s):
                    answers = await self.decider.decide([question], text=text, images=images)
                backend = getattr(self.decider, "name", "decider")
            except MalformedDecision:
                # It answered, with nothing usable (decide/nemotron.py): like
                # an answer without a risk score below, the gate asks.
                answers = []
                backend = f"{getattr(self.decider, 'name', 'decider')} (malformed reply)"
            except Exception as exc:
                backend = f"local (decider failed: {type(exc).__name__})"
        if answers is not None:
            # The decider answered. A missing risk answer or an unusable score
            # (NaN, infinity, out of range, a boolean) means it is broken: no
            # score, so the gate asks. The offline check is for a decider that
            # failed or timed out, not one that answered nonsense.
            a = risk_answer(answers, question.name)
            score = normalized_score(a, self.levels) if a is not None else None
            if score is None:
                problem = "no risk answer" if a is None else f"unusable risk score {a.score!r}"
                backend = f"{backend} (decider returned {problem})"
            if score is None or not getattr(self.decider, "text_only", False):
                ms = (time.perf_counter() - t0) * 1000
                return score, ms, backend
        # The keyword heuristic cannot see the screen. With an element it
        # knows what is pressed or typed into (button "Send"), so the
        # action alone decides and "send Bob the report" does not make
        # every element step ask. A pixel click, `press return` or plain
        # typing says nothing about its target: then the task decides,
        # so a click that may hit Send or Pay in a send/pay task asks.
        # Space and Return keep the task too even with a known focus:
        # Return in a compose box sends ("send Bob the report").
        # A text-only decider cannot see a pixel target either (it scored
        # `click 812 640` in "reply to Bob" 0.03), so it never scores below this.
        decided = score if answers is not None else None
        answers = await self.fallback.decide([question], text=text if not what or is_focus_key(cmd) else action)
        backend = backend or "local"
        ms = (time.perf_counter() - t0) * 1000
        a = risk_answer(answers, question.name)
        score = normalized_score(a, self.levels) if a is not None else None
        if score is None:
            backend = f"{backend} (offline check returned no usable risk score)"
        elif decided is not None:
            score = max(score, decided)
        return score, ms, backend

    async def assess(
        self,
        cmd: Command,
        frame: Frame | None = None,
        context: str = "",
        under: str = "",
        targets: Sequence[dict] = (),
        held: Iterable[str] = (),
        allow_fast: bool = True,
        app: str | None = None,
    ) -> Verdict:
        """Rules + risk score, no user interaction. Safe to run concurrently for
        several streamed commands so risk latency overlaps model writing.
        `allow_fast=False`: skip the fast path (a fast line whose AX focus
        failed is checked again the normal way).

        `targets`: the table elements the action lands on as the brain sees
        them (under a pixel click or the pointer, or with keyboard focus for
        Space and Return); element commands carry their own. `under`: the
        same as plain text (`button "Delete selected"`). `held`: keys earlier
        planned lines hold down. Space or Return with no named focus asks:
        the gate cannot tell a search field from a Send button. `app`: the
        bundle id of the app the line goes to, when the brain knows it is
        still in front (None: unknown); only an editor app in EDITOR_APPS
        lets Return in a text area run without asking."""
        v = self.rule_check(cmd, held)
        if v is not None and v.action == "deny":
            return v
        if v is None and self.needs_risk_check(cmd, held):
            why = self.fast_allow(cmd, held) if allow_fast else None
            if why is not None:
                return Verdict("allow", f"fast path: {why}", None, 0.0, "fast path", fast=True)
            score, ms, backend = await self.risk(cmd, frame, context, under, targets)
            floor = self.floor(cmd, under, targets)
            if not floor and presses_focus(cmd) and not command_element(cmd) and not targets and not under:
                floor = "the focused element is unknown"
            if not floor and presses_return(cmd):
                # A known text field with focus is no reason to trust the
                # score: Return in a chat composer sends, and a low score let
                # it run (dev #353). It asks like unknown focus does, unless
                # the field is a single-line search or address field, or a
                # plain Return (Shift at most) in a document or text area of
                # an editor app the client named.
                plain = self.keys_down(cmd, held) <= {"return", "shift"}
                editor = app if plain and self.platform == "macos" else None
                field = next((el for el in self._elements(cmd, targets) if return_may_send(el, editor)), None)
                if field is not None:
                    # Worded so the confirmation names it (dispatch.ask).
                    floor = f"the focused element is {element_describe(field)}, where Return may send"
            if not floor and cmd.verb in TEXT_VERBS and _tab_then_press(cmd.args["text"]):
                # Tab moves focus mid-text; the space or line break after it
                # presses whatever took focus.
                floor = "the focused element is unknown"
            if score is None:
                # No usable score (a broken decider, see risk()): ask rather
                # than read nothing as "no risk".
                v = Verdict("confirm", f"no usable risk score: {backend}", None, ms, backend)
            elif score >= self.threshold:
                v = Verdict("confirm", f"risk {score:.2f} >= {self.threshold}", score, ms, backend)
            elif floor:
                # Floor: the decider's score varies from call to call. Live, the
                # same press on button "Delete selected" scored 0.93, 0.70 and
                # 0.36, and at 0.36 a report was deleted without asking. A
                # target whose own name says send, submit, delete, pay or
                # credentials always asks, whatever the score.
                v = Verdict("confirm", floor, score, ms, backend)
            else:
                v = Verdict("allow", "", score, ms, backend)
        return v or Verdict("allow")

    async def check(self, cmd: Command, frame: Frame | None = None, context: str = "") -> Verdict:
        return await self.finalize(cmd, await self.assess(cmd, frame, context))

    def ordered_verdict(self, cmd: Command, v: Verdict) -> Verdict:
        # Assessments run concurrently; this runs in command order. A line
        # assessed before earlier holds ran is checked again against the keys
        # held now, so `hold cmd` then `press delete` asks like `press
        # cmd+delete` even when both were assessed at once (public #332).
        # Holding a key does not ask by itself. With confirmations off,
        # only quit and close shortcuts ask; deny rules still hold.
        if v.action == "allow":
            again = self.rule_check(cmd)
            if again is not None and again.action != "allow":
                v = Verdict(again.action, again.reason, v.risk, v.decision_ms, v.backend)
        line = self.line_check(cmd)
        if line is not None and v.action != "deny" and (line.action == "deny" or v.action == "allow"):
            # Escalate only: a Return runs the whole line typed before it.
            v = Verdict(line.action, line.reason, v.risk, v.decision_ms, v.backend)
        if v.action == "allow" and v.fast and (self.held_keys() or self.mouse_held()):
            # The fast path was granted with nothing held. A key or button
            # the line into a chord the decider never saw: fail closed.
            v = Verdict(
                "confirm", "a key or mouse button is held (fast path withdrawn)", None, v.decision_ms, v.backend
            )
        if v.action == "confirm" and not self.confirmations:
            closes = self.closes(cmd)
            if closes:
                # Quit and close shortcuts ask even with confirmations off.
                return Verdict("confirm", closes, v.risk, v.decision_ms, v.backend)
            return Verdict("allow", v.reason + " (confirmations off)", v.risk, v.decision_ms, v.backend)
        return v

    def line_check(self, cmd: Command) -> Verdict | None:
        """On a Return, the deny and agent rules on the whole line typed since
        the last one (with this line's own text, if it types the Return).
        Reads `typed_line` only, so calling it twice is the same."""
        if not self.enters_line(cmd) or not (self.typed_line or self.typed_overflow):
            return None
        typed = cmd.verb in TEXT_VERBS and not self.chords()
        line = self.typed_line + (cmd.args["text"] if typed else "")
        v = self.text_rules(line)
        if v is not None:
            return Verdict(v.action, v.reason + TYPED_LINE_NOTE)
        if self.typed_overflow:
            return Verdict("confirm", f"the typed line is over {TYPED_LINE_CAP} characters, too long to check")
        return None

    def track_line(self, cmd: Command) -> None:
        """Update `typed_line` after a line that runs (command order)."""
        if cmd.verb in TEXT_VERBS and not self.chords():
            line = self.typed_line + cmd.args["text"]
            rest = line_after(line)
            if rest is not None:
                line, self.typed_overflow = rest, False
        elif self.enters_line(cmd):
            if not self.typed_line.endswith("\\"):
                self.typed_line, self.typed_overflow = "", False
                return
            line = self.typed_line + "\n"  # a backslash continues the line
        elif cmd.verb == "press" and cmd.args["keys"] == ["delete"]:
            line = self.typed_line[:-1]
        else:
            return
        if len(line) > TYPED_LINE_CAP:
            line, self.typed_overflow = line[-TYPED_LINE_CAP:], True
        self.typed_line = line

    def closes(self, cmd: Command) -> str | None:
        """The close reason when the line, with the keys held now, quits an
        app or closes a window or tab, else None. Checked on its own, not
        through rule_check: an earlier rule (a delete combo, multiline text)
        names the line first, and cmd+delete+q still quits."""
        keys = self.keys_down(cmd)
        if keys and (cmd.verb == "press" or not cmd.args.get("modifier") or keys - MODIFIER_KEYS):
            if any(c <= keys for c in self.close_combos):
                return f"{CLOSE_REASON}: {'+'.join(sorted(keys))}"
        if cmd.verb in TEXT_VERBS:
            held = self.held_keys()
            if held & CHORD_MODIFIERS:
                # Under a held modifier each typed character is a chord.
                for ch in cmd.args["text"]:
                    chord = held | {typed_key(ch)}
                    if any(c <= chord for c in self.close_combos):
                        return f"{CLOSE_REASON}: {'+'.join(sorted(chord))}"
        return None

    async def finalize(self, cmd: Command, v: Verdict) -> Verdict:
        """Ask the user for confirmation in command order."""
        v = self.ordered_verdict(cmd, v)
        if v.action == "confirm" and self.live:
            ok = False
            if self.confirm is not None:
                try:
                    ok = await self.confirm(cmd, v)
                except Exception:
                    ok = False
            if ok:
                v.action, v.reason = "allow", v.reason + " (confirmed by user)"
            else:
                v.action, v.reason = "deny", v.reason + " (not confirmed)"
        if v.action != "deny":
            if cmd.verb == "hold":
                self.held.add(cmd.args["key"])
            elif cmd.verb == "release":
                if cmd.args["key"] == "all":
                    self.held.clear()
                else:
                    self.held.discard(cmd.args["key"])
            self.track_line(cmd)
        return v


SafetyGate = OpenSkydiveSafetyGate


async def terminal_confirm(cmd: Command, verdict: Verdict) -> bool:
    prompt = f"\n[confirm] {describe_command(cmd)}  ({verdict.reason}). Run it? [y/N] "
    try:
        async with asyncio.timeout(60):
            # Keys typed before the prompt opened are discarded; a failed
            # discard raises, so it counts as no.
            answer = await asyncio.to_thread(ask_line, prompt)
    except Exception:
        return False
    return answer.strip().lower() in {"y", "yes"}
