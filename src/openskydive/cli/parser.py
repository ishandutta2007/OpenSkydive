"""OpenSkydive CLI argument parser and top-level command dispatch."""

from __future__ import annotations

import argparse
import sys

from .. import __version__
from ..core.config import ConfigError
from .doctor import cmd_doctor
from .replay import cmd_bench, cmd_models, cmd_replay
from .run import cmd_run
from .serve import cmd_mcp, cmd_notes, cmd_serve, cmd_speech_model

# ------------------------------------------------------------------------ main
STT_LANGUAGE_HELP = (
    "spoken language as an ISO 639-1 code (es, fr, de, pt-BR, ar, hi, zh, ja, ko, ru ...) "
    "or auto (default): sent to speech-to-text and named in the planner prompt"
)


class _ExactArgs(argparse.ArgumentParser):
    """No flag abbreviations: `--yes` is not `--yes-live` and `--no-c` is not
    `--no-confirm` (public #63: a shortened flag could turn a run's checks off
    past a rule that looks for the full name). Subcommands inherit it, since
    argparse builds them from the parent's class."""

    def __init__(self, *args, **kwargs):
        kwargs.setdefault("allow_abbrev", False)
        super().__init__(*args, **kwargs)


def build_parser() -> argparse.ArgumentParser:
    p = _ExactArgs(
        prog="openskydive",
        description="Voice-and-screen computer-use agent for macOS and Windows",
    )
    p.add_argument("--version", action="version", version=f"openskydive {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp):
        sp.add_argument("--config", help="TOML config path")
        sp.add_argument(
            "--key-env",
            action="append",
            metavar="VENDOR=ENV",
            help="read VENDOR's key from env var ENV (e.g. anthropic=MY_CLAUDE_KEY)",
        )
        sp.add_argument("--display", type=int, help="0 = display under cursor (default), N = Nth display")
        sp.add_argument(
            "--exclude-app", action="append", metavar="BUNDLE_ID", help="hide an app from capture (macOS only)"
        )
        sp.add_argument("--capture-backend", default="auto", choices=["auto", "sck", "mss"])

    r = sub.add_parser("run", help="run the agent loop")
    common(r)
    r.add_argument("--provider", help="vendor:model, e.g. openrouter:anthropic/claude-haiku-5.5")
    r.add_argument(
        "--decider",
        help="local | openai:gpt-6-luna | gemini-decision[:gemini-decision-2] | structured:<provider> | jev | nemotron",
    )
    r.add_argument("--text", help="task text")
    r.add_argument("--voice", action="store_true", help="listen on the microphone")
    r.add_argument("--voice-file", help="use a 16-bit WAV file as the microphone")
    r.add_argument(
        "--stt",
        help="speech-to-text spec, e.g. openai:gpt-4o-mini-transcribe, deepseek:asr, or parakeet:v3 or "
        "whisper-local to keep the audio on this Mac (setup: the README section Voice that stays on your Mac)",
    )
    r.add_argument("--stt-language", metavar="CODE", help=STT_LANGUAGE_HELP)
    mode = r.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", default=True, help="print commands, inject nothing (default)")
    mode.add_argument("--live", action="store_true", help="inject real input")
    r.add_argument("--yes-live", action="store_true", help="skip the interactive live-mode confirmation")
    r.add_argument("--max-turns", type=int, help="turn limit (default: 10 with --live, 6 in dry-run)")
    r.add_argument("--fps", type=float)
    r.add_argument("--runs-dir")
    r.add_argument("--no-tap", action="store_true", help="disable the input monitor (dry-run only on Windows)")
    r.add_argument(
        "--no-confirm", action="store_true", help="never ask before sending, deleting, paying or entering credentials"
    )
    r.add_argument("--quiet", action="store_true", help="hide mapped OS events")
    r.set_defaults(func=cmd_run)

    d = sub.add_parser("doctor", help="check permissions, keys and providers")
    common(d)
    d.add_argument("--ping", action="store_true", help="send a tiny request to each provider with a key")
    d.add_argument("--ping-spec", action="append", help="provider spec to ping (repeatable)")
    d.add_argument("--stt", help="check this speech-to-text spec instead of the configured one (e.g. whisper-local)")
    d.add_argument("--stt-language", metavar="CODE", help=STT_LANGUAGE_HELP)
    d.set_defaults(func=cmd_doctor)

    m = sub.add_parser("models", help="list a provider's public models (OpenRouter, Vercel AI Gateway); no key is sent")
    m.add_argument("--config", help="TOML config path")
    m.add_argument("--provider", dest="catalog_vendor", required=True, choices=["openrouter", "vercel"])
    m.add_argument("--vision", action="store_true", help="only models that take images")
    m.add_argument("--tools", action="store_true", help="only models that call tools")
    m.add_argument("--json", action="store_true", help="machine-readable output (for the app's model picker)")
    m.add_argument("--refresh", action="store_true", help="fetch now instead of using the cache (24 h)")
    m.set_defaults(func=cmd_models)

    rp = sub.add_parser("replay", help="print a recorded run (JSONL) with its timing table")
    rp.add_argument("run", nargs="?", default="runs", help="run file or runs/ directory (latest)")
    rp.set_defaults(func=cmd_replay)

    b = sub.add_parser("bench", help="measure capture and provider latency, or Live mode vs the planner (bench live)")
    common(b)
    b.add_argument("target", nargs="?", default="capture", choices=["capture", "live"])
    b.add_argument("-n", type=int, default=10)
    b.add_argument("--provider", help="also ping this provider")
    b.add_argument("--provider-n", type=int, default=3)
    lb = b.add_argument_group("bench live (FixtureApp, background mode, scripted WAV request)")
    lb.add_argument("--runs", type=int, default=10)
    lb.add_argument("--modes", default="live,planner", help="comma list: live, planner")
    lb.add_argument(
        "--clients",
        default="headless",
        help="comma list: headless, overlay (the client with the companion overlay the app shows)",
    )
    lb.add_argument("--live-provider", default="gemini-live:gemini-live-1")
    lb.add_argument(
        "--planner", default="gemini-computer-use:gemini-3.5-flash-lite", help="provider for the planner loop"
    )
    lb.add_argument("--decider", help="decider for the safety gate and check (default from config)")
    lb.add_argument("--stt", help="speech-to-text for the planner path")
    lb.add_argument("--openskydive", help="path to the native client (default clients/macos/build/openskydive-client)")
    lb.add_argument("--fixture", help="path to FixtureApp.app (default clients/macos/build/FixtureApp.app)")
    lb.add_argument("--wav", help="request WAV (16-bit mono); default: generated with `say`")
    lb.add_argument("--timeout", type=float, default=40.0, help="seconds per run")
    lb.add_argument("--pause", type=float, default=2.0, help="seconds between runs")
    lb.add_argument("--out-dir", help="logs and results.json (default: a temp dir)")
    lb.add_argument("--json", help="also copy results.json here")
    b.set_defaults(func=cmd_bench)
    serve = sub.add_parser("serve", help="listen for v1 app sessions")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8765)
    for key in ("provider", "decider", "stt", "config"):
        serve.add_argument("--" + key)
    serve.add_argument(
        "--app-provider",
        metavar="SPEC",
        help="the app's model choice: used unless the config file or the environment sets provider",
    )
    serve.add_argument("--stt-language", metavar="CODE", help=STT_LANGUAGE_HELP)
    serve.add_argument("--runs-dir", help="write a JSONL timing log per app session here (local only)")
    serve.add_argument("--pointer", help="pointer lane for `point` lines: dexter or dexter:ws://host:port/ws")
    serve.add_argument(
        "--only-named-hosted",
        action="store_true",
        help="use a hosted safety checker or speech-to-text only when you named it (config file, "
        "OPENSKYDIVE_DECIDER / OPENSKYDIVE_STT or --decider / --stt), never just because its key is set",
    )
    serve.set_defaults(func=cmd_serve)
    speech = sub.add_parser("speech-model", help="on-device speech-to-text: download, check or remove the model")
    speech.add_argument("action", choices=["install", "status", "remove"])
    speech.add_argument(
        "model",
        nargs="?",
        default="parakeet:v3",
        choices=["parakeet:v3", "canary:180m-flash", "whisper:small", "whisper:turbo"],
    )
    speech.set_defaults(func=cmd_speech_model)
    mcp = sub.add_parser("mcp", help="expose local brain tools over stdio or HTTP")
    mcp.add_argument("--http", metavar="127.0.0.1:8766")
    mcp.set_defaults(func=cmd_mcp)
    from ..host.update import add_parser as add_update_parser

    add_update_parser(sub)  # openskydive update check|download (design: src/openskydive/update.py)

    notes = sub.add_parser("notes", help="per-app notes: instructions the model follows in one app only")
    notes.add_argument("--config", help="TOML config path")
    notes.add_argument("--json", action="store_true", help="one JSON object (OpenSkydive.app reads it)")
    nsub = notes.add_subparsers(dest="notes_cmd")
    nsub.add_parser("list", help="show every app's notes (the default)")
    na = nsub.add_parser("add", help='add a note for an app: openskydive notes add Mail "Sign emails with Best, Sam"')
    na.add_argument("app")
    na.add_argument("text")
    nr = nsub.add_parser("remove", help="forget every note for an app")
    nr.add_argument("app")
    nsub.add_parser("clear", help="forget all notes for all apps")
    notes.set_defaults(func=cmd_notes)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args) or 0)
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
