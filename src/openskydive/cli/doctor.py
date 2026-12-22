"""`openskydive doctor`: environment, permission, key, local server, and model diagnostics."""

from __future__ import annotations

import asyncio
import os
import sys
import time

from .. import __version__
from ..core.config import Config, split_spec
from ..host import app_status
from .format import print_report
from .helpers import (
    APP_PROVIDERS,
    DEFAULT_PING_MODELS,
    KEY_ENV_FOR,
    _config_from_args,
    _is_loopback,
    _key_vendor,
    _vendor_has_key,
    app_selection,
)


def _perm_checks_windows() -> list[tuple[str, str, str]]:
    """Windows has no TCC-style permission prompts; report what applies."""
    rows = []
    try:
        import ctypes

        elevated = bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        elevated = False
    rows.append(("Screen capture", "ok", "capture (no permission prompt on Windows)"))
    rows.append(
        (
            "Input injection",
            "ok" if elevated else "limited",
            "--live" + ("" if elevated else " (elevated targets need running as administrator)"),
        )
    )
    try:
        import sounddevice
    except ImportError:
        rows.append(("Microphone", "not checked", "--voice needs pip install 'openskydive[voice]'"))
    except Exception:  # PortAudio missing or broken; doctor must still finish.
        rows.append(("Microphone", "unavailable", "--voice could not load PortAudio"))
    else:
        try:
            # Query the same format as mic_chunks without starting a recording.
            _call_with_timeout(
                lambda: sounddevice.check_input_settings(samplerate=16000, channels=1, dtype="int16"),
                _MIC_QUERY_TIMEOUT_S,
            )
        except TimeoutError:
            rows.append(
                (
                    "Microphone",
                    "unverified",
                    f"--voice: the default input did not answer the 16 kHz mono PCM16 query"
                    f" within {_MIC_QUERY_TIMEOUT_S:g} s (audio driver stuck?)",
                )
            )
        except Exception:
            rows.append(("Microphone", "unavailable", "--voice needs a default input supporting 16 kHz mono PCM16"))
        else:
            rows.append(("Microphone", "ok", "--voice (default input supports 16 kHz mono PCM16)"))
    return rows


# A stuck audio driver can block PortAudio's format query forever; doctor gives up after this.
_MIC_QUERY_TIMEOUT_S = 5.0


def _call_with_timeout(fn, timeout_s: float) -> None:
    """Run fn on a daemon thread; raise TimeoutError if it has not returned in time.

    A hung C call cannot be cancelled, so the thread is left behind; being a daemon,
    it does not keep the process alive. An exception raised by fn is re-raised here.
    """
    import threading

    done = threading.Event()
    failure: list[BaseException] = []

    def run() -> None:
        try:
            fn()
        except BaseException as exc:  # noqa: BLE001 - handed back to the caller
            failure.append(exc)
        finally:
            done.set()

    threading.Thread(target=run, name="doctor-mic-query", daemon=True).start()
    if not done.wait(timeout_s):
        raise TimeoutError(f"no answer within {timeout_s:g} s")
    if failure:
        raise failure[0]


def _perm_checks_macos() -> list[tuple[str, str, str]]:
    rows = []
    try:
        import Quartz as Q

        rows.append(("Screen Recording", "ok" if Q.CGPreflightScreenCaptureAccess() else "MISSING", "capture"))
        rows.append(
            (
                "Input Monitoring",
                "ok" if Q.CGPreflightListenEventAccess() else "MISSING",
                "user-input interrupt, Esc x2",
            )
        )
        rows.append(("Post events", "ok" if Q.CGPreflightPostEventAccess() else "MISSING", "--live injection"))
    except Exception as exc:
        rows.append(("Quartz", f"ERROR {exc}", ""))
    from ..act.ax import is_trusted

    rows.append(("Accessibility", "ok" if is_trusted() else "MISSING", "AX inspect, --live injection"))
    try:
        import AVFoundation as AV

        status = AV.AVCaptureDevice.authorizationStatusForMediaType_(AV.AVMediaTypeAudio)
        names = {0: "not asked yet", 1: "restricted", 2: "DENIED", 3: "ok"}
        rows.append(("Microphone", names.get(int(status), str(status)), "--voice"))
    except Exception as exc:
        rows.append(("Microphone", f"unknown ({type(exc).__name__})", "--voice"))
    return rows


def _perm_checks() -> list[tuple[str, str, str]]:
    if sys.platform == "win32":
        return _perm_checks_windows()
    return _perm_checks_macos()


def _ping_specs(cfg: Config) -> list[str]:
    from ..providers import VENDORS

    # Match adapters, not keys: Gemini Live shares a key with the text adapter.
    selected, _ = split_spec(cfg.provider)
    return [
        cfg.provider if VENDORS.get(selected) == VENDORS[vendor] else default
        for vendor, default in DEFAULT_PING_MODELS.items()
        if cfg.api_key(vendor)
    ]


async def _ping(spec: str, cfg: Config) -> tuple[bool, str]:
    from ..providers import get_provider
    from ..providers.base import Message

    try:
        p = get_provider(spec, cfg)
        t0 = time.perf_counter()
        first = None
        text = ""
        async for chunk in p.stream([Message("user", "Reply with the single word: ok")], max_tokens=20):
            if first is None:
                first = (time.perf_counter() - t0) * 1000
            text += chunk
        total = (time.perf_counter() - t0) * 1000
        if not text.strip():
            return False, "FAIL no text returned within the 20-token ping limit"
        return True, f"ok  first token {first or 0:.0f} ms, total {total:.0f} ms, reply {text.strip()[:20]!r}"
    except Exception as exc:
        return False, f"FAIL {type(exc).__name__}: {str(exc)[:160]}"


def _local_server_status(r, url: str) -> str:
    if r.status_code != 200:
        return f"HTTP {r.status_code} ({url})"
    try:
        payload = r.json()
    except Exception:
        return f"unexpected response ({url})"
    if not isinstance(payload, dict) or "data" not in payload:
        return f"unexpected response ({url})"
    data = payload["data"]
    if data is None:
        return f"reachable at {url} (0 models)"
    if not isinstance(data, list):
        return f"unexpected response ({url})"
    return f"reachable at {url} ({len(data)} models)"


async def _local_servers(cfg: Config, transport=None) -> list[tuple[str, str]]:
    import httpx

    out = []
    # Loopback servers skip HTTP(S)_PROXY: a proxy cannot reach this Mac's localhost.
    async with (
        httpx.AsyncClient(timeout=0.5, trust_env=False, transport=transport) as local_c,
        httpx.AsyncClient(timeout=0.5, transport=transport) as remote_c,
    ):
        for vendor in ("ollama", "lmstudio", "vllm"):
            try:
                url = cfg.base_url(vendor)
            except ValueError as exc:
                out.append((vendor, f"misconfigured: {exc}"))
                continue
            c = local_c if _is_loopback(url) else remote_c
            # A gateway that asks for a key (public #1283): the vendor's own key,
            # to that vendor's configured address only.
            key = cfg.api_key(vendor)
            headers = {"authorization": f"Bearer {key}"} if key else None
            try:
                r = await c.get(f"{url}/models", headers=headers)
                out.append((vendor, _local_server_status(r, url)))
            except Exception:
                out.append((vendor, f"not running ({url})"))
    return out


LOCAL_SERVERS = {
    "ollama": ("Ollama", "ollama serve"),
    "lmstudio": ("LM Studio", "start the server in LM Studio"),
    "vllm": ("vLLM", "vllm serve <model>"),
}


def _local_up(local: list[tuple[str, str]]) -> set[str]:
    """Local servers that answered with at least one model: a server with none cannot run a turn."""
    return {v for v, s in local if s.startswith("reachable") and not s.endswith("(0 models)")}


def selected_key_report(cfg: Config, app_provider: str | None, app_key_saved: bool | None) -> list[str]:
    """Plain words: the selected model, and whether its key is available. Never a key value."""
    lines = []
    key_vendor = _key_vendor(cfg.provider)
    if key_vendor is None:
        lines.append(f"Selected model: {cfg.provider} (needs no key)")
    else:
        env = " or ".join(cfg.key_envs.get(key_vendor, [])) or f"a {key_vendor} key"
        src = cfg.api_key_source(key_vendor)
        lines.append(
            f"Selected model: {cfg.provider}. Its key {env} is available here (from ${src})."
            if src
            else f"Selected model: {cfg.provider}. FAIL: its key {env} is NOT set in this terminal, so every "
            "request to a brain started here fails."
        )
    if app_provider:
        account = KEY_ENV_FOR.get(APP_PROVIDERS.get(app_provider.lower(), ""))
        if account is None:
            lines.append(f"OpenSkydive.app uses {app_provider}, which needs no key.")
        elif app_key_saved:
            lines.append(
                f"OpenSkydive.app uses {app_provider}. Its key {account} is saved in the Keychain and goes "
                "only to the brain the app starts. A brain you start here reads this terminal instead."
            )
        elif app_key_saved is False:
            lines.append(
                f"FAIL: OpenSkydive.app uses {app_provider}, but no {account} is saved in the app yet, so every "
                "request in the app fails. Paste it in OpenSkydive > Settings > Models."
            )
        else:
            lines.append(f"OpenSkydive.app uses {app_provider}; could not check the Keychain for {account}.")
    return lines


PERM_PANES = {
    "Screen Recording": (
        "Privacy_ScreenCapture",
        "Screen & System Audio Recording",
        "OpenSkydive cannot see the screen, so the model gets no frames.",
    ),
    "Accessibility": (
        "Privacy_Accessibility",
        "Accessibility",
        "OpenSkydive cannot press buttons or type in live mode.",
    ),
    "Input Monitoring": (
        "Privacy_ListenEvent",
        "Input Monitoring",
        "Esc twice (the stop key) and stop-on-touch do not work.",
    ),
    "Post events": ("Privacy_Accessibility", "Accessibility", "live mode cannot post clicks or keys."),
}


def _host_app() -> str:
    """Plain name of the app that owns this terminal's permissions."""
    term = os.environ.get("TERM_PROGRAM", "")
    return {
        "Apple_Terminal": "Terminal",
        "iTerm.app": "iTerm",
        "vscode": "Visual Studio Code (or Cursor)",
        "WezTerm": "WezTerm",
        "ghostty": "Ghostty",
        "WarpTerminal": "Warp",
    }.get(term, term or "your terminal app")


def doctor_fixes(
    perms: list[tuple[str, str, str]],
    key_vendors: set[str],
    local_up: set[str],
    cfg: Config,
    host_app: str = "your terminal app",
    app: tuple[str | None, bool | None] = (None, None),
    app_installed: bool = False,
) -> list[str]:
    """Plain-word fixes for what `doctor` found. Empty list = nothing to fix.

    `app` is app_selection(): the provider picked in OpenSkydive.app and whether
    its key is saved. A keyed provider with no key fails every request, so it
    is always a fix, never "All good".

    `app_installed`: OpenSkydive.app is on this Mac. The terminal's permissions
    are then not fixes (they only matter for `openskydive run` in this terminal, and
    turning them on does nothing for the app); see terminal_permission_fixes."""
    fixes: list[str] = [] if app_installed else terminal_permission_fixes(perms, host_app)
    _model_fixes(fixes, key_vendors, local_up, cfg, app)
    return fixes


CLI_TRY = 'openskydive run --text "open the Downloads folder"'


def all_good_line(has_app: bool, terminal_ready: bool) -> str:
    """What to try when nothing needs fixing. With OpenSkydive.app installed the
    terminal's grants are notes, not fixes, so `openskydive run` is suggested only
    when this terminal has them: otherwise it fails here and sends people
    back to granting the terminal."""
    if not has_app:
        return f"All good. Try a safe dry run: {CLI_TRY}"
    line = "All good. Try a request in OpenSkydive.app: hold the talk shortcut, or click its menu bar icon and type."
    if terminal_ready:
        line += f" From this terminal: {CLI_TRY}"
    return line


def terminal_permission_fixes(perms: list[tuple[str, str, str]], host_app: str) -> list[str]:
    """Fixes for the permissions of the app that runs this terminal."""
    fixes: list[str] = []
    for name, status, _why in perms:
        if name == "Microphone":
            if status == "DENIED":
                fixes.append(
                    f"Microphone is blocked for {host_app}. Only needed for --voice. Turn it on in "
                    "System Settings > Privacy & Security > Microphone, then restart the app."
                )
            continue
        if status == "ok" or name not in PERM_PANES:
            continue
        pane, label, effect = PERM_PANES[name]
        fixes.append(
            f"{name} is off, so {effect} Open System Settings > Privacy & Security > {label}, turn on "
            f"{host_app}, then quit and reopen it. Shortcut: "
            f"open 'x-apple.systempreferences:com.apple.preference.security?{pane}'"
        )
    return fixes


def _model_fixes(
    fixes: list[str],
    key_vendors: set[str],
    local_up: set[str],
    cfg: Config,
    app: tuple[str | None, bool | None],
) -> None:
    vendor, _ = split_spec(cfg.provider)
    usable = bool(key_vendors) or bool(local_up)
    if not usable and sys.platform == "win32":
        fixes.append(
            "No model is reachable. Set $env:OPENROUTER_API_KEY in PowerShell or start Ollama. "
            "For an offline demo run openskydive run --provider fake:demo --text hi"
        )
    elif not usable:
        fixes.append(
            "No model is reachable: no API key in the environment and no local server running. Pick one: "
            "export OPENROUTER_API_KEY=... (one key, many models), start Ollama (ollama serve), or "
            "use your ChatGPT plan: install the Codex CLI, run codex login, then --provider chatgpt:. "
            "Using the app instead? Paste the key in OpenSkydive.app > Settings > Models; the app hands it "
            "only to the brain it starts, not to this terminal. To try it with no model at all: "
            "openskydive run --provider fake:demo --text hi"
        )
    elif not _vendor_has_key(cfg, cfg.provider):
        # The key's vendor, not the spec's: claude:... and openai-responses:...
        # need the Anthropic and OpenAI keys the app's providers use.
        key_vendor = _key_vendor(cfg.provider) or vendor
        env = KEY_ENV_FOR.get(key_vendor, f"the {key_vendor} key")
        alt = next((DEFAULT_PING_MODELS[v] for v in DEFAULT_PING_MODELS if v in key_vendors), None)
        hint = f", or use a model you have a key for: --provider {alt}" if alt else ""
        fix = f"The configured model {cfg.provider} needs {env}, which is not set. Set {env} in your environment{hint}."
        app_name = app[0]
        if app_name and APP_PROVIDERS.get(app_name.lower()) != key_vendor:
            fix += f" This is only for a brain you start in this terminal: OpenSkydive.app uses {app_name}."
        fixes.append(fix)
    elif vendor in LOCAL_SERVERS and vendor not in local_up:
        name, start = LOCAL_SERVERS[vendor]
        try:
            where = f" at {cfg.base_url(vendor)}"
        except ValueError:
            where = ""
        alt = next((f"--provider {v}:<model>" for v in LOCAL_SERVERS if v in local_up), None)
        alt = alt or next(
            (f"--provider {DEFAULT_PING_MODELS[v]}" for v in DEFAULT_PING_MODELS if v in key_vendors), None
        )
        hint = f", or use a model that is ready: {alt}" if alt else ""
        fixes.append(
            f"The configured model {cfg.provider} runs on {name}, which is not serving any model{where}. "
            f"Start it ({start}) and load a model{hint}."
        )
    app_name, app_key_saved = app
    app_account = KEY_ENV_FOR.get(APP_PROVIDERS.get((app_name or "").lower(), ""))
    if app_name and app_account and app_key_saved is False:
        fixes.append(
            f"OpenSkydive.app uses {app_name}, which needs {app_account}, but none is saved in the app, so "
            f"every request in the app fails. Paste the key in OpenSkydive > Settings > Models, or pick "
            "Local there to use Ollama on this Mac with no key."
        )


def doctor_notes(cfg: Config) -> list[str]:
    """Things that work but could be better. Not problems."""
    notes = []
    if not _vendor_has_key(cfg, cfg.decider):
        # The variable this checker reads (GEMINI_API_KEY for gemini-decision).
        vendor = _key_vendor(cfg.decider) or "openai"
        env = (cfg.key_envs.get(vendor) or [KEY_ENV_FOR.get(vendor, "OPENAI_API_KEY")])[0]
        notes.append(
            f"The safety checker {cfg.decider} has no key, so OpenSkydive uses the offline 'local' checker. "
            f"That works; set {env} for a smarter one."
        )
    return notes


def pointer_check(cfg: Config, probe=None) -> tuple[str, str | None]:
    """(status line, fix or None) for the pointer lane. Sends no frames."""
    if not cfg.pointer or cfg.pointer.strip().lower() in ("off", "none"):
        return "off (optional: OPENSKYDIVE_POINTER=dexter and OPENSKYDIVE_DEXTER_URL=ws://host:port/ws)", None
    from ..point import PointerError, pointer_url
    from ..point.dexter import cleartext_remote
    from ..point.dexter import probe as dexter_probe

    try:
        url = pointer_url(cfg.pointer, cfg)
    except PointerError as exc:
        return f"MISCONFIGURED: {exc}", f"The pointer lane is on but {exc}."
    try:
        status = asyncio.run((probe or dexter_probe)(url, cfg.api_key("dexter")))
    except PointerError as exc:
        return f"NOT REACHABLE: {exc}", (
            f"The pointer lane is on but no dexter-server answers at {url}. Start one (on a Mac: "
            "dexter-server serve --host 127.0.0.1 --port 8770 --device mlx), fix OPENSKYDIVE_DEXTER_URL, "
            "or unset OPENSKYDIVE_POINTER."
        )
    line = f"{url} ok, {status}"
    if cleartext_remote(url):
        line += " (WARNING: ws:// to another host sends app frames unencrypted; use wss:// or an SSH tunnel)"
    return line + ". Frames flow only from a client with a target app.", None


LOCAL_STT_START = (
    "whisper-server --host 127.0.0.1 --port 8178 --inference-path /v1/audio/transcriptions -l auto -m <model.bin>"
)


def voice_check(cfg: Config, probe=None) -> tuple[str, str | None]:
    """(status line, fix or None) for speech-to-text. Sends no audio."""
    from ..audio import local_speech
    from ..audio.stt import LOCAL_VENDOR, language_name, probe_local

    vendor, _ = split_spec(cfg.stt)
    lang = f", language {language_name(cfg.stt_language)}" if cfg.stt_language else ", language auto"
    if vendor == "fake":
        return f"{cfg.stt} (scripted, no audio is sent anywhere){lang}", None
    if vendor == "off":
        # Not a problem to fix: typing works, and no audio goes anywhere.
        return (
            "off (your model runs on this computer; pick a speech model here with --stt parakeet:v3 "
            "or Settings > Voice, or set stt to choose a hosted one)",
            None,
        )
    if local_speech.is_local(cfg.stt):
        # Built-in on-device model: check the runtime and the weights, nothing is sent.
        issue = local_speech.problem(cfg.stt)
        status = "ready" if issue is None else "not ready"
        return f"{cfg.stt}, audio stays on this device: {status}{lang}", issue
    if vendor != LOCAL_VENDOR:
        where = "sent to " + (cfg.base_url(vendor) or vendor)
        key = _key_vendor(cfg.stt)
        missing = key is not None and cfg.api_key(key) is None
        line = f"{cfg.stt}, audio is {where}{lang}" + (" (key missing)" if missing else "")
        fix = None
        if missing:
            fix = (
                f"Voice uses {cfg.stt}, which needs {KEY_ENV_FOR.get(key, 'a ' + key + ' key')}. Set it, or keep "
                "the voice on this Mac with a local Whisper server: --stt whisper-local (README: Voice that stays on your Mac)."
            )
        return line, fix
    base = cfg.base_url_unchecked(LOCAL_VENDOR)
    status = asyncio.run((probe or probe_local)(base))
    line = f"{cfg.stt}, audio stays on this Mac: {status}{lang}"
    if status.startswith("answers"):
        return line, None
    if status.startswith("REFUSED"):
        return line, (
            f"The local speech-to-text URL is not on this Mac ({base}). Set "
            "OPENSKYDIVE_WHISPER_LOCAL_BASE_URL=http://127.0.0.1:8178/v1."
        )
    return line, (
        f"Voice is set to stay on this Mac, but no local Whisper server answers at {base}. "
        f"Start one (README: Voice that stays on your Mac): {LOCAL_STT_START}"
    )


def chatgpt_plan_check(cfg: Config, find=None, status=None) -> tuple[str, str | None]:
    """(status line, fix or None) for "Use my ChatGPT plan". Runs only
    `codex login status` and reports its category: never a token, never the
    CLI's own output, and Codex's credential files are never opened."""
    from ..providers import chatgpt

    codex = (find or chatgpt.find_codex)(cfg)
    selected = split_spec(cfg.provider)[0] in ("chatgpt", "codex")
    if not codex:
        if chatgpt.ownership_issue():
            line = "Codex CLI lookup skipped (file ownership checks unavailable on this platform)"
            fix = "OpenSkydive cannot verify Codex CLI file ownership. Choose another provider."
            return line, fix if selected else None
        return (
            "Codex CLI not found (optional: lets OpenSkydive use your ChatGPT plan, provider chatgpt:)",
            chatgpt.INSTALL_HINT if selected else None,
        )
    state = (status or chatgpt.login_status)(codex)
    words = {
        "chatgpt": "signed in with ChatGPT",
        "api-key": "signed in with an API key (not a ChatGPT plan)",
        "signed-out": "not signed in",
        "unknown": "sign-in state unknown",
    }[state]
    line = f"Codex CLI at {codex}, {words}" + ("; selected" if selected else "; use it with --provider chatgpt:")
    fix = None
    if selected and state in ("signed-out", "unknown"):
        fix = f"The ChatGPT plan is selected but the Codex CLI is {words}. {chatgpt.SIGN_IN_HINT}"
    return line, fix


def agent_accounts_check(detect=None) -> list[str]:
    """`codex login status`, `claude auth status` and `agy login --status`, at
    once, each with a deadline; categories only, no credential file opened."""
    from ..host import accounts

    return accounts.summary((detect or accounts.detect)())


def _port_open(host: str, port: int) -> bool:
    import socket

    with socket.socket() as s:
        s.settimeout(0.3)
        return s.connect_ex((host, port)) == 0


def cmd_doctor(args) -> int:
    cfg = _config_from_args(args)
    print(f"openskydive {__version__} doctor\n")
    print_report(f"Permissions of {_host_app()}, the app that runs this terminal (only for openskydive run here):")
    perms = _perm_checks()
    for name, status, why in perms:
        print_report(why, first=f"  {name:<17} {status:<14} ", rest=" " * 32)
    app_lines, app_fixes, has_app = ([], [], False) if sys.platform != "darwin" else app_status.check()
    if app_lines:
        print()
        for line in app_lines:
            lead = line[: len(line) - len(line.lstrip())]
            print_report(line.lstrip(), first=lead, rest=lead + "    ")
    try:
        from ..capture.displays import cursor_position, list_displays

        print("\nDisplays:")
        unit = "px" if sys.platform == "win32" else "pt"
        for d in list_displays():
            main = " main" if d.is_main else ""
            print(
                f"  id {d.display_id}{main}: origin ({d.x:.0f},{d.y:.0f}) {d.width_pt:.0f}x{d.height_pt:.0f} {unit} @{d.scale:g}x"
            )
        cx, cy = cursor_position()
        print(f"  cursor at ({cx:.0f},{cy:.0f})")
    except Exception as exc:
        print(f"\nDisplays: error {exc}")
    print()
    print_report("Provider keys (env var names only, values never printed):")
    for vendor in (
        "openai",
        "anthropic",
        "gemini",
        "openrouter",
        "deepseek",
        "vercel",
        "openai-compatible",
        "typesafe",
        "deepgram",
    ):
        src = cfg.api_key_source(vendor)
        status = f"found in ${src}" if src else "missing (" + " | ".join(cfg.key_envs.get(vendor, [])) + ")"
        print_report(status, first=f"  {vendor:<18} ", rest=" " * 20)
    print("\nLocal OpenAI-compatible servers:")
    local = asyncio.run(_local_servers(cfg))
    for vendor, status in local:
        print_report(status, first=f"  {vendor:<18} ", rest=" " * 20)
    from ..core.datadir import report as data_folder_report

    for line in data_folder_report(cfg.data_dir):
        if line.startswith("\n"):
            print()
        if line.startswith("  "):
            # A store row: its columns stay, its last words wrap under them.
            print_report(line.strip(), first="  ", rest="    ")
        else:
            print_report(line.strip(), rest="  ")
    print()
    print_report(f"Configured: provider={cfg.provider} decider={cfg.decider} stt={cfg.stt}", rest="  ")
    selection = (None, None) if sys.platform == "win32" else app_selection()
    for line in selected_key_report(cfg, *selection):
        print_report(line, rest="  ")
    brain_up = _port_open("127.0.0.1", 8765)
    if sys.platform == "win32":
        how = "start with openskydive serve"
    else:
        how = "OpenSkydive.app starts one by itself; by hand: openskydive serve"
    print_report("Brain on 127.0.0.1:8765: " + ("running" if brain_up else f"not running ({how})"), rest="  ")
    failed_pings = []
    if args.ping:
        print("\nPing (tiny text requests, provider charges may apply):")
        specs = args.ping_spec or _ping_specs(cfg)
        for spec in specs:
            ok, message = asyncio.run(_ping(spec, cfg))
            print(f"  {spec:<40} {message}")
            if not ok:
                failed_pings.append(spec)
    point_line, point_fix = pointer_check(cfg)
    print_report(f"Pointer lane: {point_line}", rest="  ")
    voice_line, voice_fix = voice_check(cfg)
    print_report(f"Voice (speech-to-text): {voice_line}", rest="  ")
    plan_line, plan_fix = chatgpt_plan_check(cfg)
    print_report(f"ChatGPT plan: {plan_line}", rest="  ")
    print_report("Agent CLIs signed in on this Mac (their own status command only):")
    for line in agent_accounts_check():
        print_report(line, first="  ", rest="    ")
    keys = {v for v in KEY_ENV_FOR if cfg.api_key(v)}
    up = _local_up(local)
    if "signed in with ChatGPT" in plan_line:
        up.add("chatgpt")  # the user's ChatGPT plan is a usable model with no key
    fixes = app_fixes + doctor_fixes(perms, keys, up, cfg, _host_app(), selection, app_installed=has_app)
    if has_app:
        # Not fixes: turning these on helps only `openskydive run` in this terminal, never OpenSkydive.app.
        for fix in terminal_permission_fixes(perms, _host_app()):
            print(f"\nNote (only for openskydive run in this terminal, OpenSkydive.app does not need it): {fix}")
    if failed_pings:
        fixes.append(f"Check the ping results above for {', '.join(failed_pings)}. Verify the model name and access.")
    if point_fix:
        fixes.append(point_fix)
    if voice_fix:
        fixes.append(voice_fix)
    if plan_fix:
        fixes.append(plan_fix)
    for note in doctor_notes(cfg):
        print()
        print_report(f"Note: {note}", rest="  ")
    if not fixes:
        print("\n" + all_good_line(has_app, terminal_ready=not terminal_permission_fixes(perms, _host_app())))
    else:
        print(f"\nTo fix ({len(fixes)}):")
        for i, fix in enumerate(fixes, 1):
            print_report(fix, first=f"  {i}. ")
    return 0
