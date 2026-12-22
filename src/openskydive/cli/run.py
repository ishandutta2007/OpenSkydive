"""`openskydive run`: run one dry-run or live computer-use task from the terminal."""

from __future__ import annotations

import asyncio
import sys
import time
from contextlib import aclosing
from pathlib import Path

from .. import __version__
from ..core.config import Config, split_spec
from .helpers import KEY_ENV_FOR, _config_from_args, _vendor_has_key


# ------------------------------------------------------------------------- run
def watch_user_input(brain, executor, loop):
    """Connect the CLI input monitor to the brain. Returns the monitor's
    on_user_input hook: each event goes to brain.interrupt on the loop. A
    type line stops only on a takeover the brain did not ignore (not on the
    keys that answer a terminal confirmation, which the raw monitor count
    would include)."""
    executor.user_event_count = lambda: brain.takeovers

    def on_user_input(kind, keycode=None, at=None):
        # `at`: when the monitor saw the key (UserInputMonitor.handle), else
        # now, on the monitor's thread. The loop may be busy and handle it
        # much later (Brain._answers_prompt).
        loop.call_soon_threadsafe(brain.interrupt, f"user {kind}", keycode, time.monotonic() if at is None else at)

    return on_user_input


async def _run_async(args, cfg: Config) -> int:
    from ..act.backend import make_input_backend
    from ..act.executor import Executor
    from ..brain import Brain, BrainConfig, Printer, timing_table
    from ..capture.backends import make_backend
    from ..capture.capturer import Capturer
    from ..capture.displays import cursor_position, pick_display
    from ..capture.gate import ChangeGate
    from ..capture.ring import FrameRing
    from ..core.clock import SessionClock
    from ..decide import get_decider
    from ..providers import get_provider
    from ..providers._http import aclose_all
    from ..safety import KillSwitch, SafetyGate, terminal_confirm
    from ..tasks import TaskStore
    from ..core.telemetry import Telemetry

    live = bool(args.live)
    clock = SessionClock()
    out = Printer(clock)
    tele = Telemetry(cfg.runs_dir, clock)
    mode = "LIVE" if live else "dry-run (nothing is injected)"
    out(f"openskydive {__version__} | mode={mode} | session {tele.session_id}")

    provider = get_provider(cfg.provider, cfg)
    for note in cfg.kept_local:
        out(f"note: {note}")
    decider_spec = cfg.decider
    if not _vendor_has_key(cfg, decider_spec):
        out(f"decider {decider_spec}: key missing, using offline 'local' decider")
        decider_spec = "local"
    decider = get_decider(decider_spec, cfg)
    out(f"provider={provider.name} decider={getattr(decider, 'name', decider_spec)}")
    tele.event(
        "session",
        version=__version__,
        live=live,
        provider=provider.name,
        decider=decider_spec,
        config={k: v for k, v in cfg.public_dict().items() if k not in {"key_envs", "base_urls"}},
    )

    try:
        display = pick_display(cfg.display)
        backend = make_backend(args.capture_backend, cfg.exclude_bundle_ids)
    except Exception as exc:
        out(f"capture unavailable: {exc}")
        tele.close()
        return 2
    killswitch = KillSwitch()
    exec_backend = make_input_backend(live)
    executor = Executor(exec_backend, clock, killswitch, live=live)
    call_soon = asyncio.get_running_loop().call_soon_threadsafe

    def capture_lost() -> None:
        # Block new input immediately. Release held input on the planner
        # thread even if the model never sends another token.
        killswitch.trigger("screen capture failed")
        call_soon(executor.release_all)

    ring = FrameRing(cfg.ring_size)
    capturer = Capturer(
        backend,
        display,
        clock,
        ring,
        fps=cfg.fps,
        max_edge=cfg.max_edge,
        jpeg_quality=cfg.jpeg_quality,
        gate=ChangeGate(cfg.change_threshold, cfg.heartbeat_s),
        on_capture_lost=capture_lost,
    )
    unit = "px" if sys.platform == "win32" else "pt"
    out(
        f"capture: {backend.name} display {display.display_id} {display.width_pt:.0f}x{display.height_pt:.0f} {unit} "
        f"@{display.scale:g}x, <= {cfg.max_edge} px, {cfg.fps:g} fps max, change-gated"
    )
    capturer.start()

    gate = SafetyGate(
        decider,
        threshold=cfg.risk_threshold,
        timeout_s=cfg.risk_timeout_s,
        mode=cfg.risk_check,
        confirm=terminal_confirm,
        live=live,
        confirmations=cfg.confirmations and not getattr(args, "no_confirm", False),
        fast_path=cfg.risk_fast_path,
    )
    tasks = TaskStore(Path(cfg.data_dir) / "tasks.sqlite", session=tele.session_id)
    from ..act.ax import element_chain
    from ..act.focus import make_front_app

    brain = Brain(
        provider=provider,
        decider=decider,
        ring=ring,
        executor=executor,
        gate=gate,
        clock=clock,
        telemetry=tele,
        tasks=tasks,
        killswitch=killswitch,
        printer=out,
        cursor=cursor_position,
        ax_chain=None if sys.platform == "win32" else element_chain,
        # Keyboard lines after a terminal confirmation go back to the target
        # app first (issue #236). Live only: dry-run never asks.
        front_app=make_front_app() if live else None,
        config=BrainConfig(
            max_turns=cfg.turns_for("drive" if live else "dry-run"),
            max_seconds=cfg.max_seconds,
            max_tokens=cfg.max_tokens,
            frames_per_turn=cfg.frames_per_turn,
            app_response_timeout_s=cfg.app_response_timeout_s,
            coordinate_space=cfg.coordinate_space,
            language=cfg.stt_language,
            dry_run=not live,
            show_events=not args.quiet,
        ),
    )

    monitor = None
    if not args.no_tap:
        from ..act.interrupt import UserInputMonitor

        loop = asyncio.get_running_loop()
        on_user_input = watch_user_input(brain, executor, loop)
        monitor = UserInputMonitor(
            killswitch,
            on_user_input=on_user_input if live else None,
            on_kill=lambda: loop.call_soon_threadsafe(out, "KILL SWITCH: Esc x2, stopping"),
        ).start()
        brain.user_idle = monitor.idle_for
        if monitor.error:
            out(f"warning: {monitor.error}; Esc x2 and user-input interruption are OFF")
            if live:
                out("refusing --live without the input monitor")
                monitor.stop()
                tasks.close()
                tele.close()
                await aclose_all()
                capturer.stop()
                return 2
        else:
            out(
                "input tap on: Esc twice within 1 s stops everything"
                + ("; your input pauses the agent" if live else "")
            )

    task_text = args.text
    voice_task = None
    try:
        if args.voice or args.voice_file:
            from ..audio.voice import TranscriptionFailed, VoiceDecisionFailed

            try:
                task_text = await _voice_start(args, cfg, decider, brain, out)
            except TranscriptionFailed as exc:
                out(
                    f"speech-to-text failed: {exc}; check the speech-to-text service, its key and the network. Nothing to do"
                )
                return 3
            except VoiceDecisionFailed:
                out(
                    "voice decision failed. Speech was transcribed, but the model could not tell "
                    "whether you were addressing OpenSkydive. Check --decider and try again."
                )
                return 3
            except Exception as exc:
                out(f"voice input unavailable: {exc}")
                return 2
            if task_text is None:
                out("no utterance addressed to the agent; nothing to do")
                return 1
            voice_task = brain._voice_task  # type: ignore[attr-defined]
        if not task_text:
            out("nothing to do: pass --text or --voice/--voice-file")
            return 2
        # The database outlives this process. A new request owns its notes,
        # even if a previous command left an unfinished task active.
        request = tasks.add(task_text, activate=True)
        brain.note_task_id = request.id
        out(f"task: {task_text}")
        result = await brain.run(task_text)
    except KeyboardInterrupt:
        killswitch.trigger("Ctrl+C")
        raise
    else:
        # The planner can activate another task or finish this one explicitly.
        if result.status == "done" and (record := tasks.get(request.id)) and record.status != "done":
            tasks.done(request.id)
    finally:
        executor.release_all()
        capturer.stop()
        if monitor:
            monitor.stop()
        if voice_task:
            voice_task.cancel()
        await aclose_all()

    if result.status == "unverified":
        out(
            f"result: unverified after {result.turns} turn(s), {result.commands} command(s); "
            f"model claimed: {result.summary}"
        )
        out(f"  why: {result.error}")
    else:
        out(
            f"result: {result.status} after {result.turns} turn(s), {result.commands} command(s)"
            + (f": {result.summary}" if result.summary else "")
            + (f" [{result.error}]" if result.error else "")
        )
    print(
        "\nPer-action clocks (ms): obs=observation net=transport inf=inference line=writing the line "
        "disp=dispatch app=app response fb=feedback"
    )
    print(timing_table(result.timings))
    cs = capturer.stats
    print(
        f"\ncapture: {cs['grabs']} grabs, {cs['kept']} kept by change gate, last grab {cs['grab_ms']} ms, "
        f"encode {cs['encode_ms']} ms" + (f", errors {cs['errors']} ({capturer.last_error})" if cs["errors"] else "")
    )
    print(f"log: {tele.path}")
    tele.close()
    tasks.close()
    ok = {"done", "asked", "max_turns"} | ({"unverified"} if not live else set())  # dry-run cannot verify
    return 0 if result.status in ok else 1


async def _voice_start(args, cfg: Config, decider, brain, out):
    """Start the voice pipeline; return the first utterance addressed to us
    (possibly a partial, before the user finished speaking)."""
    from ..audio import VoicePipeline, make_stt, mic_chunks, wav_chunks
    from ..audio.stt import missing_key
    from ..audio.voice import TranscriptionFailed, VoiceDecisionFailed
    from ..audio.early import early_enabled

    if split_spec(cfg.stt)[0] == "off":
        # public #1220: refuse before recording anything.
        raise SystemExit(
            f"speech-to-text: your model {cfg.provider} runs on this computer, so voice is not sent to a hosted "
            "service. Pass --stt with a speech model on this computer (parakeet:v3) or the hosted one you want."
        )
    try:
        stt = make_stt(cfg.stt, cfg)
    except ValueError as exc:  # unknown spec, or a local STT URL that is not loopback
        raise SystemExit(f"speech-to-text: {exc}") from None
    if missing_key(stt):
        # Listening without a key turns every utterance into a failure that a
        # live microphone never reports: refuse before recording anything.
        vendor = split_spec(stt.name)[0]
        raise SystemExit(
            f"No key for speech to text {stt.name}, so nothing was recorded. Set "
            f"{KEY_ENV_FOR.get(vendor, 'an API key for ' + vendor)}, pick another --stt, or run openskydive doctor."
        )
    first: asyncio.Future = asyncio.get_running_loop().create_future()

    def on_intent(text: str) -> None:
        out(f"voice intent: {text!r}")
        brain.task_from_partial = True
        if not first.done():
            first.set_result(text)

    def on_final(text: str) -> None:
        out(f"voice final: {text!r}")
        brain.add_utterance(text)

    pipe = VoicePipeline(
        stt,
        decider,
        partial_every_s=cfg.partial_every_s,
        on_intent=on_intent,
        on_final=on_final,
        early=early_enabled(cfg),
    )
    source = wav_chunks(args.voice_file, realtime=True) if args.voice_file else mic_chunks()
    out(f"voice: {'file ' + args.voice_file if args.voice_file else 'microphone'} -> VAD -> {stt.name}")

    async def mic_with_feedback():
        # A microphone has no end of file. Report each kind of final failure
        # once while waiting for the first request, then let the user retry.
        warned_stt = warned_decision = False
        async for chunk in source:
            yield chunk
            if first.done():
                continue
            if not warned_stt and pipe.stt_failures:
                out(f"speech-to-text failed ({pipe.stt_failures[-1]}). Check --stt. Still listening.")
                warned_stt = True
            if not warned_decision and pipe.had_final_decision_failure:
                out(
                    "voice decision failed. OpenSkydive could not tell if you were addressing it. "
                    "Check --decider. Still listening."
                )
                warned_decision = True

    async def run_pipe() -> None:
        try:
            async with aclosing(source):
                await pipe.run(source if args.voice_file else mic_with_feedback())
        except asyncio.CancelledError:
            first.cancel()
            raise
        except Exception as exc:
            if not first.done():
                first.set_exception(exc)
            elif not first.cancelled():
                out(f"voice input stopped: {exc}")
        else:
            if not first.done():
                if pipe.stt_failures:
                    # Speech was heard and could not be transcribed: not the
                    # same as silence (public issue #166).
                    n, reasons = len(pipe.stt_failures), ", ".join(dict.fromkeys(pipe.stt_failures))
                    first.set_exception(
                        TranscriptionFailed(
                            f"{stt.name} could not transcribe {n} utterance{'s' if n > 1 else ''} ({reasons})"
                        )
                    )
                elif pipe.had_final_decision_failure:
                    first.set_exception(VoiceDecisionFailed())
                else:
                    first.set_result(None)

    worker = asyncio.create_task(run_pipe())
    brain._voice_task = worker  # type: ignore[attr-defined]
    try:
        return await first
    except asyncio.CancelledError:
        worker.cancel()
        await asyncio.gather(worker, return_exceptions=True)
        raise


def cmd_run(args) -> int:
    cfg = _config_from_args(args)
    # A blank path is falsy below and would quietly fall back to the mic or --text.
    if args.voice_file is not None and not args.voice_file.strip():
        print("error: --voice-file requires a nonblank WAV path", file=sys.stderr)
        return 2
    if args.voice or args.voice_file:
        from ..audio import local_speech

        if local_speech.is_local(cfg.stt) and (why := local_speech.problem(cfg.stt)):
            print(f"error: {why}", file=sys.stderr)
            return 2
    if args.live:
        if split_spec(cfg.provider)[0] == "fake":
            print(
                f"refusing --live: {cfg.provider} is a scripted model that does not look at the screen, "
                "so it runs in dry-run only. Pick a real model for --live."
            )
            return 2
        if sys.platform == "win32" and args.no_tap:
            print("Windows live input requires the Esc and user-input hooks. Remove --no-tap.")
            return 2
    # Before the live confirmation and before capture starts.
    if not (args.voice or args.voice_file or (args.text or "").strip()):
        print("nothing to do: pass --text or --voice/--voice-file")
        return 2
    if args.live:
        cfg.dry_run = False
        if not args.yes_live:
            print("LIVE mode moves your mouse and types on this computer. Esc twice stops it.")
            from ..safety.terminal import ask_line

            try:
                answer = ask_line("Type 'live' to continue: ")
            except EOFError:
                print("aborted: no terminal to type the confirmation in; use --yes-live to skip it")
                return 2
            except Exception as exc:  # the flush failed: never read keys typed earlier
                print(f"aborted: could not clear the keys typed before the prompt ({exc})")
                return 2
            if answer.strip() != "live":
                print("aborted")
                return 2
    from ..safety.acting import AgentActing

    try:
        return asyncio.run(_run_async(args, cfg))
    except KeyboardInterrupt:
        print("\nstopped (Ctrl+C); held keys released")
        return 130
    except AgentActing as exc:
        print(f"refusing --live: {exc}", file=sys.stderr)
        return 2
