"""OpenSkydive CLI: `openskydive run | doctor | replay | bench | serve | mcp | update`."""

from __future__ import annotations

import sys
import types

from ..core.config import Config, OpenSkydiveConfig, load_config
from . import doctor, format as fmt, helpers, parser, replay, run, serve
from .doctor import (
    _MIC_QUERY_TIMEOUT_S,
    CLI_TRY,
    _host_app,
    _local_servers,
    _local_up,
    _perm_checks,
    _perm_checks_windows,
    _ping_specs,
    _port_open,
    agent_accounts_check,
    all_good_line,
    app_selection,
    chatgpt_plan_check,
    cmd_doctor,
    doctor_fixes,
    doctor_notes,
    pointer_check,
    selected_key_report,
    voice_check,
)
from .format import print_report, report_lines, report_width
from .helpers import DEFAULT_PING_MODELS, _config_from_args, _key_vendor, _vendor_has_key
from .parser import build_parser, main
from .replay import cmd_bench, cmd_models, cmd_replay
from .run import _run_async, _voice_start, cmd_run, watch_user_input
from .serve import _running_apps, cmd_mcp, cmd_notes, cmd_serve, cmd_speech_model, exit_with_app, serve_notes

_SUBMODULES = (doctor, run, helpers, serve, replay, fmt, parser)


class _OpenSkydiveCLIModule(types.ModuleType):
    """Keep `openskydive.cli.<attr>` patching compatible with split submodules."""

    def __setattr__(self, name: str, value: object) -> None:
        super().__setattr__(name, value)
        for mod in _SUBMODULES:
            if hasattr(mod, name):
                setattr(mod, name, value)


sys.modules[__name__].__class__ = _OpenSkydiveCLIModule

__all__ = [
    "CLI_TRY",
    "Config",
    "DEFAULT_PING_MODELS",
    "OpenSkydiveConfig",
    "_MIC_QUERY_TIMEOUT_S",
    "_config_from_args",
    "_host_app",
    "_key_vendor",
    "_local_servers",
    "_local_up",
    "_perm_checks",
    "_perm_checks_windows",
    "_ping_specs",
    "_port_open",
    "_run_async",
    "_running_apps",
    "_vendor_has_key",
    "_voice_start",
    "agent_accounts_check",
    "all_good_line",
    "app_selection",
    "build_parser",
    "chatgpt_plan_check",
    "cmd_bench",
    "cmd_doctor",
    "cmd_mcp",
    "cmd_models",
    "cmd_notes",
    "cmd_replay",
    "cmd_run",
    "cmd_serve",
    "cmd_speech_model",
    "doctor_fixes",
    "doctor_notes",
    "exit_with_app",
    "load_config",
    "main",
    "pointer_check",
    "print_report",
    "report_lines",
    "report_width",
    "selected_key_report",
    "serve_notes",
    "sys",
    "voice_check",
    "watch_user_input",
]
