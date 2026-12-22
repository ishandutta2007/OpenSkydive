"""OpenSkydive: open-source, model-agnostic voice-and-screen computer-use agent."""

from __future__ import annotations

from importlib import import_module

__version__ = "0.3.0"

_EXPORTS: dict[str, tuple[str, str]] = {
    "OpenSkydiveBrain": (".brain.loop", "OpenSkydiveBrain"),
    "OpenSkydiveBrainConfig": (".brain.loop", "OpenSkydiveBrainConfig"),
    "OpenSkydiveCatalog": (".catalog.registry", "OpenSkydiveCatalog"),
    "OpenSkydiveConfig": (".core.config", "OpenSkydiveConfig"),
    "OpenSkydiveConfigError": (".core.config", "OpenSkydiveConfigError"),
    "OpenSkydiveHub": (".server", "OpenSkydiveHub"),
    "OpenSkydiveSafetyGate": (".safety.gate", "OpenSkydiveSafetyGate"),
    "OpenSkydiveSession": (".server.session", "OpenSkydiveSession"),
    "OpenSkydiveTaskStore": (".tasks", "OpenSkydiveTaskStore"),
    "OpenSkydiveTelemetry": (".core.telemetry", "OpenSkydiveTelemetry"),
}

__all__ = [
    "OpenSkydiveBrain",
    "OpenSkydiveBrainConfig",
    "OpenSkydiveCatalog",
    "OpenSkydiveConfig",
    "OpenSkydiveConfigError",
    "OpenSkydiveHub",
    "OpenSkydiveSafetyGate",
    "OpenSkydiveSession",
    "OpenSkydiveTaskStore",
    "OpenSkydiveTelemetry",
    "__version__",
]


def __getattr__(name: str):
    target = _EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod_name, attr_name = target
    value = getattr(import_module(mod_name, __name__), attr_name)
    globals()[name] = value
    return value
