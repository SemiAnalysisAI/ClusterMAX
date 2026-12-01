"""Load plugins from the `cmax.plugins` entry-point group.

A plugin is any object, usually a module. Every hook is optional:

- `add_commands(parser, sub)` adds top-level options and subcommands. A
  subcommand sets `plugin_main=fn`, and `fn(args, passthrough, parser)`
  returns the exit code.
- `add_audit_options(audit)` adds options to `cmax audit`.
- `add_security_options(security)` adds options to `cmax audit security`.
- `audit_hook(args, parser)` returns None or an object for this audit run with
  optional `show` (lines printed after the check list), `plan` (text appended
  to the YAML plan) and `run(target, audit)`, which calls `audit()` to run the
  audit and returns the exit code.
- `host_role_exempt` names commands that start no work on a target.
- `banner_commands` names top-level commands that show the startup banner.
"""

from __future__ import annotations

import argparse
import functools
from importlib.metadata import entry_points

GROUP = "cmax.plugins"


@functools.cache
def load() -> tuple[object, ...]:
    return tuple(ep.load() for ep in sorted(entry_points(group=GROUP), key=lambda ep: ep.name))


def call(hook: str, *args: object) -> None:
    for plugin in load():
        if fn := getattr(plugin, hook, None):
            fn(*args)


def audit_hooks(args: argparse.Namespace, parser: argparse.ArgumentParser) -> list[object]:
    hooks = (getattr(plugin, "audit_hook", None) for plugin in load())
    return [hook for fn in hooks if fn and (hook := fn(args, parser)) is not None]


def names(attr: str) -> frozenset[str]:
    return frozenset().union(*(getattr(plugin, attr, ()) for plugin in load()))
