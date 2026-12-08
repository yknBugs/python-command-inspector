"""Shared helpers. ``run`` traces a Bash command against an in-memory
filesystem, so tests never depend on the host; an Analyzer a test makes
without evidence gets an empty one (``no_host_filesystem``)."""
from __future__ import annotations

from collections.abc import Mapping

import pytest

from command_inspector import Analyzer, AnalyzerConfig, Effort, Limits, MemoryEvidence, Trace

WORKSPACE = "/work"


def trace(command: str, files: Mapping[str, str | None] | None = None, *, cwd: str = WORKSPACE,
          env: Mapping[str, str] | None = None, effort: Effort = Effort.FULL, limits: Limits | None = None) -> Trace:
    config = AnalyzerConfig(limits=limits or Limits())
    analyzer = Analyzer(config, evidence=MemoryEvidence(dict(files or {})))
    return analyzer.trace(command, cwd, env=dict(env or {"HOME": "/home/user"}), effort=effort,
                          workspace_root=WORKSPACE)


def lines(result: Trace, *actions: str) -> list[str]:
    """Effect descriptions, optionally only for the given action names."""
    return [e.describe() for e in result.effects if not actions or e.action.value in actions]


@pytest.fixture
def run():  # type: ignore[no-untyped-def]
    return trace


# pytest puts the test id in the PYTEST_CURRENT_TEST environment variable, with
# " (teardown)" after it; Windows refuses a variable of 32767 characters or more.
_LONGEST_ID = 32767 - len(" (teardown)") - 1


def pytest_collection_modifyitems(items):  # type: ignore[no-untyped-def]
    """Fail on every platform when a test id is too long for Windows: give
    such a parametrized test short ``ids``."""
    long = [item.nodeid[:120] + "..." for item in items if len(item.nodeid) > _LONGEST_ID]
    if long:
        raise pytest.UsageError("test ids too long for Windows (PYTEST_CURRENT_TEST); give them ids=:\n"
                                + "\n".join(long))


@pytest.fixture(autouse=True)
def no_host_filesystem(monkeypatch):  # type: ignore[no-untyped-def]
    """An Analyzer made without evidence reads the host's files, so a test
    could pass on one machine and fail on another (Windows, CI). Here it gets
    an empty POSIX filesystem instead; a test that wants the host passes
    LocalEvidence() itself."""
    import command_inspector.api as api
    monkeypatch.setattr(api, "LocalEvidence", lambda: MemoryEvidence({}))
