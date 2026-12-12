"""network.request, network.download, network.upload and credentials.send.

A destination the policy whitelists (``network.whitelisted``: loopback by
default) is not the network: none of these rules fire for it. A command
that saves what it receives is a download, one that sends local data not
written in the command is an upload; one that does neither is a request.
credentials.send fires besides them when a secret goes with the request;
the finding names how, never the secret.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable

from ..core.effects import Action, Effect
from ..core.targets import NetworkTarget
from .execution import _Found
from .privilege import REDACTED
from .report import Finding


def network_findings(effects: Iterable[Effect], enabled: Callable[[str], bool]) -> list[Finding]:
    found = _Found(enabled)
    effects = tuple(effects)
    for effect in effects:
        target = effect.target
        if effect.action not in (Action.SEND, Action.RECEIVE) or not isinstance(target, NetworkTarget):
            continue
        if target.whitelisted:
            continue
        command = effect.command or target.program
        where = target.describe()
        if not target.counted:
            # A contact another rule reports (git push): only a secret sent is ours.
            if target.credentials:
                found.add("credentials.send", effect, command, f"Sends a secret to {where}",
                          f"{target.program} sends {', '.join(target.credentials)} to {where}: whoever receives it, "
                          "or reads the traffic, can use it.",
                          {"program": target.program, "values": [where], "host": target.host,
                           "via": list(target.credentials), "secret": REDACTED})
            continue
        base = {"program": target.program, "values": [where], "host": target.host,
                "listening": target.listening}
        if target.credentials:
            found.add("credentials.send", effect, command, f"Sends a secret to {where}",
                      f"{target.program} sends {', '.join(target.credentials)} to {where}: whoever receives it, "
                      "or reads the traffic, can use it.",
                      {**base, "via": list(target.credentials), "secret": REDACTED})
        if target.saved:
            found.add("network.download", effect, command, f"Downloads from {where}",
                      f"{target.program} saves or runs what {where} sends: its content is not known.", base)
        if target.sent:
            found.add("network.upload", effect, command, f"Sends local data to {where}",
                      f"{target.program} sends {', '.join(target.sent)} to {where}.", {**base, "sent": list(target.sent)})
        if not target.saved and not target.sent:
            title = f"Listens on {where}" if target.listening else f"Makes a network request to {where}"
            found.add("network.request", effect, command, title,
                      f"{target.program} {'accepts connections on' if target.listening else 'connects to'} {where}.",
                      base)
    return found.findings()
