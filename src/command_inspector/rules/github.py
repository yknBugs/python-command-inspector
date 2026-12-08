"""github.*: what the GitHub CLI (``gh``) does, from ``GitHubTarget``
effects the model records (``commands/github.py``)."""
from __future__ import annotations

from collections.abc import Callable, Iterable

from ..core.effects import Effect
from ..core.targets import GitHubTarget
from .execution import _Found
from .report import Finding

_TITLES = {
    "remote.read": "Reads from GitHub: gh {detail}",
    "remote.change": "Changes something on GitHub: gh {detail}",
    "remote.destructive": "Deletes or overwrites on GitHub: gh {detail}",
    "config.read": "Reads a gh setting: gh {detail}",
    "config.change": "Changes a gh setting: gh {detail}",
    "config.sensitive-read": "Reads gh credentials: gh {detail}",
    "config.sensitive-change": "Changes gh credentials or a setting that runs programs: gh {detail}",
}
_DETAILS = {
    "remote.read": "It only reads from GitHub.",
    "remote.change": "It changes the state of a repository, an issue, a pull request or a run on GitHub, "
                     "visible to others.",
    "remote.destructive": "What it deletes or overwrites on GitHub may not be recoverable.",
    "config.read": "It reads gh's own settings.",
    "config.change": "It changes how gh works from now on.",
    "config.sensitive-read": "It shows a token or other credential gh keeps.",
    "config.sensitive-change": "It changes the credentials or keys gh or the account uses, a secret, or a "
                               "setting that runs programs.",
}


def github_findings(effects: Iterable[Effect], enabled: Callable[[str], bool]) -> list[Finding]:
    found = _Found(enabled)
    for effect in effects:
        target = effect.target
        if not isinstance(target, GitHubTarget):
            continue
        repository = target.repository.describe() if target.repository is not None else None
        data = {"program": target.program, "values": [target.detail], "detail": target.detail,
                "repository": repository}
        found.add("github." + target.kind, effect, effect.command or target.program,
                  _TITLES[target.kind].format(detail=target.detail), _DETAILS[target.kind], data)
    return found.findings()
