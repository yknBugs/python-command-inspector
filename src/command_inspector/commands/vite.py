"""vite: the front-end build tool.

- ``vite [serve|dev] [ROOT]`` and ``vite preview``: a web server, on
  localhost unless ``--host`` (alone: every address) says otherwise; the
  project folder is read.
- ``vite build [ROOT]``: reads the project and writes ``ROOT/dist`` (or
  ``--outDir``, relative to ROOT), which it empties first when it is inside
  ROOT (or with ``--emptyOutDir``).
- ``vite optimize``: writes the dependency cache.

The configuration file (``vite.config.*``, or ``--config FILE``) is
JavaScript that runs, with its plugins; it is read but not followed, as the
linters' configurations are not. The cache (``node_modules/.vite``) is not
modeled.
"""
from __future__ import annotations

from ..core.effects import Action, Effect
from ..core.evidence import FileKind, Stat
from ..core.paths import FsPath
from ..core.network import Endpoint, url
from ..core.state import Status
from ..core.text import Arg, Text, TextKind
from ..core.values import Value
from .base import CommandResult, Invocation, information, unmodeled_options
from .network import _Request

_VALUED = {"-c", "--config", "--base", "-l", "--logLevel", "-f", "--filter", "-m", "--mode", "--port", "--target",
           "--outDir", "--assetsDir", "--assetsInlineLimit", "--sourcemap", "--minify", "--configLoader",
           "--clearScreen", "--cors", "--ssrManifest", "--manifest", "--ssr", "--open", "--emptyOutDir"}
_OPTIONAL = {"--host", "--ssr", "--sourcemap", "--minify", "--manifest", "--ssrManifest", "--open", "--emptyOutDir",
             "--clearScreen", "--cors"}
_FLAGS = {"--strictPort", "--force", "-w", "--watch", "--app", "-d", "--debug", "-h", "--help", "-v", "--version",
          "--no-clearScreen", "--no-emptyOutDir"}
_VERBS = {"serve", "dev", "build", "preview", "optimize"}


class Vite:
    """``vite [COMMAND] [ROOT] [OPTIONS]``."""
    names = frozenset({"vite"})

    def run(self, call: Invocation) -> CommandResult:
        args = list(call.args)
        operands: list[Arg] = []
        options: dict[str, list[Arg | None]] = {}
        unknown: list[str] = []
        index = 0
        while index < len(args):
            arg = args[index]
            word = arg.known
            index += 1
            if word is None or not word.startswith("-") or word == "-":
                operands.append(arg)
                continue
            name, equals, value = word.partition("=")
            if equals:
                if name in _VALUED | _OPTIONAL:
                    options.setdefault(name, []).append(Arg(Text.literal(value)))
                else:
                    unknown.append(name)
            elif name in _OPTIONAL:
                following = args[index].known if index < len(args) else None
                if index < len(args) and (following is None or not following.startswith("-")) and \
                        following not in _VERBS:
                    options.setdefault(name, []).append(args[index])
                    index += 1
                else:
                    options.setdefault(name, []).append(None)
            elif name in _VALUED:
                options.setdefault(name, []).append(args[index] if index < len(args) else None)
                index += 1
            elif name in _FLAGS:
                options.setdefault(name, []).append(None)
            else:
                unknown.append(name)
        if unknown:
            return unmodeled_options(call, unknown)
        if options.keys() & {"-h", "--help", "-v", "--version"}:
            return information(call)
        verb = operands[0].known if operands and operands[0].known in _VERBS else None
        rest = operands[1:] if verb else operands
        root = rest[0].text if rest else Text.literal(".")
        effects: list[Effect] = [Effect(Action.READ, call.paths.target(root), recursive=True)]
        for value in options.get("-c", []) + options.get("--config", []):
            if value is not None:
                effects.append(Effect(Action.READ, call.paths.target(value.text)))
        result = CommandResult(effects=effects, stdout=Value.opaque(TextKind.ANY, f"output of {call.name}"),
                               stderr=Value.opaque(TextKind.ANY, f"errors of {call.name}"), status=Status.UNKNOWN)
        if verb == "build":
            out = [v for v in options.get("--outDir", []) if v is not None]
            relative = out[-1].text if out else Text.literal("dist")
            absolute = out and out[-1].known is not None and out[-1].known.startswith("/")
            folder = relative if absolute else root + Text.literal("/") + relative
            inside = not out or out[-1].known is not None and not absolute and ".." not in out[-1].known.split("/")
            empty = options.get("--emptyOutDir", [])
            emptied = (inside and "--no-emptyOutDir" not in options and
                       not (empty and empty[-1] is not None and empty[-1].known == "false")) or \
                (bool(empty) and (empty[-1] is None or empty[-1].known != "false"))
            target = call.paths.target(folder)
            path = getattr(target, "path", None)
            info = call.fs.stat(path) if isinstance(path, FsPath) else None
            if emptied and not (isinstance(info, Stat) and info.kind is FileKind.MISSING):
                effects.append(Effect(Action.DELETE, target, recursive=True))   # emptied when it is there
            effects.append(Effect(Action.WRITE, call.paths.target(folder), Value.opaque(TextKind.ANY, "built files"),
                                  recursive=True))
            return result
        if verb == "optimize":
            return result
        # serve, dev, preview: a server.
        hosts = options.get("--host", [])
        host = None if not hosts else hosts[-1].text if hosts[-1] is not None else Text.literal("0.0.0.0")
        ports = [v for v in options.get("--port", []) if v is not None]
        port = ports[-1].text if ports else Text.literal("4173" if verb == "preview" else "5173")
        where = (host if host is not None else Text.literal("localhost")) + Text.literal(":") + port
        endpoint = Endpoint("localhost") if host is None else url(host)
        effects.extend(_Request().effects(call, where, endpoint, listening=True))
        return result


class WindowsVite(Vite):
    platform = "windows"


MODELS = (Vite(), WindowsVite())
