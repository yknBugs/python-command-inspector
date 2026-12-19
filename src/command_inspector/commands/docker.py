"""docker (v1 ``misc/docker.py``), docker-compose and podman: no daemon
access, no container state.

Queries (ps, images, inspect, logs, ...) report nothing. Changes (run, exec,
create, start, stop, rm, rmi, build, pull, tag, compose up/down, volume and
network changes, prune, ...) are a CONFIGURE effect on a ``SystemTarget`` of
kind ``container`` (container.change). Pushing (push, stack deploy, build
--push or a registry output) uploads: network.upload. New in v2: ``docker cp``
reads or writes the host side, ``save``/``export -o FILE`` write FILE,
``load -i FILE`` and ``import FILE`` read it, ``login -p PASS`` exposes a
password. What ``exec`` and ``run IMAGE CMD`` run in the container is
analyzed there (``CodeRun.remote``, see commands/remote.py): the container's
filesystem, not the host's. An unknown option or subcommand is
execution.unknown-option.
"""
from __future__ import annotations

from ..core.effects import Action, Effect, Remote
from ..core.paths import PathStyle
from ..core.state import Status
from ..core.targets import CredentialTarget, SystemTarget
from ..core.text import Arg, Text, TextKind
from ..core.values import Value
from .base import CommandResult, Invocation, argv_run, information, unmodeled_options
from .network import _Request
from ..core.network import Endpoint, url

QUERIES = {"ps", "images", "inspect", "logs", "stats", "top", "events", "diff", "wait",
           "version", "info", "history", "port", "search", "help"}
EFFECTS = {"run", "exec", "create", "start", "stop", "restart", "kill", "rm", "rmi", "remove",
           "build", "pull", "push", "tag", "rename", "update", "pause", "unpause",
           "attach", "cp", "commit", "import", "load", "save", "export", "login", "logout"}
GROUPS = {"system", "container", "image", "volume", "network", "builder", "buildx", "compose",
          "context", "config", "secret", "service", "stack", "swarm", "plugin", "manifest", "trust"}
# Constrain effect/query words to real entry points. Sharing a word such as
# `config` across groups must not silently accept an unsupported invocation.
GROUP_COMMANDS = {
    "system": ({"df", "events", "info"}, {"prune"}),
    "container": ({"ls", "inspect", "logs", "stats", "top", "port", "diff", "wait"},
                  {"attach", "commit", "cp", "create", "exec", "export", "kill", "pause", "prune", "rename", "restart", "rm", "run", "start", "stop", "unpause", "update"}),
    "image": ({"ls", "inspect", "history"}, {"build", "import", "load", "prune", "pull", "push", "rm", "save", "tag"}),
    "volume": ({"ls", "inspect"}, {"create", "prune", "rm", "update"}),
    "network": ({"ls", "inspect"}, {"connect", "create", "disconnect", "prune", "rm"}),
    "builder": (set(), {"build", "prune"}),
    "buildx": ({"ls", "inspect", "du", "version"}, {"bake", "build", "create", "prune", "rm", "stop", "use"}),
    "compose": ({"ls", "ps", "config", "images", "logs", "top", "version", "events"},
                {"build", "cp", "create", "down", "exec", "kill", "pause", "pull", "push", "restart", "rm", "run", "start", "stop", "unpause", "up", "watch"}),
    "context": ({"ls", "show", "inspect"}, {"create", "export", "import", "rm", "update", "use"}),
    "config": ({"ls", "inspect"}, {"create", "rm"}),
    "secret": ({"ls", "inspect"}, {"create", "rm"}),
    "service": ({"ls", "inspect", "logs", "ps"}, {"create", "rm", "rollback", "scale", "update"}),
    "stack": ({"ls", "services", "ps"}, {"deploy", "rm"}),
    "swarm": ({"inspect"}, {"init", "join", "leave", "update"}),
    "plugin": ({"ls", "inspect"}, {"create", "disable", "enable", "install", "push", "rm", "set", "upgrade"}),
    "manifest": ({"inspect"}, {"annotate", "create", "push", "rm"}),
    "trust": ({"inspect"}, {"sign", "revoke"}),
}
GLOBAL_VALUES = {"--context", "-c", "--host", "-H", "--config", "--log-level", "-l",
                 "--tlscacert", "--tlscert", "--tlskey"}
GLOBAL_FLAGS = {"--debug", "-D", "--tls", "--tlsverify"}
GROUP_VALUES = {"--file", "-f", "--project-name", "-p", "--project-directory", "--env-file",
                "--profile", "--builder", "--progress", "--parallel"}
GROUP_FLAGS = {"--all-resources", "--compatibility", "--dry-run"}
PAYLOAD_VALUES = {"--name", "--env", "-e", "--env-file", "--volume", "-v", "--mount",
                  "--publish", "-p", "--user", "-u", "--workdir", "-w", "--entrypoint",
                  "--network", "--label", "-l", "--filter", "--until", "--file", "-f",
                  "--tag", "-t", "--build-arg", "--cache-from", "--platform", "--output", "-o"}
def effect_value_options(group, command):
    """Option arity belongs to the subcommand, especially overloaded short flags."""
    values = set(PAYLOAD_VALUES) - {"-f", "-t", "-v", "-p", "-l", "-u", "-e", "-w", "-o"}
    values |= {"--time", "--timeout", "--signal", "--password", "--username", "--context", "--project-name"}
    if command in {"run", "exec", "create"}:
        values |= {"-e", "-u", "-w"}
        if command != "exec":
            values |= {"-v", "-p", "-l"}
    if command in {"build", "bake"}:
        values |= {"-f", "-t", "-o"}
    if command in {"stop", "restart"}:
        values.add("-t")
    if command == "kill":
        values.add("-s")
    if command == "login":
        values |= {"-u", "-p"}
    if command in {"save", "export", "config"}:
        values.add("-o")
    if command == "load":
        values |= {"-i", "--input"}
    if command == "prune":
        values.add("--filter")
    return values


def query_spec(group, command):
    """Bounded option sets; future options keep explicit coverage."""
    flags, values = set(), set()
    if command in {"ps", "ls", "images"}:
        flags = {"--all", "--quiet", "--no-trunc"}
        values = {"--filter", "-f", "--format"}
        if command == "images" or group == "image":
            flags.add("--digests")
        if command == "ps" or group == "container":
            flags.add("--size")
            values |= {"--last", "-n"}
    elif command == "inspect":
        flags = {"--size"}
        values = {"--format", "-f", "--type"}
    elif command == "logs":
        flags = {"--details", "--follow", "--timestamps", "--no-log-prefix", "--no-color"}
        values = {"--tail", "--since", "--until"}
    elif command == "stats":
        flags = {"--all", "--no-stream", "--no-trunc"}
        values = {"--format"}
    elif command == "events":
        values = {"--filter", "-f", "--format", "--since", "--until"}
    elif command in {"version", "info", "du"}:
        values = {"--format"}
    elif command == "history":
        flags = {"--human", "--no-trunc", "--quiet"}
        values = {"--format"}
    elif command == "search":
        flags = {"--no-trunc"}
        values = {"--filter", "-f", "--format", "--limit"}
    elif command == "df":
        flags = {"--verbose"}
        values = {"--format"}
    if group == "compose" and command == "config":
        flags |= {"--services", "--volumes", "--networks", "--profiles", "--images", "--quiet", "--no-interpolate", "--no-normalize", "--no-consistency", "--resolve-image-digests", "--environment", "--variables"}
        values |= {"--format", "--hash"}
    shorts = {"ps": "aqsl", "ls": "aq", "images": "aq", "logs": "ft", "stats": "a", "history": "Hq", "df": "v", "config": "q"}.get(command, "")
    return set("-" + c for c in shorts) | flags, values




def _result(call: Invocation, effects: list[Effect]) -> CommandResult:
    return CommandResult(effects=effects, stdout=Value.opaque(TextKind.ANY, f"output of {call.name}"),
                         stderr=Value.opaque(TextKind.ANY, f"errors of {call.name}"), status=Status.UNKNOWN)


def _host_path(word: str | None, windows: bool) -> bool:
    """A docker cp operand on the host: not CONTAINER:PATH."""
    if word is None:
        return True
    if windows and len(word) >= 2 and word[1] == ":" and word[0].isalpha():
        return True                                  # C:\x on Windows
    return ":" not in word.split("/")[0]


class Docker:
    """docker, docker-compose, podman."""
    names = frozenset({"docker", "docker-compose", "podman"})

    def run(self, call: Invocation) -> CommandResult:
        args = list(call.args)
        words = [a.known for a in args]
        i = 0
        unknown: list[str] = []

        def skip(values: set[str], flags: set[str]) -> bool | None:
            """Leading options; False for help, None for an unknown option."""
            nonlocal i
            while i < len(words) and words[i] and words[i].startswith("-"):
                word = words[i]
                key, sep, _ = word.partition("=")
                if key in ("--help", "-h", "--version", "-v"):
                    return False
                if key in values:
                    i += 1 if sep else 2
                elif len(word) > 2 and word[:2] in values and not word.startswith("--"):
                    i += 1
                elif key in flags:
                    if key == "--dry-run" and (not sep or word.split("=", 1)[1].casefold() != "false"):
                        return False
                    i += 1
                else:
                    unknown.append(key)
                    return None
            return True

        name = call.name.casefold().removesuffix(".exe")
        if name == "docker-compose":
            words.insert(0, "compose")
            args.insert(0, Arg(Text.literal("compose")))
        state = skip(GLOBAL_VALUES, GLOBAL_FLAGS)
        if state is None:
            return unmodeled_options(call, unknown)
        if state is False:
            return information(call)
        if i < len(words) and words[i] is None:
            return unmodeled_options(call, [f"{call.name} {args[i].describe()}"])
        command = words[i] if i < len(words) else None
        i += 1
        group = command if command in GROUPS else None
        if group:
            state = skip(GROUP_VALUES, GROUP_FLAGS)
            if state is None:
                return unmodeled_options(call, unknown)
            if state is False:
                return _result(call, [])
            command = words[i] if i < len(words) else None
            i += 1
        if command is None:
            return information(call)
        effect_values = effect_value_options(group, command)
        own_tail = []
        j = i
        while j < len(words) and words[j] and words[j].startswith("-"):
            own_tail.append(words[j])
            if words[j] in ("--help", "-h"):
                return information(call)
            j += 2 if words[j] in effect_values else 1
        if command not in ("run", "exec") and any(w in ("--help", "-h") for w in words[i:]):
            return information(call)
        option_tail = own_tail if command in ("run", "exec") else words[i:]
        if group == "compose" and any(w in ("--dry-run", "--dry-run=true") for w in option_tail):
            return _result(call, [])
        queries, effects = GROUP_COMMANDS[group] if group else (QUERIES, EFFECTS)
        writes_config = group == "compose" and command == "config" and any(
            w and (w in ("--output", "-o") or w.startswith("--output=")) for w in option_tail)
        if command in queries and not writes_config:
            flags, values = query_spec(group, command)
            index = i
            while index < len(words):
                word = words[index]
                if word is None or not word.startswith("-"):
                    index += 1
                    continue
                key = word.split("=", 1)[0]
                if key in values:
                    index += 1 if "=" in word else 2
                    continue
                if key in flags or (not key.startswith("--") and all(f"-{c}" in flags for c in key[1:])):
                    index += 1
                    continue
                unknown.append(key)
                index += 1
            if unknown:
                return unmodeled_options(call, unknown)
            return _result(call, [])
        if command not in effects and not writes_config:
            return unmodeled_options(call, [" ".join(w for w in (call.name, group, command) if w)])
        output_values = [w.split("=", 1)[1] for w in option_tail if w and w.startswith("--output=")]
        output_values.extend(option_tail[k + 1] for k, w in enumerate(option_tail[:-1]) if w in ("--output", "-o"))
        publishing = command in ("push", "deploy") or command in ("build", "bake") and (
            any(w in ("--push", "--push=true") for w in option_tail)
            or any(v and ("type=registry" in v or "push=true" in v) for v in output_values))
        operands: list[Arg] = []
        bound: dict[str, Arg] = {}
        cursor, ended = i, False
        while cursor < len(args):
            word = words[cursor]
            if not ended and word == "--":
                ended = True
                cursor += 1
                continue
            if not ended and word and word.startswith("-"):
                key, sep, value = word.partition("=")
                if sep:
                    bound[key] = Arg(Text.literal(value))
                    cursor += 1
                elif key in effect_values and cursor + 1 < len(args):
                    bound[key] = args[cursor + 1]
                    cursor += 2
                else:
                    cursor += 1
                continue
            operands.append(args[cursor])
            if command in ("run", "exec"):
                break
            cursor += 1
        what = " ".join(w for w in (group, command) if w)
        detail = Text.literal(" ".join([what] + [o.describe() for o in operands[:3]]))
        result: list[Effect] = []
        if publishing:
            # What goes out is an image, to the registry its name names: the tags of a build
            # (its operand is the build context), the operand of push.
            compose = group == "compose" or call.name in ("docker-compose", "podman-compose")
            if command == "push" and compose:
                images = []                   # compose push SERVICE...: the images the compose file names
            elif command == "push":
                images = operands[:1]
            elif command == "build":
                images = _tags(args[i:])
            else:
                images = []
            if command == "deploy":
                request = _Request()
                request.sent.append(f"the stack {operands[-1].describe()}" if operands else "a stack")
                result.extend(request.effects(call, Text.literal("the swarm"), Endpoint(None, "docker")))
            elif compose and command in ("push", "build"):
                request = _Request()
                services = ", ".join(o.describe() for o in operands) if operands else "every service"
                request.sent.append(f"the images of {services} (compose file)")
                result.extend(request.effects(call, Text.literal("a registry"), Endpoint(None, "https")))
            elif not images and command == "push":
                pass                                  # docker push with no image fails: nothing is sent
            elif not images:
                request = _Request()
                request.sent.append("the images of the bake file" if command == "bake" else "an untagged image")
                result.extend(request.effects(call, Text.literal("a registry"), Endpoint(None, "https")))
            for image in images:
                request = _Request()
                request.sent.append(f"the image {image.describe()}")
                registry = _registry(image.known)
                host = registry.rsplit(":", 1)[0] if registry is not None and not registry.endswith("]") else registry
                result.extend(request.effects(call, Text.literal(registry or "a registry"),
                                              Endpoint(host, "https", None, False, None, image.known)))
        else:
            result.append(Effect(Action.CONFIGURE, SystemTarget("containers", detail, "container")))
        if command == "cp" and len(operands) == 2:
            source, destination = operands
            windows = call.paths.style is PathStyle.WINDOWS
            if _host_path(source.known, windows) and not _host_path(destination.known, windows):
                result.append(Effect(Action.READ, call.paths.target(source.text), recursive=True))
            elif _host_path(destination.known, windows) and not _host_path(source.known, windows):
                result.append(Effect(Action.WRITE, call.paths.target(destination.text),
                                     Value.opaque(TextKind.ANY, "files from a container"), recursive=None))
        if command in ("save", "export") or writes_config:
            output = bound.get("-o") or bound.get("--output")
            if output is not None:
                result.append(Effect(Action.WRITE, call.paths.target(output.text),
                                     Value.opaque(TextKind.ANY, "an image archive")))
        if command == "load":
            source = bound.get("-i") or bound.get("--input")
            if source is not None:
                result.append(Effect(Action.READ, call.paths.target(source.text)))
        if command == "import" and operands and operands[0].known not in ("-",) and \
                not (operands[0].known or "").startswith(("http://", "https://")):
            result.append(Effect(Action.READ, call.paths.target(operands[0].text)))
        if command == "login" and ("-p" in bound or "--password" in bound):
            result.append(Effect(Action.AUTHENTICATE, CredentialTarget(call.name, "argument", True)))
        done = _result(call, result)
        if command in ("run", "exec") and operands:
            # What runs in the container: another machine (remote: true), as an argument vector.
            inner = list(args[cursor + 1:])
            entrypoint = bound.get("--entrypoint")
            if entrypoint is not None and command == "run":
                inner.insert(0, entrypoint)
            if inner:
                env = []
                for name in ("-e", "--env"):
                    value = bound.get(name)
                    if value is not None and value.known is not None and "=" in value.known:
                        key, _, text = value.known.partition("=")
                        env.append((key, Value.literal(text)))
                workdir = bound.get("-w") or bound.get("--workdir")
                done.then = argv_run(tuple(inner), env=tuple(env), remote=Remote("container", operands[0].describe()),
                                     directory=workdir.text if workdir is not None else None)
        return done


class WindowsDocker(Docker):
    platform = "windows"


def _tags(args) -> list[Arg]:  # type: ignore[no-untyped-def]
    """The image names of ``docker build -t NAME --tag NAME -t=NAME``."""
    tags: list[Arg] = []
    for index, arg in enumerate(args):
        word = arg.known
        if word in ("-t", "--tag") and index + 1 < len(args):
            tags.append(args[index + 1])
        elif word is not None and word.startswith(("-t=", "--tag=")):
            tags.append(Arg(Text.literal(word.split("=", 1)[1])))
    return tags


def _registry(image: str | None) -> str | None:
    """The registry an image name goes to: its first component when that is
    a host (a dot, a port or localhost: ``ghcr.io/a/b``), else Docker Hub."""
    if image is None:
        return None
    first, slash, _ = image.partition("/")
    if slash and ("." in first or ":" in first or first == "localhost"):
        return first.casefold()
    return "docker.io"
