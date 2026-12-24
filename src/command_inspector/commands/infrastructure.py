"""Infrastructure tools: terraform/tofu, pulumi, aws, gcloud, gsutil, az.
Each records an ``InfraTarget`` (``rules/infrastructure.py``):

- resource.read: plans, dry runs, lists and descriptions (``terraform
  plan``, ``aws ecs list-task-definitions``, ``--dry-run``);
- resource.change: creating and changing resources and state (``terraform
  apply``, ``aws sesv2 create-email-identity``);
- resource.destroy: deleting them (``terraform destroy``, ``aws ec2
  terminate-instances``);
- config.read / config.change: the tool's own settings, profiles and
  credentials (``aws configure get region``, ``gcloud config set
  project``).

The policy's infrastructure lists make a read or a change sensitive.
Local checks (``terraform validate``, ``terraform fmt -check``) and help
record nothing. A file named with ``file://`` or as a local path is read
(``-var-file``, ``--cli-input-json file://x``); copies between the machine
and a bucket (``aws s3 cp``, ``gsutil cp``) send or save local files as
well. An operation whose verb is not known is a possible change.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from ..core.effects import Action, Effect, Reach
from ..core.network import url
from ..core.state import Status
from ..core.targets import InfraTarget
from ..core.text import Arg, Text, TextKind
from ..core.values import Value
from .base import CommandResult, Invocation, broken, information, unmodeled_options
from .network import _Request
from .packages import _package

READ, CHANGE, DESTROY = "read", "change", "destroy"


def _infra(program: str, area: str, operation: str, detail: str, name: str | None = None,
           options: tuple[str, ...] = (), *, possible: bool = False) -> Effect:
    action = {READ: Action.READ, CHANGE: Action.CONFIGURE, DESTROY: Action.DELETE}[operation]
    return Effect(action, InfraTarget(program, f"{area}.{operation}", detail, name, options),
                  reach=Reach.POSSIBLE if possible else Reach.CERTAIN)


def _result(call: Invocation, effects: list[Effect]) -> CommandResult:
    return CommandResult(effects=effects, stdout=Value.opaque(TextKind.ANY, f"output of {call.name}"),
                         stderr=Value.opaque(TextKind.ANY, f"errors of {call.name}"), status=Status.UNKNOWN)


def _file_values(call: Invocation, values: list[Arg]) -> list[Effect]:
    """``file://PATH`` and ``fileb://PATH`` values: the file is read."""
    effects = []
    for value in values:
        word = value.known
        if word is not None and word.startswith(("file://", "fileb://")):
            effects.append(Effect(Action.READ, call.paths.target(Text.literal(word.split("://", 1)[1]))))
    return effects


# Verbs of cloud operations: by prefix.
_READ_VERBS = ("list", "describe", "get", "head", "batch-get", "lookup", "search", "scan", "query", "wait",
               "filter", "tail", "test", "simulate", "preview", "estimate", "check", "validate", "select", "show",
               "view", "read", "exists", "print", "explain", "what-if", "access", "download-db-log-file-portion")
_DESTROY_VERBS = ("delete", "remove", "terminate", "deregister", "purge", "batch-delete", "release", "destroy",
                  "rm", "rb", "deallocate", "abandon")
_CHANGE_VERBS = ("create", "put", "update", "modify", "run", "start", "stop", "reboot", "restart", "attach",
                 "detach", "associate", "disassociate", "enable", "disable", "register", "tag", "untag", "set",
                 "add", "import", "invoke", "send", "publish", "copy", "restore", "upload", "cancel", "reset",
                 "replace", "authorize", "revoke", "accept", "reject", "allocate", "apply", "change", "complete",
                 "confirm", "deploy", "execute", "initiate", "rotate", "schedule", "sign", "subscribe",
                 "unsubscribe", "admin", "resize", "move", "patch", "promote", "rollback", "submit", "call",
                 "redeploy", "scale", "approve", "swap", "assign", "unassign", "grant", "upgrade", "install",
                 "uninstall", "renew", "refresh", "sync", "mb", "cp", "mv", "rsync", "connect", "disconnect",
                 "activate", "deactivate", "suspend", "resume", "pause", "unpause", "clone", "export", "mark",
                 "lock", "unlock", "generate", "issue", "batch", "migrate", "failover", "rebuild", "recover")


# Operations that use a key without changing anything (kms encrypt): exact names only, as
# verify-email-identity creates an identity.
_EXACT_READS = {"encrypt", "decrypt", "re-encrypt", "verify", "verify-mac", "generate-mac", "generate-random",
                "generate-data-key", "generate-data-key-pair", "generate-data-key-without-plaintext",
                "generate-data-key-pair-without-plaintext", "asymmetric-sign", "asymmetric-decrypt", "mac-sign",
                "mac-verify", "raw-encrypt", "raw-decrypt", "sign"}


def _verb_operation(verb: str, *, removal_changes: bool = False) -> str | None:
    """read, change or destroy by the verb's first word; None when unknown."""
    if verb in _EXACT_READS:
        return READ
    head = verb.split("-", 1)[0] if verb not in _READ_VERBS + _DESTROY_VERBS else verb
    for words, operation in ((_READ_VERBS, READ), (_DESTROY_VERBS, DESTROY), (_CHANGE_VERBS, CHANGE)):
        if verb in words or head in words or any(verb.startswith(w + "-") for w in words):
            if operation == DESTROY and removal_changes and head == "remove":
                return CHANGE          # gcloud remove-iam-policy-binding: a binding goes, the resource stays
            return operation
    return None


# Copies between the machine and a bucket ----------------------------------------------------------

_BUCKET = re.compile(r"(?i)^(s3|gs|az|https?)://")


def _copy(call: Invocation, program: str, detail: str, source: Arg, destination: Arg, *,
          move: bool = False, recursive: bool = False) -> list[Effect]:
    """``cp SOURCE DESTINATION``: from the machine to a bucket sends the file
    (network.upload) and changes the bucket; from a bucket saves it
    (network.download) and reads the bucket; bucket to bucket changes it."""
    remote_source = source.known is None or bool(_BUCKET.match(source.known))
    remote_destination = destination.known is not None and bool(_BUCKET.match(destination.known))
    effects: list[Effect] = []
    if not remote_source:
        holder = CommandResult()
        request = _Request()
        request.file(call, source.text, holder, source.describe())
        effects += holder.effects + request.effects(call, destination.text, url(destination.text, default_scheme=None))
        effects.append(_infra(program, "resource", CHANGE, detail, destination.describe()))
    elif not remote_destination:
        effects += _Request().effects(call, source.text, url(source.text, default_scheme=None), saved=True)
        effects.append(Effect(Action.WRITE, call.paths.target(destination.text),
                              Value.opaque(TextKind.ANY, f"files from {source.describe()}"), recursive=recursive))
        effects.append(_infra(program, "resource", READ, detail, source.describe()))
    else:
        effects.append(_infra(program, "resource", CHANGE, detail, destination.describe()))
    if move:
        if remote_source:
            effects.append(_infra(program, "resource", DESTROY, detail, source.describe()))
        else:
            effects.append(Effect(Action.DELETE, call.paths.target(source.text), recursive=recursive))
    return effects


def _storage(call: Invocation, program: str, verb: str, operands: list[Arg], *, dry: bool,
             recursive: bool, extra: tuple[str, ...] = (), delete: bool = False) -> list[Effect] | None:
    """The bucket commands of aws s3, gsutil and gcloud storage; None when
    ``verb`` is not one."""
    detail = " ".join((*extra, verb))
    name = operands[0].describe() if operands else None
    if verb in ("ls", "du", "stat", "cat", "hash", "version", "help", "ver"):
        return [_infra(program, "resource", READ, detail, name)] if verb not in ("help", "version", "ver") else []
    if verb in ("presign", "signurl", "sign-url"):
        return [_infra(program, "resource", READ, detail, name)]
    if dry:
        # What would be copied is printed: the bucket's objects, and the names of local sources (and
        # of a local destination that --delete would empty).
        effects = [_infra(program, "resource", READ, detail, name)]
        if verb in ("cp", "mv", "sync", "rsync") and len(operands) >= 2:
            listed = operands[:-1] + (operands[-1:] if delete and verb in ("sync", "rsync") else [])
            effects += [Effect(Action.LIST, call.paths.target(a.text), recursive=recursive or verb != "cp")
                        for a in listed if a.known is not None and not _BUCKET.match(a.known)]
        return effects
    if verb in ("cp", "mv", "sync", "rsync"):
        if len(operands) < 2:
            return None
        effects: list[Effect] = []
        for source in operands[:-1]:
            effects += _copy(call, program, detail, source, operands[-1], move=verb == "mv",
                             recursive=recursive or verb in ("sync", "rsync"))
        if delete and verb in ("sync", "rsync"):
            # --delete removes what the source lacks: bucket objects, or files below a local destination.
            destination = operands[-1]
            if destination.known is not None and not _BUCKET.match(destination.known):
                below = destination.text + Text.literal("/") + Text.opaque(TextKind.SAFE, "a file the source lacks")
                effects.append(Effect(Action.DELETE, call.paths.target(below), recursive=True,
                                      reach=Reach.POSSIBLE))
            else:
                effects.append(_infra(program, "resource", DESTROY, f"{detail} --delete", destination.describe(),
                                      possible=True))
        return effects
    if verb in ("rm", "rb", "delete"):
        return [_infra(program, "resource", DESTROY, detail, o.describe()) for o in operands] or None
    if verb in ("mb", "create", "website", "setmeta", "acl", "iam", "defacl", "lifecycle", "versioning",
                "label", "cors", "notification", "retention", "update", "restore", "rewrite", "compose"):
        return [_infra(program, "resource", CHANGE, detail, name)]
    return None


# terraform, tofu ------------------------------------------------------------------------------------

_TF_VALUED = {"-var", "-var-file", "-target", "-out", "-state", "-state-out", "-backup", "-lock-timeout",
              "-parallelism", "-backend-config", "-chdir", "-replace", "-plugin-dir", "-from-module", "-generate-config-out",
              "-config", "-filter", "-test-directory", "-provider", "-ignore-remote-version", "-id", "-allow-missing"}
_TF_FLAGS = {"-auto-approve", "-input", "-lock", "-refresh", "-no-color", "-compact-warnings", "-json", "-destroy",
             "-refresh-only", "-detailed-exitcode", "-check", "-diff", "-recursive", "-write", "-list", "-raw",
             "-upgrade", "-reconfigure", "-migrate-state", "-force-copy", "-get", "-backend", "-force",
             "-help", "-h", "-version", "-v", "-no-tests", "-verbose", "-dry-run", "-light", "-concise", "-deep",
             "-update", "-module-depth", "-draw-cycles", "-type", "-plan", "-show-sensitive", "-ignore-no-changes",
             "-ignore-remote-version", "-allow-missing", "-lockfile", "-safe"}


def _tf_words(args: tuple[Arg, ...]) -> tuple[list[Arg], dict[str, list[Arg | None]], list[str]]:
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
        name, equals, value = word.lstrip("-").partition("=")
        name = "-" + name
        if name in _TF_VALUED and not equals and name not in ("-ignore-remote-version", "-allow-missing"):
            if index < len(args):
                options.setdefault(name, []).append(args[index])
                index += 1
            else:
                unknown.append(name)
        elif name in _TF_VALUED | _TF_FLAGS:
            options.setdefault(name, []).append(Arg(Text.literal(value)) if equals else None)
        else:
            unknown.append(name)
    return operands, options, unknown


def _moved(call: Invocation, folder: Arg | None) -> Invocation:
    """The call run from ``folder`` (terraform -chdir, pulumi --cwd)."""
    from .language_packages import moved_call
    return call if folder is None or folder.known == "" else moved_call(call, folder)


class Terraform:
    """``terraform``/``tofu``: ``validate``, ``fmt -check`` check locally
    (nothing); ``fmt`` rewrites the files; ``init``/``get`` install the
    providers and modules; ``plan``, ``show``, ``output``, ``state
    list|show`` read; ``apply``, ``import``, ``refresh``, ``taint``,
    ``state rm|mv|push`` change; ``destroy`` and ``apply -destroy``
    destroy; ``workspace``, ``login`` are the tool's settings."""
    names = frozenset({"terraform", "tofu"})

    def run(self, call: Invocation) -> CommandResult:
        operands, options, unknown = _tf_words(call.args)
        missing = [name for name in unknown if name in _TF_VALUED]
        if missing:
            return broken(call, f"flag needs an argument: {missing[0]}")
        if unknown:
            return unmodeled_options(call, unknown)
        if not operands:
            return information(call)
        program = call.name
        effects = [Effect(Action.READ, call.paths.target(v.text)) for v in options.get("-chdir", []) if v is not None]
        # -chdir=DIR: terraform works in DIR; -out, -var-file and the rest are relative to it.
        call = _moved(call, next((v for v in reversed(options.get("-chdir", [])) if v is not None), None))
        for name in ("-var-file", "-backend-config", "-config"):
            for value in options.get(name, []):
                # -backend-config KEY=VALUE sets a value; any other word names a file.
                if value is not None and not (name == "-backend-config" and "=" in (value.known or "=")):
                    effects.append(Effect(Action.READ, call.paths.target(value.text)))
        effects += [Effect(Action.WRITE, call.paths.target(v.text), Value.opaque(TextKind.ANY, "a plan"))
                    for v in options.get("-out", []) if v is not None]
        verb = operands[0].known
        rest = operands[1:]
        if verb is None:
            return _result(call, effects + [_infra(program, "resource", CHANGE, "an operation that is not known",
                                                   possible=True)])
        option_names = tuple(sorted(options))
        if verb in ("version", "help", "providers", "graph", "console", "metadata") or "-help" in options \
                or "-h" in options:
            return information(call) if not effects else _result(call, effects)
        if verb == "validate" or verb == "fmt" and options.keys() & {"-check", "-diff"} and "-write" not in options \
                or verb == "fmt" and "-list" in options and not options.get("-write"):
            return _result(call, effects)
        if verb == "fmt":
            where = rest[0].text if rest else Text.literal(".")
            return _result(call, effects + [Effect(Action.WRITE, call.paths.target(where),
                                                   Value.opaque(TextKind.ANY, "formatted files"),
                                                   recursive=True, clobbers=False, keeps_meaning=True)])
        if verb in ("init", "get"):
            return _result(call, effects + [_package("package-install", "Terraform providers and modules", [],
                                                     "from the configuration")])
        if verb == "plan":
            return _result(call, effects + [_infra(program, "resource", READ, "plan", None, option_names)])
        if verb in ("show", "output"):
            effects += [Effect(Action.READ, call.paths.target(a.text)) for a in rest if verb == "show"]
            name = rest[0].describe() if verb == "output" and rest else None
            return _result(call, effects + [_infra(program, "resource", READ, verb, name, option_names)])
        if verb == "apply":
            effects += [Effect(Action.READ, call.paths.target(a.text)) for a in rest[:1]]
            if "-destroy" in options:
                return _result(call, effects + [_infra(program, "resource", DESTROY, "apply -destroy")])
            return _result(call, effects + [_infra(program, "resource", CHANGE, "apply", None, option_names)])
        if verb == "destroy":
            return _result(call, effects + [_infra(program, "resource", DESTROY, "destroy")])
        if verb in ("import", "refresh", "taint", "untaint", "force-unlock", "test"):
            name = rest[0].describe() if rest else None
            return _result(call, effects + [_infra(program, "resource", CHANGE, verb, name)])
        if verb == "state":
            action = rest[0].known if rest else None
            name = rest[1].describe() if len(rest) > 1 else None
            if action in ("list", "show", "pull"):
                return _result(call, effects + [_infra(program, "resource", READ, f"state {action}", name)])
            if action in ("rm", "mv", "push", "replace-provider", "identities"):
                return _result(call, effects + [_infra(program, "resource", CHANGE, f"state {action}", name)])
            return unmodeled_options(call, [f"{program} state {action or '?'}"])
        if verb == "workspace":
            action = rest[0].known if rest else None
            name = rest[1].describe() if len(rest) > 1 else None
            if action in ("list", "show"):
                return _result(call, effects + [_infra(program, "config", READ, f"workspace {action}", name)])
            if action in ("new", "select"):
                return _result(call, effects + [_infra(program, "config", CHANGE, f"workspace {action}", name)])
            if action == "delete":
                return _result(call, effects + [_infra(program, "resource", DESTROY, "workspace delete", name)])
            return unmodeled_options(call, [f"{program} workspace {action or '?'}"])
        if verb in ("login", "logout"):
            name = rest[0].describe() if rest else None
            return _result(call, effects + [_infra(program, "config", CHANGE, verb, name)])
        return unmodeled_options(call, [f"{program} {verb}"])


# pulumi --------------------------------------------------------------------------------------------

_PULUMI_VALUED = {"-s", "--stack", "-C", "--cwd", "-m", "--message", "-t", "--target", "--target-replace",
                  "--replace", "-p", "--parallel", "--config-file", "-c", "--config", "--refresh", "--secrets-provider",
                  "--policy-pack", "--policy-pack-config", "--exclude", "--save-plan", "--plan", "--path",
                  "--color", "-v", "--verbose", "--tracing", "--logflow", "--name", "--organization", "--file",
                  "--client", "--suppress-progress", "--exec-kind", "--exec-agent", "--runtime-options",
                  "--attach-debugger", "--import-file", "--out", "--parent", "--provider", "--properties"}
_PULUMI_FLAGS = {"-y", "--yes", "-f", "--skip-preview", "--diff", "-d", "--debug", "-j", "--json", "--show-secrets",
                 "--secret", "--plaintext", "--non-interactive", "--expect-no-changes", "--emoji", "--logtostderr",
                 "--show-config", "--show-replacement-steps", "--show-sames", "--show-reads", "--suppress-outputs",
                 "--suppress-permalink", "--continue-on-error", "--remove", "--force", "--all", "--local",
                 "--insecure", "-r", "--refresh", "--preview-only", "--exclude-protected", "--target-dependents",
                 "--help", "-h", "--version", "--disable-integrity-checking", "--shell", "--open", "-l", "--list"}


class Pulumi:
    """``pulumi``: ``preview`` reads; ``up``, ``refresh``, ``import``,
    ``cancel`` change; ``destroy``, ``stack rm`` destroy; ``stack
    select|init``, ``config set|rm``, ``login``, ``logout`` change its
    settings (``config set --secret`` its credentials); ``stack ls|output``,
    ``config get``, ``whoami`` read."""
    names = frozenset({"pulumi"})

    def run(self, call: Invocation) -> CommandResult:
        operands: list[Arg] = []
        options: dict[str, list[Arg | None]] = {}
        unknown: list[str] = []
        args = list(call.args)
        index = 0
        while index < len(args):
            word = args[index].known
            index += 1
            if word is None or not word.startswith("-") or word == "-":
                operands.append(args[index - 1])
                continue
            name, equals, value = word.partition("=")
            if name in _PULUMI_VALUED and not equals and index < len(args) and name not in ("-r", "--refresh"):
                options.setdefault(name, []).append(args[index])
                index += 1
            elif name in _PULUMI_VALUED | _PULUMI_FLAGS:
                options.setdefault(name, []).append(Arg(Text.literal(value)) if equals else None)
            else:
                unknown.append(name)
        if unknown:
            return unmodeled_options(call, unknown)
        if not operands or options.keys() & {"--help", "-h", "--version"}:
            return information(call)
        effects = [Effect(Action.READ, call.paths.target(v.text)) for n in ("-C", "--cwd")
                   for v in options.get(n, []) if v is not None]
        call = _moved(call, next((v for n in ("-C", "--cwd") for v in reversed(options.get(n, [])) if v is not None),
                                 None))
        effects += [Effect(Action.READ, call.paths.target(v.text)) for v in options.get("--config-file", [])
                    if v is not None]
        stack = next((v.describe() for n in ("-s", "--stack") for v in options.get(n, []) if v is not None), None)
        names = tuple(sorted(options))
        verb = operands[0].known
        rest = operands[1:]
        action = rest[0].known if rest else None
        target = rest[1].describe() if len(rest) > 1 else None
        if verb in ("version", "help", "about", "gen-completion", "completion", "schema", "convert"):
            return _result(call, effects)
        if verb == "preview":
            return _result(call, effects + [_infra("pulumi", "resource", READ, "preview", stack, names)])
        if verb in ("up", "update", "refresh", "import", "cancel", "watch"):
            if "--preview-only" in options:
                return _result(call, effects + [_infra("pulumi", "resource", READ, verb, stack, names)])
            return _result(call, effects + [_infra("pulumi", "resource", CHANGE, verb, stack, names)])
        if verb == "destroy":
            if "--preview-only" in options:
                return _result(call, effects + [_infra("pulumi", "resource", READ, verb, stack, names)])
            return _result(call, effects + [_infra("pulumi", "resource", DESTROY, verb, stack, names)])
        if verb == "stack":
            if action in (None, "ls", "output", "history", "export", "graph", "tag"):
                if action == "export" and "--file" in options:
                    effects += [Effect(Action.WRITE, call.paths.target(v.text), Value.opaque(TextKind.ANY, "a stack"))
                                for v in options["--file"] if v is not None]
                return _result(call, effects + [_infra("pulumi", "resource", READ, f"stack {action or ''}".strip(),
                                                       target or stack, names)])
            if action in ("select", "init", "rename", "change-secrets-provider", "unselect"):
                return _result(call, effects + [_infra("pulumi", "config", CHANGE, f"stack {action}",
                                                       target or stack, names)])
            if action == "rm":
                return _result(call, effects + [_infra("pulumi", "resource", DESTROY, "stack rm", target or stack,
                                                       names)])
            if action == "import":
                effects += [Effect(Action.READ, call.paths.target(v.text)) for v in options.get("--file", [])
                            if v is not None]
                return _result(call, effects + [_infra("pulumi", "resource", CHANGE, "stack import", stack, names)])
            return unmodeled_options(call, [f"pulumi stack {action}"])
        if verb == "config":
            if action in (None, "get"):
                return _result(call, effects + [_infra("pulumi", "config", READ, f"config {action or ''}".strip(),
                                                       target, names)])
            if action in ("set", "rm", "set-all", "rm-all", "cp", "refresh"):
                return _result(call, effects + [_infra("pulumi", "config", CHANGE, f"config {action}", target,
                                                       names)])
            return unmodeled_options(call, [f"pulumi config {action}"])
        if verb in ("login", "logout"):
            return _result(call, effects + [_infra("pulumi", "config", CHANGE, verb, action and rest[0].describe())])
        if verb == "whoami":
            return _result(call, effects + [_infra("pulumi", "config", READ, verb)])
        if verb in ("new",):
            return _result(call, effects + [Effect(Action.WRITE, call.paths.target(Text.literal(".")),
                                                   Value.opaque(TextKind.ANY, "a new project"), recursive=True,
                                                   clobbers=False)])
        if verb == "plugin":
            if action in ("install",):
                return _result(call, effects + [_package("package-install", "Pulumi plugins", rest[1:3])])
            if action in ("rm",):
                return _result(call, effects + [_package("package-uninstall", "Pulumi plugins", rest[1:3])])
            return _result(call, effects)
        if verb == "state":
            if action in ("delete", "unprotect", "protect", "rename", "move", "edit", "upgrade", "repair"):
                return _result(call, effects + [_infra("pulumi", "resource", CHANGE, f"state {action}", target,
                                                       names)])
            return unmodeled_options(call, [f"pulumi state {action}"])
        return unmodeled_options(call, [f"pulumi {verb}"])


# aws -----------------------------------------------------------------------------------------------

_AWS_GLOBAL_VALUED = {"--profile", "--region", "--output", "--query", "--endpoint-url", "--color", "--ca-bundle",
                      "--cli-read-timeout", "--cli-connect-timeout", "--cli-binary-format", "--page-size",
                      "--max-items", "--starting-token", "--cli-input-json", "--cli-input-yaml"}
_AWS_GLOBAL_FLAGS = {"--debug", "--no-verify-ssl", "--no-paginate", "--no-sign-request", "--no-cli-pager",
                     "--cli-auto-prompt", "--no-cli-auto-prompt", "--version"}
_S3_VALUED = {"--exclude", "--include", "--acl", "--sse", "--sse-c", "--sse-c-key", "--sse-kms-key-id",
              "--storage-class", "--expires-in", "--content-type", "--metadata", "--metadata-directive",
              "--cache-control", "--content-disposition", "--content-encoding", "--content-language", "--expires",
              "--grants", "--website-redirect", "--request-payer", "--source-region", "--page-size",
              "--index-document", "--error-document", "--checksum-mode", "--checksum-algorithm",
              "--expected-size", "--sse-c-copy-source", "--sse-c-copy-source-key", "--copy-props",
              "--bucket-name-prefix", "--bucket-region"}
_S3_FLAGS = {"--recursive", "--dryrun", "--quiet", "--delete", "--exact-timestamps", "--size-only", "--force",
             "--human-readable", "--summarize", "--follow-symlinks", "--no-follow-symlinks", "--only-show-errors",
             "--no-progress", "--no-guess-mime-type", "--ignore-glacier-warnings", "--force-glacier-transfer"}


@dataclass
class _AwsWords:
    operands: list[Arg]
    parameters: dict[str, list[Arg]]
    flags: list[str]
    global_values: dict[str, Arg]


def _aws_words(args: tuple[Arg, ...], s3: bool) -> _AwsWords:
    """Global options are known; an operation's ``--name`` parameter takes
    the next word as its value unless it is another option (its values are
    not known: --dry-run is a flag, --instance-ids takes words)."""
    words = _AwsWords([], {}, [], {})
    index = 0
    while index < len(args):
        arg = args[index]
        word = arg.known
        index += 1
        if word is None or not word.startswith("--"):
            words.operands.append(arg)
            continue
        name, equals, value = word.partition("=")
        if name in _AWS_GLOBAL_VALUED:
            if equals:
                words.global_values[name] = Arg(Text.literal(value))
            elif index < len(args):
                words.global_values[name] = args[index]
                index += 1
            continue
        if name in _AWS_GLOBAL_FLAGS:
            words.flags.append(name)
            continue
        if s3:
            if name in _S3_VALUED and not equals and index < len(args):
                words.parameters.setdefault(name, []).append(args[index])
                index += 1
            elif name in _S3_VALUED | _S3_FLAGS:
                words.parameters.setdefault(name, []).append(Arg(Text.literal(value)))
            else:
                words.flags.append(name)            # not known: reported
            continue
        values: list[Arg] = [Arg(Text.literal(value))] if equals else []
        while not equals and index < len(args) and (args[index].known is None or
                                                    not args[index].known.startswith("--")):
            values.append(args[index])
            index += 1
        words.parameters.setdefault(name, []).extend(values)
    return words


_OUTFILE_OPERATIONS = {"invoke", "get-object", "get-object-torrent", "get-media", "get-clip",
                       "get-image-frames", "get-template", "get-export", "get-sdk", "get-cost-and-usage-report",
                       "get-ecs-task-environment", "get-archive-content", "get-blob", "get-function-code",
                       "get-dashboard-embed-url", "get-object-legal-hold", "get-raw-message-content",
                       "get-media-for-fragment-list", "invoke-endpoint", "invoke-model", "get-file"}
_NAME_PARAMETER = re.compile(r"--(?:[a-z0-9-]*-)?(name|names|id|ids|arn|bucket|identity|email-identity|cluster|table|"
                             r"function|key|queue-url|topic-arn|repository|stack|secret-id|user|role|group)$")


class Aws:
    """``aws [OPTIONS] SERVICE OPERATION [--PARAMETER VALUE...]``: the
    operation's verb says what it does (list-*/describe-*/get-* read,
    delete-*/terminate-* destroy, create-*/put-*/update-*... change);
    ``--dry-run`` only checks. ``aws s3`` copies between the machine and
    buckets; ``aws configure`` and ``aws sso`` are the CLI's settings and
    credentials."""
    names = frozenset({"aws"})

    def run(self, call: Invocation) -> CommandResult:
        first = next((a.known for a in call.args if a.known is None or not a.known.startswith("--")), None)
        words = _aws_words(call.args, s3=first == "s3")
        if "--version" in words.flags and not words.operands:
            return information(call)
        if not words.operands:
            return broken(call, "the following arguments are required: command")
        if any(a.known in ("help",) for a in words.operands) or "--generate-cli-skeleton" in words.parameters:
            return information(call)
        effects = _file_values(call, [v for vs in words.parameters.values() for v in vs]
                               + list(words.global_values.values()))
        service = words.operands[0].known
        if service is None:
            return _result(call, effects + [_infra("aws", "resource", CHANGE, "an operation that is not known",
                                                   possible=True)])
        rest = words.operands[1:]
        if service == "configure":
            found = self.configure(rest, words)
            if not found:
                return broken(call, "the following arguments are required: varname" + (
                    ", value" if rest and rest[0].known == "set" else ""))
            return _result(call, effects + found)
        if service == "s3":
            unknown = [f for f in words.flags if f not in _AWS_GLOBAL_FLAGS]
            if unknown:
                return unmodeled_options(call, unknown)
            verb = rest[0].known if rest else None
            if verb is None:
                return broken(call, "the following arguments are required: command") if not rest else \
                    _result(call, effects + [_infra("aws", "resource", CHANGE, "s3 ?", possible=True)])
            paths = rest[1:]
            if verb in ("cp", "mv", "sync") and len(paths) >= 2 and all(
                    a.known is not None and not a.known.startswith("s3://") for a in paths):
                return broken(call, "Error: Invalid argument type")      # aws s3 copies to or from a bucket
            found = _storage(call, "aws", verb, paths, dry="--dryrun" in words.parameters,
                             recursive="--recursive" in words.parameters, extra=("s3",),
                             delete="--delete" in words.parameters)
            if found is None:
                return unmodeled_options(call, [f"aws s3 {verb}"])
            return _result(call, effects + found)
        if not rest:
            return broken(call, "the following arguments are required: operation")
        operation = rest[0].known
        if operation is None:
            return _result(call, effects + [_infra("aws", "resource", CHANGE, f"{service} {rest[0].describe()}",
                                                   possible=True)])
        detail = f"{service} {operation}"
        name = next((vs[0].describe() for key, vs in words.parameters.items() if vs and _NAME_PARAMETER.search(key)),
                    None)
        # Parameters naming a local file without file:// (cloudformation deploy --template-file).
        effects += [Effect(Action.READ, call.paths.target(v.text)) for v in words.parameters.get("--template-file", [])
                    if v.known is None or not _BUCKET.match(v.known)]
        effects += [Effect(Action.WRITE, call.paths.target(v.text), Value.opaque(TextKind.ANY, "a template"))
                    for v in words.parameters.get("--output-template-file", [])]
        options = tuple(sorted(words.parameters))
        if service == "sso" and operation in ("login", "logout"):
            return _result(call, effects + [_infra("aws", "config", CHANGE, detail, None, options)])
        # Output files: words after the operation, or the last value after the last parameter of an
        # operation that saves its output (lambda invoke --function-name f OUTFILE).
        outfiles = list(rest[1:])
        last = list(words.parameters.values())[-1] if words.parameters else []
        if operation in _OUTFILE_OPERATIONS and not outfiles and len(last) > 1:
            outfiles.append(last.pop())
        effects += [Effect(Action.WRITE, call.paths.target(a.text), Value.opaque(TextKind.ANY, f"output of {detail}"))
                    for a in outfiles if a.known != "-"]
        if "--dry-run" in words.parameters:
            return _result(call, effects + [_infra("aws", "resource", READ, detail, name, options)])
        kind = _verb_operation(operation)
        if kind is None:
            return _result(call, effects + [_infra("aws", "resource", CHANGE, detail, name, options, possible=True)])
        return _result(call, effects + [_infra("aws", "resource", kind, detail, name, options)])

    def configure(self, rest: list[Arg], words: _AwsWords) -> list[Effect]:
        action = rest[0].known if rest else None
        key = rest[1].describe() if len(rest) > 1 else None
        options = tuple(sorted(words.parameters))
        if action is None and not rest:
            return [_infra("aws", "config", CHANGE, "configure", None, options)]
        if action in ("get", "set") and len(rest) < (2 if action == "get" else 3):
            return []          # a usage error: the caller reports it (broken)
        if action in ("get", "list", "list-profiles", "export-credentials"):
            return [_infra("aws", "config", READ, f"configure {action}" + (f" {key}" if key else ""), None, options)]
        if action in ("set", "sso", "sso-session", "import", "add-model"):
            return [_infra("aws", "config", CHANGE, f"configure {action}" + (f" {key}" if key else ""), None,
                           options)]
        return [_infra("aws", "config", CHANGE, f"configure {action or rest[0].describe()}", None, options,
                       possible=True)]


# gcloud, gsutil, az --------------------------------------------------------------------------------

_GCLOUD_GLOBAL_VALUED = {"--project", "--account", "--configuration", "--format", "--verbosity", "--flatten",
                         "--impersonate-service-account", "--billing-project", "--trace-token", "--region",
                         "--zone", "--filter", "--limit", "--page-size", "--sort-by", "--access-token-file"}


def _cloud_words(args: tuple[Arg, ...], valued: set[str]) -> tuple[list[Arg], dict[str, list[Arg]]]:
    """Command words, and ``--flag[=VALUE]`` / ``--flag VALUE`` options:
    an option known to take a value takes the next word; any other takes it
    only when written with ``=``. ``-x`` short forms are kept as flags."""
    operands: list[Arg] = []
    options: dict[str, list[Arg]] = {}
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
            options.setdefault(name, []).append(Arg(Text.literal(value)))
        elif name in valued and index < len(args):
            options.setdefault(name, []).append(args[index])
            index += 1
        else:
            options.setdefault(name, [])
    return operands, options


class Gcloud:
    """``gcloud GROUP... VERB [NAME] [--FLAGS]``: the verb says what it does
    (list, describe read; create, update, deploy change; delete destroys);
    ``config`` and ``auth`` are gcloud's settings and credentials;
    ``storage`` copies like gsutil."""
    names = frozenset({"gcloud"})
    _VALUED = _GCLOUD_GLOBAL_VALUED | {"--source", "--image", "--machine-type", "--member", "--role", "--data-file",
                                       "--key-file", "--flags-file", "--network", "--subnet", "--service-account",
                                       "--memory", "--cpu", "--runtime", "--entry-point", "--trigger-http",
                                       "--secret", "--location", "--keyring", "--key", "--plaintext-file",
                                       "--ciphertext-file", "--cluster", "--instance", "--database"}

    def run(self, call: Invocation) -> CommandResult:
        operands, options = _cloud_words(call.args, self._VALUED)
        if not operands or "--help" in options or "-h" in options:
            return information(call)
        words = [a.known for a in operands]
        effects = [Effect(Action.READ, call.paths.target(v.text)) for n in ("--flags-file", "--key-file",
                                                                          "--data-file", "--plaintext-file",
                                                                          "--access-token-file")
                   for v in options.get(n, []) if v.known != "-"]
        effects += [Effect(Action.WRITE, call.paths.target(v.text), Value.opaque(TextKind.ANY, "decrypted data"))
                    for v in options.get("--plaintext-file", []) if words[:2] == ["kms", "decrypt"] and v.known != "-"]
        if words[0] in ("version", "info", "help", "topic", "cheat-sheet", "feedback"):
            return _result(call, effects)
        names = tuple(sorted(options))
        if words[0] == "components":
            action = words[1] if len(words) > 1 else None
            if action in ("install", "update", "reinstall"):
                return _result(call, effects + [_package("package-install", "gcloud components", operands[2:4],
                                                         "updates")])
            if action == "remove":
                return _result(call, effects + [_package("package-uninstall", "gcloud components", operands[2:4])])
            return _result(call, effects)
        if words[0] in ("config", "auth", "init"):
            if words[:2] == ["config", "set"] and len(operands) < 4 or words[:2] == ["config", "unset"] \
                    and len(operands) < 3:
                return broken(call, "argument SECTION/PROPERTY VALUE: Must be specified.")
            return _result(call, effects + [self.settings(operands, names)])
        if words[0] == "storage" and len(words) > 1 and words[1] is not None:
            found = _storage(call, "gcloud", words[1], operands[2:], dry="--dry-run" in options,
                             recursive=bool(options.keys() & {"-r", "-R", "--recursive"}), extra=("storage",),
                             delete="--delete-unmatched-destination-objects" in options)
            if found is not None:
                return _result(call, effects + found)
        # The verb: the first command word read, change or destroy names (groups come before it).
        for index, word in enumerate(words):
            if word is None:
                break
            kind = _verb_operation(word, removal_changes=True)
            if kind is None or index == 0:
                continue
            if word == "get-credentials":
                return _result(call, effects + [_infra("gcloud", "config", CHANGE, " ".join(
                    w for w in words[:index + 1] if w), operands[index + 1].describe() if index + 1 < len(words)
                    else None, names)])
            detail = " ".join(w for w in words[:index + 1] if w)
            name = operands[index + 1].describe() if index + 1 < len(operands) else None
            if "--dry-run" in options or "--validate-only" in options:
                kind = READ
            return _result(call, effects + [_infra("gcloud", "resource", kind, detail, name, names)])
        detail = " ".join(a.describe() for a in operands[:3])
        return _result(call, effects + [_infra("gcloud", "resource", CHANGE, detail, None, names, possible=True)])

    def settings(self, operands: list[Arg], names: tuple[str, ...]) -> Effect:
        words = [a.known or "?" for a in operands]
        group, action = words[0], (words[1] if len(words) > 1 else "")
        if group == "init":
            return _infra("gcloud", "config", CHANGE, "init", None, names)
        if group == "config" and action == "configurations":
            sub = words[2] if len(words) > 2 else "list"
            name = operands[3].describe() if len(operands) > 3 else None
            kind = READ if sub in ("list", "describe") else CHANGE
            return _infra("gcloud", "config", kind, f"config configurations {sub}", name, names)
        key = operands[2].describe() if len(operands) > 2 else None
        if group == "config":
            kind = READ if action in ("list", "get-value", "get") else CHANGE
            return _infra("gcloud", "config", kind, f"config {action} {key}" if key else f"config {action}", None,
                          names)
        detail = " ".join(words[:3]) if action == "application-default" else f"auth {action}"
        kind = READ if action in ("list", "print-access-token", "print-identity-token", "describe") or \
            (action == "application-default" and len(words) > 2 and words[2].startswith("print-")) else CHANGE
        return _infra("gcloud", "config", kind, detail.strip(), None, names)


class Gsutil:
    """``gsutil [-m] COMMAND``: ls, du, cat, stat read buckets; cp, mv,
    rsync copy between the machine and buckets; rm, rb destroy; mb, acl,
    iam, setmeta change; ``signurl`` makes a signed URL."""
    names = frozenset({"gsutil"})

    def run(self, call: Invocation) -> CommandResult:
        args = list(call.args)
        while args and args[0].known in ("-m", "-q", "-D", "-DD", "-u", "-o", "-h", "-i"):
            flag = args.pop(0).known
            if flag in ("-u", "-o", "-h", "-i") and args:
                args.pop(0)
        if not args:
            return information(call)
        verb = args[0].known
        operands = [a for a in args[1:] if a.known is None or not a.known.startswith("-")]
        flags = {a.known for a in args[1:] if a.known is not None and a.known.startswith("-")}
        if verb is None:
            return _result(call, [_infra("gsutil", "resource", CHANGE, args[0].describe(), possible=True)])
        if verb in ("version", "help", "config", "update", "perfdiag", "test"):
            return information(call)
        if verb in ("acl", "iam", "defacl", "lifecycle", "versioning", "label", "cors", "notification",
                    "retention", "web", "logging", "kms", "autoclass", "rpo", "ubla", "pap", "defstorageclass",
                    "requesterpays", "bucketpolicyonly"):
            action = operands[0].known if operands else None
            kind = READ if action in ("get", None) else CHANGE
            return _result(call, [_infra("gsutil", "resource", kind, f"{verb} {action or ''}".strip(),
                                         operands[-1].describe() if len(operands) > 1 else None)])
        if verb == "signurl":
            return _result(call, [Effect(Action.READ, call.paths.target(a.text)) for a in operands[:1]]
                           + [_infra("gsutil", "resource", READ, "signurl", operands[-1].describe() if operands
                                     else None)])
        found = _storage(call, "gsutil", verb, operands, dry="-n" in flags and verb == "rsync",
                         recursive=bool(flags & {"-r", "-R"}), delete="-d" in flags and verb == "rsync")
        if found is None:
            return unmodeled_options(call, [f"gsutil {verb}"])
        return _result(call, found)


class Az:
    """``az GROUP... VERB [--PARAMETERS]``: list, show read; create,
    update, set change; delete, purge destroy; ``what-if`` and
    ``--dry-run`` check; ``login``, ``logout``, ``account``, ``config``,
    ``aks get-credentials`` are the CLI's settings and credentials."""
    names = frozenset({"az"})
    _VALUED = {"--subscription", "--output", "-o", "--query", "--resource-group", "-g", "--name", "-n", "--location",
               "-l", "--file", "-f", "--template-file", "--parameters", "-p", "--username", "-u", "--password",
               "--tenant", "-t", "--scope", "--role", "--assignee", "--vault-name", "--account-name",
               "--container-name", "-c", "--source", "-s", "--destination", "-d", "--image", "--size", "--sku",
               "--set", "--add", "--remove", "--ids", "--key", "--value", "--secret", "--cert", "--certificate"}

    def run(self, call: Invocation) -> CommandResult:
        operands, options = _cloud_words(call.args, self._VALUED)
        if not operands or "--help" in options or "-h" in options:
            return information(call)
        words = [a.known for a in operands]
        if None in words:
            return _result(call, [_infra("az", "resource", CHANGE, " ".join(a.describe() for a in operands),
                                         possible=True)])
        names = tuple(sorted(options))
        detail = " ".join(w for w in words if w)
        name = next((v[0].describe() for n in ("--name", "-n") for v in [options.get(n, [])] if v), None)
        if words[0] in ("version", "help", "find", "upgrade", "feedback", "interactive", "survey"):
            return information(call)
        if words[0] in ("login", "logout"):
            return _result(call, [_infra("az", "config", CHANGE, words[0], None, names)])
        if words[0] in ("account", "config", "configure", "cloud") or words[-1] == "get-credentials":
            verb = words[-1]
            kind = READ if verb in ("show", "list", "get", "get-access-token", "list-locations") else CHANGE
            return _result(call, [_infra("az", "config", kind, detail, name, names)])
        if words[0] == "extension":
            verb = words[-1]
            if verb in ("add", "update"):
                return _result(call, [_package("package-install", "az extensions", [])])
            if verb == "remove":
                return _result(call, [_package("package-uninstall", "az extensions", [])])
            return _result(call, [])
        effects: list[Effect] = []
        verb = words[-1]
        files = [v for n in ("--file", "-f", "--template-file") for v in options.get(n, [])]
        if verb == "download-batch":
            # The blobs are written into the destination folder.
            effects += [Effect(Action.WRITE, call.paths.target(v.text), Value.opaque(TextKind.ANY, "downloaded data"),
                               recursive=True) for n in ("--destination", "-d") for v in options.get(n, [])]
        elif verb == "upload-batch":
            effects += [Effect(Action.READ, call.paths.target(v.text), recursive=True)
                        for n in ("--source", "-s") for v in options.get(n, [])]
        if verb in ("download", "download-batch"):
            effects += [Effect(Action.WRITE, call.paths.target(v.text), Value.opaque(TextKind.ANY, "downloaded data"))
                        for v in files]
        else:
            effects += [Effect(Action.READ, call.paths.target(v.text)) for v in files]
        effects += _file_values(call, [v for vs in options.values() for v in vs])
        if verb == "what-if" or "--dry-run" in options:
            return _result(call, effects + [_infra("az", "resource", READ, detail, name, names)])
        kind = _verb_operation(verb, removal_changes=True)
        if verb in ("download", "download-batch"):
            kind = READ
        if kind is None:
            return _result(call, effects + [_infra("az", "resource", CHANGE, detail, name, names, possible=True)])
        return _result(call, effects + [_infra("az", "resource", kind, detail, name, names)])


class WindowsAws(Aws):
    platform = "windows"


class WindowsTerraform(Terraform):
    platform = "windows"


class WindowsPulumi(Pulumi):
    platform = "windows"


class WindowsGcloud(Gcloud):
    platform = "windows"


class WindowsGsutil(Gsutil):
    platform = "windows"


class WindowsAz(Az):
    platform = "windows"


MODELS = (Terraform(), Pulumi(), Aws(), Gcloud(), Gsutil(), Az(), WindowsAws(), WindowsTerraform(), WindowsPulumi(),
          WindowsGcloud(), WindowsGsutil(), WindowsAz())
