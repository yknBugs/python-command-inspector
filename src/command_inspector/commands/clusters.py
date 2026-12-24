"""Cluster tools: kubectl, helm and Slurm (srun, sbatch, salloc, squeue,
scancel, scontrol, sacctmgr, ...). They record ``InfraTarget`` effects, as
the cloud tools of :mod:`.infrastructure` do:

- resource.read: listing and describing (``kubectl get``, ``helm status``,
  ``squeue``), dry runs (``--dry-run``), rendering (``helm template``);
- resource.change: creating and changing (``kubectl apply``, ``helm
  install``, ``sbatch``, ``srun``, ``scontrol hold``);
- resource.destroy: deleting (``kubectl delete``, ``helm uninstall``,
  ``scancel``);
- config.read / config.change: the tool's own settings (``kubectl config
  use-context``, ``helm repo add``).

The policy's infrastructure lists make some sensitive (secrets, RBAC,
Slurm accounts). Files named are read (``-f``, ``--values``, a chart
folder); a URL is a download. Code that runs: ``kubectl exec POD -- CMD``
in the container (remote), ``kubectl run ... -- CMD`` in a new one; Slurm
runs a job's command or script on cluster nodes, which share the
filesystem: it is analyzed here, as a run of this machine.
"""
from __future__ import annotations

import dataclasses
import re

from ..core.effects import Action, Effect, Remote
from ..core.network import url
from ..core.targets import CredentialTarget
from ..core.text import Arg, Text, TextKind
from ..core.values import Value
from ..core.state import Status
from .base import CodeRun, CommandResult, Invocation, argv_run, broken, information, unmodeled_options
from .cat import read_target
from .infrastructure import CHANGE, DESTROY, READ, _infra, _result
from .network import _Request
from .packages import _package

_URL = re.compile(r"(?i)^(https?|oci)://")


def _words(args: tuple[Arg, ...] | list[Arg], valued: set[str], flags: set[str], optional: set[str] = frozenset(),
           *, stop_at_operand: bool = False) -> tuple[list[Arg], dict[str, list[Arg | None]], list[str], list[Arg]]:
    """(operands, options, unknown options, words after ``--``)."""
    operands: list[Arg] = []
    options: dict[str, list[Arg | None]] = {}
    unknown: list[str] = []
    rest: list[Arg] = []
    items = list(args)
    index = 0
    while index < len(items):
        arg = items[index]
        word = arg.known
        index += 1
        if word == "--":
            rest = items[index:]
            break
        if word is None or not word.startswith("-") or word == "-":
            operands.append(arg)
            if stop_at_operand:
                rest = items[index:]
                break
            continue
        name, equals, value = word.partition("=")
        if not name.startswith("--") and len(name) > 2 and name[:2] in valued:
            name, equals, value = name[:2], "=", word[2:]      # -nprod, -ojson
        if name in optional:
            options.setdefault(name, []).append(Arg(Text.literal(value)) if equals else None)
        elif name in valued:
            if equals:
                options.setdefault(name, []).append(Arg(Text.literal(value)))
            elif index < len(items):
                options.setdefault(name, []).append(items[index])
                index += 1
            else:
                unknown.append(name)
        elif name in flags:
            options.setdefault(name, []).append(Arg(Text.literal(value)) if equals else None)
        elif not name.startswith("--") and len(name) > 2 and all("-" + c in flags for c in name[1:]):
            for c in name[1:]:
                options.setdefault("-" + c, []).append(None)    # -it
        else:
            unknown.append(name)
    return operands, options, unknown, rest


def _values(options: dict[str, list[Arg | None]], *names: str) -> list[Arg]:
    return [v for n in names for v in options.get(n, []) if v is not None]


def _first(options: dict[str, list[Arg | None]], *names: str) -> str | None:
    values = _values(options, *names)
    return values[-1].describe() if values else None


def _sources(call: Invocation, values: list[Arg], *, recursive: bool = False) -> list[Effect]:
    """Files, folders and URLs a tool reads (``-f``): a URL is a download."""
    effects: list[Effect] = []
    for value in values:
        if value.known == "-":
            _ = call.stdin
            continue
        if value.known is not None and _URL.match(value.known):
            effects += _Request().effects(call, value.text, url(value.text))
            continue
        effects.append(Effect(Action.READ, call.paths.target(value.text), recursive=recursive or None))
    return effects


def _secret(call: Invocation, program: str) -> Effect:
    return Effect(Action.AUTHENTICATE, CredentialTarget(program, "argument", True))


# kubectl ----------------------------------------------------------------------------------------

_KUBE_VALUED = set("""
-n --namespace --context --cluster --user --kubeconfig -s --server --token --as --as-group --as-uid
--certificate-authority --client-certificate --client-key --request-timeout --tls-server-name --cache-dir -v --v
--vmodule --profile --profile-output -o --output -l --selector --field-selector -f --filename -k --kustomize -c
--container --grace-period --timeout --replicas --image --port --type --target-port --name --sort-by --template
--tail --since --since-time --limit-bytes --max-log-requests --chunk-size --field-manager -p --patch --patch-file
--subresource --raw --for --env -e --from-literal --from-file --from-env-file --docker-server --docker-username
--docker-password --docker-email --key --cert --min --max --cpu-percent --restart --labels -L --label-columns
--override-type --overrides --pod-running-timeout --address --api-version --api-group --to-revision --revision
--resource-version --copy-to --duration --audience --bound-object-kind --bound-object-name --serviceaccount
--clusterrole --role --group --verb --resource --resource-name --non-resource-url --from --prune-allowlist
--username --password --set-raw-bytes --current-replicas --external-ip --load-balancer-ip --protocol
--session-affinity --cluster-ip --generator --hostport --requests --limits --schedule --target --custom-image
--node-name --set --containers --cascade --wait --validate --dry-run --password --container-name
--attach-to --image-pull-policy --interval
""".split())
_KUBE_FLAGS = set("""
-A --all-namespaces -R --recursive -i --stdin -t --tty -q --quiet --force --all --show-labels -w --watch
--watch-only --no-headers --insecure-skip-tls-verify --record --overwrite --local --server-side --force-conflicts
--prune --allow-missing-template-keys --show-managed-fields --ignore-not-found --rm --leave-stdin-open
--timestamps --prefix --ignore-errors --delete-emptydir-data --delete-local-data --ignore-daemonsets
--disable-eviction --show-kind --minify --flatten --embed-certs --current --client --short --use-protocol-buffers
--sum --previous --follow --keep-annotations --output-watch-events --privileged --interactive --raw-output
--all-containers --skip-headers --reverse --show-events --save-config --edit --windows-line-endings
--no-preserve --retries --expose --sort --help -h --list --namespaced --show-hidden --export --include-uninitialized
--no-headers --insecure --keep-going --ignore-unknown-cops --until-ready --all-namespace
""".split())
_KUBE_OPTIONAL = {"--dry-run", "--validate", "--wait", "--cascade"}

# Verbs: what they do to the cluster.
_KUBE_READ = {"get", "describe", "logs", "log", "top", "explain", "api-resources", "api-versions", "cluster-info",
              "version", "diff", "events", "wait", "kustomize", "completion", "options", "help", "proxy",
              "port-forward", "alpha", "plugin"}
_KUBE_CHANGE = {"apply", "create", "replace", "patch", "edit", "scale", "autoscale", "label", "annotate", "set",
                "expose", "run", "cordon", "uncordon", "drain", "taint", "attach", "debug", "exec", "cp"}


class Kubectl:
    """``kubectl VERB [TYPE] [NAME...]``: get/describe/logs read, apply/
    create/patch/scale/... change, delete destroys; ``config`` is its
    settings; ``exec POD -- CMD`` runs CMD in the pod's container."""
    names = frozenset({"kubectl", "oc"})

    def run(self, call: Invocation) -> CommandResult:
        args = list(call.args)
        verb_index = next((i for i, a in enumerate(args) if a.known is None or not a.known.startswith("-")), None)
        verb = args[verb_index].known if verb_index is not None else None
        valued, flags = set(_KUBE_VALUED), set(_KUBE_FLAGS)
        if verb in ("logs", "log"):
            valued -= {"-f", "-p"}
            flags |= {"-f", "-p"}             # --follow, --previous
        if verb == "config":
            valued -= {"--raw"}
            flags |= {"--raw"}                # config view --raw (get --raw URL)
        operands, options, unknown, command = _words(args, valued, flags, _KUBE_OPTIONAL)
        if unknown:
            return unmodeled_options(call, unknown)
        if not operands or options.keys() & {"-h", "--help"}:
            return information(call)
        verb = operands[0].known
        rest = operands[1:]
        program = call.name
        effects: list[Effect] = _sources(call, _values(options, "--kubeconfig"))
        if _values(options, "--token", "--password", "--docker-password", "--from-literal"):
            effects.append(_secret(call, program))
        effects += _sources(call, _values(options, "-f", "--filename"), recursive="-R" in options or
                            "--recursive" in options)
        effects += _sources(call, _values(options, "-k", "--kustomize"), recursive=True)
        effects += _sources(call, _values(options, "--from-file", "--from-env-file", "--patch-file", "--cert", "--key"))
        namespace = _first(options, "-n", "--namespace")
        names = tuple(sorted({"--output" if n == "-o" else n for n in options}))
        if verb is None:
            return unmodeled_options(call, [operands[0].describe()])

        def infra(operation: str, detail: str, name: str | None = None, area: str = "resource") -> Effect:
            shown = name
            if namespace and area == "resource":
                shown = f"{name} -n {namespace}" if name else f"-n {namespace}"
            return _infra(program, area, operation, detail, shown, names)

        kind, objects = _kube_objects(rest)
        dry = (options.get("--dry-run") or [None])[-1]
        is_dry = "--dry-run" in options and (dry is None or dry.known != "none")
        if verb == "config":
            action = rest[0].known if rest else None
            subject = rest[1].describe() if len(rest) > 1 else None
            if action in (None, "view", "get-contexts", "current-context", "get-clusters", "get-users"):
                return _result(call, effects + [infra(READ, f"config {action or 'view'}", subject, "config")])
            return _result(call, effects + [infra(CHANGE, f"config {action}", subject, "config")])
        if verb in ("auth",):
            action = rest[0].known if rest else None
            if action in ("can-i", "whoami"):
                return _result(call, effects + [infra(READ, f"auth {action}")])
            return _result(call, effects + [infra(CHANGE, f"auth {action}")])
        if verb == "certificate":
            action = rest[0].known if rest else None
            return _result(call, effects + [infra(CHANGE, f"certificate {action}",
                                                  rest[1].describe() if len(rest) > 1 else None)])
        if verb == "rollout":
            action = rest[0].known if rest else None
            kind, objects = _kube_objects(rest[1:])
            operation = READ if action in ("status", "history") else CHANGE
            return _result(call, effects + [infra(operation, f"rollout {action} {kind}".strip(), objects)])
        if verb in ("create",) and kind in ("secret", "configmap", "service", "role", "clusterrole", "rolebinding",
                                            "clusterrolebinding", "serviceaccount", "token", "quota",
                                            "priorityclass", "poddisruptionbudget", "namespace", "deployment",
                                            "job", "cronjob", "ingress"):
            # kubectl create secret generic NAME: the subtype comes before the name.
            if kind == "secret" and len(rest) > 1 and rest[1].known in ("generic", "tls", "docker-registry"):
                objects = rest[2].describe() if len(rest) > 2 else None
            if kind == "token":
                return _result(call, effects + [infra(READ, "create token", objects)])
        if verb == "delete":
            if is_dry:
                return _result(call, effects + [infra(READ, f"delete {kind} --dry-run".strip(), objects)])
            if kind is None and not _values(options, "-f", "--filename", "-k", "--kustomize"):
                return broken(call, "error: You must provide one or more resources by argument or filename.")
            return _result(call, effects + [infra(DESTROY, f"delete {kind or ''}".strip(),
                                                  objects or ("--all" if "--all" in options else None))])
        if verb == "exec":
            pod = rest[0].describe() if rest else None
            result = _result(call, effects + [infra(CHANGE, "exec", pod)])
            if command:
                result.then = argv_run(tuple(command), remote=Remote("container", pod))
            return result
        if verb == "cp":
            if len(rest) < 2:
                return broken(call, "error: source and destination are required")
            source, destination = rest[0], rest[1]
            if _in_pod(destination):
                effects += _sources(call, [source], recursive=True)
                return _result(call, effects + [infra(CHANGE, "cp", destination.describe())])
            effects.append(Effect(Action.WRITE, call.paths.target(destination.text),
                                  Value.opaque(TextKind.ANY, f"files from {source.describe()}"), recursive=True))
            return _result(call, effects + [infra(READ, "cp", source.describe())])
        if verb == "run":
            name = rest[0].describe() if rest else None
            if is_dry:
                return _result(call, effects + [infra(READ, "run --dry-run", name)])
            result = _result(call, effects + [infra(CHANGE, "run", name)])
            image = _first(options, "--image")
            if command:
                run = argv_run(tuple(command), remote=Remote("container", image))
                result.runs.append(run)
            return result
        if verb in ("drain",):
            return _result(call, effects + [infra(CHANGE, "drain", rest[0].describe() if rest else None)])
        if verb in ("set",):
            what = rest[0].known if rest else None
            kind, objects = _kube_objects(rest[1:])
            return _result(call, effects + [infra(READ if is_dry else CHANGE, f"set {what} {kind or ''}".strip(),
                                                  objects)])
        if verb in _KUBE_READ:
            if verb in ("help", "completion", "options", "version") and not ("--client" not in options
                                                                            and verb == "version"):
                return _result(call, effects)
            return _result(call, effects + [infra(READ, f"{verb} {kind or ''}".strip(), objects)])
        if verb in _KUBE_CHANGE:
            operation = READ if is_dry or verb == "diff" else CHANGE
            return _result(call, effects + [infra(operation, f"{verb} {kind or ''}".strip(), objects)])
        # kubectl NAME: the plugin kubectl-NAME, a program on PATH.
        return unmodeled_options(call, [f"{program} {verb}"])


def _kube_objects(rest: list[Arg]) -> tuple[str | None, str | None]:
    """``pods x y`` / ``pod/x`` / ``pods,svc``: (type, names)."""
    if not rest:
        return None, None
    first = rest[0].known
    if first is None:
        return None, " ".join(a.describe() for a in rest)
    if "/" in first:
        kinds = sorted({w.split("/", 1)[0].lower() for w in (a.known or "" for a in rest) if "/" in w})
        if len(kinds) == 1:     # pod/x pod/y: pod, x y
            return kinds[0], " ".join(a.known.split("/", 1)[1] if a.known and "/" in a.known else a.describe()
                                      for a in rest)
        return ",".join(kinds), " ".join(a.describe() for a in rest)
    kind = first.lower()
    return kind, " ".join(a.describe() for a in rest[1:]) or None


def _in_pod(arg: Arg) -> bool:
    """``pod:/path`` or ``namespace/pod:/path`` (not ``C:\\x``, not ``./a:b``)."""
    known = arg.known
    return known is not None and re.match(r"^[a-z0-9]([-a-z0-9./]*[a-z0-9])?:", known) is not None \
        and not known.startswith((".", "/"))


class WindowsKubectl(Kubectl):
    platform = "windows"


# helm ---------------------------------------------------------------------------------------------

_HELM_VALUED = set("""
-n --namespace --kube-context --kubeconfig --kube-token --kube-apiserver --kube-as-user --kube-as-group
--kube-ca-file --kube-tls-server-name --registry-config --repository-cache --repository-config --burst-limit --qps
-f --values --set --set-string --set-file --set-json --set-literal --version --timeout -o --output --description
--repo --username --password --ca-file --cert-file --key-file --post-renderer --post-renderer-args --labels -l
--selector --max --revision --history-max --output-dir -d --destination --untardir --keyring --api-versions
--kube-version --show-only -s --template --name-template --filter --app-version --key --sign --pass-phrase-file
--max-col-width --cascade --deletion-propagation --wait-for --plain-http-hosts --release-name --hide-notes
--dependency-update-strategy --rollback-on-failure --server-side --force-conflicts
""".split())
_HELM_FLAGS = set("""
--debug --dry-run --wait --wait-for-jobs --atomic --install -i --force --reuse-values --reset-values
--reset-then-reuse-values --cleanup-on-fail --create-namespace --generate-name -g --no-hooks --skip-crds
--disable-openapi-validation --dependency-update --devel --verify --render-subchart-notes --replace
--insecure-skip-tls-verify --pass-credentials --plain-http --keep-history --all -a --all-namespaces -A --deployed
--failed --pending --superseded --uninstalled --uninstalling --date -r --reverse --short --no-headers --strict
--with-subcharts --quiet -q --untar --prov --skip-refresh --force-update --include-crds --is-upgrade --validate
--skip-tests --enable-dns --take-ownership --password-stdin --insecure --help -h --logs --hide-secret
--no-update --skip-schema-validation --list-repo-url --regexp --fail-on-no-match
""".split())
_HELM_OPTIONAL = {"--dry-run", "--wait"}
_HELM_READ = {"list", "ls", "status", "history", "hist", "template", "lint", "search", "show", "inspect", "version",
              "env", "verify", "completion", "help", "get"}


class Helm:
    """``helm``: install/upgrade/rollback/test change a release,
    uninstall destroys it, list/status/get/template read; ``repo`` and
    ``registry`` are its settings; a chart from a URL is downloaded."""
    names = frozenset({"helm"})

    def run(self, call: Invocation) -> CommandResult:
        operands, options, unknown, _ = _words(call.args, _HELM_VALUED, _HELM_FLAGS, _HELM_OPTIONAL)
        if unknown:
            return unmodeled_options(call, unknown)
        if not operands or options.keys() & {"-h", "--help"}:
            return information(call)
        verb = operands[0].known
        rest = operands[1:]
        action = rest[0].known if rest else None
        effects: list[Effect] = _sources(call, _values(options, "--kubeconfig", "-f", "--values", "--set-file",
                                                       "--ca-file", "--cert-file", "--key-file",
                                                       "--pass-phrase-file", "--keyring"))
        if _values(options, "--kube-token", "--password"):
            effects.append(_secret(call, "helm"))
        if "--password-stdin" in options:
            _ = call.stdin
        namespace = _first(options, "-n", "--namespace")
        names = tuple(sorted(options))
        dry = (options.get("--dry-run") or [None])[-1]
        is_dry = "--dry-run" in options and (dry is None or dry.known != "none")

        def infra(operation: str, detail: str, name: str | None = None, area: str = "resource") -> Effect:
            shown = f"{name} -n {namespace}" if namespace and name and area == "resource" else name
            return _infra("helm", area, operation, detail, shown, names)

        def chart(arg: Arg | None) -> list[Effect]:
            """A chart: a local folder or archive is read; a URL downloaded."""
            if arg is None or arg.known is None:
                return []
            if _URL.match(arg.known):
                return _Request().effects(call, arg.text, url(arg.text), saved=True)
            if arg.known.startswith((".", "/")) or arg.known.endswith((".tgz", ".tar.gz")):
                return [Effect(Action.READ, call.paths.target(arg.text), recursive=True)]
            return []                       # REPO/CHART from a configured repository

        if verb in ("install", "upgrade"):
            generate = "--generate-name" in options or "-g" in options
            release = None if generate else (rest[0].describe() if rest else None)
            source = rest[0] if generate and rest else rest[1] if len(rest) > 1 else None
            effects += chart(source)
            return _result(call, effects + [infra(READ if is_dry else CHANGE, verb, release)])
        if verb in ("uninstall", "delete", "del", "un"):
            if not rest:
                return broken(call, "Error: \"helm uninstall\" requires at least 1 argument")
            return _result(call, effects + [infra(READ if is_dry else DESTROY, "uninstall",
                                                  " ".join(a.describe() for a in rest))])
        if verb in ("rollback", "test"):
            return _result(call, effects + [infra(READ if is_dry else CHANGE, verb, action and rest[0].describe())])
        if verb == "repo":
            if action in ("list", "ls", "index"):
                if action == "index" and len(rest) > 1:
                    effects.append(Effect(Action.WRITE, call.paths.target(rest[1].text + Text.literal("/index.yaml")),
                                          Value.opaque(TextKind.ANY, "a chart index")))
                return _result(call, effects + [infra(READ, f"repo {action}", None, "config")])
            if action == "add" and len(rest) > 2:
                effects += _Request().effects(call, rest[2].text, url(rest[2].text))
            return _result(call, effects + [infra(CHANGE, f"repo {action}",
                                                  rest[1].describe() if len(rest) > 1 else None, "config")])
        if verb == "registry":
            return _result(call, effects + [infra(CHANGE, f"registry {action}",
                                                  rest[1].describe() if len(rest) > 1 else None, "config")])
        if verb in ("pull", "fetch"):
            effects += chart(rest[0] if rest else None)
            folder = _values(options, "-d", "--destination", "--untardir")
            where = folder[-1].text if folder else Text.literal(".")
            effects.append(Effect(Action.WRITE, call.paths.target(where), Value.opaque(TextKind.ANY, "a chart"),
                                  recursive=True, clobbers=False))
            return _result(call, effects + [infra(READ, "pull", rest[0].describe() if rest else None)])
        if verb == "push":
            if len(rest) >= 2:
                request = _Request()
                holder = CommandResult()
                request.file(call, rest[0].text, holder, rest[0].describe())
                effects += holder.effects + request.effects(call, rest[1].text, url(rest[1].text))
            return _result(call, effects)
        if verb == "package":
            effects += [Effect(Action.READ, call.paths.target(a.text), recursive=True) for a in rest]
            folder = _values(options, "-d", "--destination")
            where = folder[-1].text if folder else Text.literal(".")
            effects.append(Effect(Action.WRITE, call.paths.target(where), Value.opaque(TextKind.ANY, "a chart archive"),
                                  recursive=True, clobbers=False))
            return _result(call, effects)
        if verb == "create":
            if not rest:
                return broken(call, "Error: \"helm create\" requires 1 argument")
            effects.append(Effect(Action.WRITE, call.paths.target(rest[0].text), Value.opaque(TextKind.ANY, "a chart"),
                                  recursive=True, clobbers=False))
            return _result(call, effects)
        if verb in ("dependency", "dep", "dependencies"):
            folder = rest[1].text if len(rest) > 1 else Text.literal(".")
            effects.append(Effect(Action.READ, call.paths.target(folder), recursive=True))
            if action in ("update", "up", "build"):
                effects.append(Effect(Action.WRITE, call.paths.target(folder + Text.literal("/charts")),
                                      Value.opaque(TextKind.ANY, "chart dependencies"), recursive=True,
                                      clobbers=False))
            return _result(call, effects)
        if verb == "plugin":
            if action in ("install", "update", "up"):
                return _result(call, effects + [_package("package-install", "Helm plugins", rest[1:2])])
            if action in ("uninstall", "rm", "remove"):
                return _result(call, effects + [_package("package-uninstall", "Helm plugins", rest[1:2])])
            return _result(call, effects)
        if verb in _HELM_READ:
            if verb in ("version", "env", "completion", "help"):
                return _result(call, effects)
            if verb in ("template", "lint", "show", "inspect", "verify"):
                source = rest[1] if verb in ("show", "inspect") and len(rest) > 1 else rest[0] if rest else None
                effects += chart(source)
                if verb in ("lint", "verify", "template", "show", "inspect"):
                    if verb == "template" and _values(options, "--output-dir"):
                        effects += [Effect(Action.WRITE, call.paths.target(v.text),
                                           Value.opaque(TextKind.ANY, "rendered manifests"), recursive=True)
                                    for v in _values(options, "--output-dir")]
                    return _result(call, effects)
            if verb == "search" and action == "hub":
                effects += _Request().effects(call, Text.literal("https://hub.helm.sh"),
                                              url(Text.literal("https://artifacthub.io/api")))
                return _result(call, effects)
            if verb == "search":
                return _result(call, effects + [infra(READ, "search repo", None, "config")])
            detail = f"{verb} {action}" if verb == "get" and action else verb
            name = rest[1].describe() if verb == "get" and len(rest) > 1 else rest[0].describe() if rest and verb != "get" else None
            return _result(call, effects + [infra(READ, detail, name)])
        return unmodeled_options(call, [f"helm {verb}"])


class WindowsHelm(Helm):
    platform = "windows"


# Slurm --------------------------------------------------------------------------------------------

_SLURM_VALUED = set("""
-A --account -N --nodes -n --ntasks -c --cpus-per-task -p --partition -t --time --mem --mem-per-cpu --mem-per-gpu
-J --job-name -o --output -e --error -i --input -D --chdir --gres -w --nodelist -x --exclude -q --qos --export
--mpi --ntasks-per-node --gpus -G --gpus-per-node --gpus-per-task --gpus-per-socket --cpus-per-gpu -C --constraint
--array -a --dependency -d --begin --deadline --mail-type --mail-user --nice --reservation --signal --time-min
--licenses -L --comment --wckey --distribution -m --cpu-bind --mem-bind --hint --ntasks-per-core
--ntasks-per-socket --sockets-per-node --cores-per-socket --threads-per-core -B --extra-node-info --switches
--network --open-mode --priority --tmp --uid --gid --cluster -M --clusters --container --propagate --kill-on-bad-exit
-K --wait -W --label --unbuffered --wrap --parsable-sep --time-limit --immediate -I --jobid --het-group --bcast
--accel-bind --task-prolog --task-epilog --prolog --epilog --cpu-freq --gres-flags --mcs-label --power
--profile --resv-ports --thread-spec --tres-per-task --oversubscribe-limit --segment --ntasks-per-gpu
--spread-job --gpu-bind --gpu-freq --core-spec -S --burst-buffer --bbf --kill-command --use-min-nodes
--input-environment --get-user-env --export-file --x11 --nodefile -F --stepmgr --tres-bind
""".split())
_SLURM_FLAGS = set("""
--exclusive -l --pty -u -v --verbose -Q --quiet -H --hold --overcommit -O --oversubscribe -s --requeue
--no-requeue --parsable --test-only --contiguous --no-kill -k --usage --help -h --version -V --mem_bind
--disable-status -X --overlap --no-allocate -Z --multi-prog --preserve-env -E --send-libs --exact --whole
--spread-job --no-shell --ignore-pbs --reboot --batch --ntasks-per-gpu --nodes-only --unbuffered
""".split())
_SLURM_OPTIONAL = {"--exclusive", "--x11", "--get-user-env"}
_SLURM_READ = {"squeue", "sinfo", "sacct", "sstat", "sprio", "sshare", "sdiag", "sreport", "seff", "sview",
               "smap", "sjstat", "sjobexitmod"}


class Slurm:
    """Slurm: srun/sbatch/salloc submit jobs (resource.change) and run
    their command or script; squeue/sinfo/sacct read; scancel destroys
    jobs; scontrol and sacctmgr read or change by their verb."""
    names = frozenset({"srun", "sbatch", "salloc", "scancel", "scontrol", "sacctmgr", "sattach", "sbcast",
                       "strigger", "scrontab"} | _SLURM_READ)

    def run(self, call: Invocation) -> CommandResult:
        name = call.name
        if name in ("srun", "sbatch", "salloc"):
            return self.submit(call)
        operands = [a for a in call.args if a.known is None or not a.known.startswith("-")]
        options = [a.known for a in call.args if a.known is not None and a.known.startswith("-")]
        if options and set(options) & {"-h", "--help", "-V", "--version", "--usage"} and not operands:
            return information(call)
        names = tuple(sorted({o.split("=")[0] for o in options}))
        if name in _SLURM_READ:
            return _result(call, [_infra("slurm", "resource", READ, name, None, names)])
        if name == "scancel":
            jobs = " ".join(a.describe() for a in operands) or None
            if jobs is None and not any(o.split("=")[0] in ("-u", "--user", "-n", "--name", "-p", "--partition",
                                                            "-A", "--account", "-t", "--state", "--me", "-w",
                                                            "--nodelist", "-q", "--qos", "--reservation", "-M",
                                                            "--clusters") for o in options):
                return broken(call, "error: No job identification provided")
            return _result(call, [_infra("slurm", "resource", DESTROY, "scancel",
                                         jobs or " ".join(options), names)])
        verb = operands[0].known.lower() if operands and operands[0].known else None
        subject = " ".join(a.describe() for a in operands[1:3]) or None
        if name == "scontrol":
            if verb in (None, "show", "listpids", "ping", "version", "help", "listjobs", "liststeps", "getaddrs",
                        "pidinfo", "listhostnames"):
                return _result(call, [_infra("slurm", "resource", READ, f"scontrol {verb or ''}".strip(), subject,
                                             names)])
            operation = DESTROY if verb in ("delete", "shutdown") else CHANGE
            return _result(call, [_infra("slurm", "resource", operation, f"scontrol {verb}", subject, names)])
        if name == "sacctmgr":
            # sacctmgr VERB ENTITY [SPECS]: the entity (user, account, qos) is part of the operation.
            entity = operands[1].known.lower() if len(operands) > 1 and operands[1].known else ""
            detail = f"sacctmgr {verb or ''} {entity}".strip()
            specs = " ".join(a.describe() for a in operands[2:4]) or None
            if verb in (None, "show", "list", "dump", "help", "version"):
                return _result(call, [_infra("slurm", "resource", READ, detail, specs, names)])
            operation = DESTROY if verb in ("delete", "remove") else CHANGE
            return _result(call, [_infra("slurm", "resource", operation, detail, specs, names)])
        if name == "scrontab":
            if "-l" in options:
                return _result(call, [_infra("slurm", "resource", READ, "scrontab -l", None, names)])
            if "-r" in options:
                return _result(call, [_infra("slurm", "resource", DESTROY, "scrontab -r", None, names)])
            effects = _sources(call, operands[:1])
            return _result(call, effects + [_infra("slurm", "resource", CHANGE, "scrontab", None, names)])
        if name == "sbcast":
            effects = _sources(call, operands[:1])
            return _result(call, effects + [_infra("slurm", "resource", CHANGE, "sbcast",
                                                   operands[1].describe() if len(operands) > 1 else None, names)])
        # sattach, strigger
        operation = READ if name == "strigger" and ("--get" in options or "--help" in options) else CHANGE
        return _result(call, [_infra("slurm", "resource", operation, name, subject, names)])

    def submit(self, call: Invocation) -> CommandResult:
        """``srun [OPTIONS] CMD``, ``sbatch [OPTIONS] SCRIPT [ARGS]`` (or
        ``--wrap CMD``), ``salloc [OPTIONS] [CMD]``."""
        operands, options, unknown, rest = _words(call.args, _SLURM_VALUED, _SLURM_FLAGS, _SLURM_OPTIONAL,
                                                  stop_at_operand=True)
        if unknown:
            return unmodeled_options(call, unknown)
        if options.keys() & {"-h", "--help", "--usage", "-V", "--version"}:
            return information(call)
        name = call.name
        words = operands + rest
        job = _first(options, "-J", "--job-name")
        names = tuple(sorted(options))
        effects: list[Effect] = _sources(call, _values(options, "-i", "--input", "--export-file", "--nodefile", "-F"))
        test_only = "--test-only" in options
        folder = _values(options, "-D", "--chdir")
        for value in _values(options, "-o", "--output", "-e", "--error"):
            if value.known is not None and value.known != "/dev/null":
                text = Text.literal(value.known) if "%" not in value.known else \
                    Text.literal(value.known.split("%", 1)[0]) + Text.opaque(TextKind.SAFE, "the job's file name")
                where = folder[-1].text + Text.literal("/") + text if folder and not value.known.startswith("/") \
                    else text
                effects.append(Effect(Action.WRITE, call.paths.target(where),
                                      Value.opaque(TextKind.ANY, f"output of the job {job or ''}".strip())))
        if test_only:
            return _result(call, effects + [_infra("slurm", "resource", READ, f"{name} --test-only", job, names)])
        result = _result(call, effects + [_infra("slurm", "resource", CHANGE, name, job, names)])
        directory = folder[-1].text if folder else None
        wrap = _values(options, "--wrap")
        if name == "sbatch":
            if wrap:
                code = wrap[-1]
                run = CodeRun(code.known, language="bash") if code.known is not None else \
                    CodeRun('eval "$1"', positional=(Value.of(code.text),), language="bash")
                result.runs.append(_in_folder(run, directory))
                return result
            if not words:
                _ = call.stdin
                result.runs.append(CodeRun('eval "$1"', positional=(Value.opaque(TextKind.ANY, "a job script on "
                                                                                                "standard input"),),
                                           language="bash"))
                return result
            script = words[0]
            holder = CommandResult()
            content, status = read_target(call, script.text, holder)
            result.effects[:0] = holder.effects
            text = content.single.known if content.single is not None else None
            if status is Status.FAILURE:
                return broken(call, f"sbatch: error: Unable to open file {script.describe()}")
            if text is None:
                result.runs.append(CodeRun('eval "$1"', positional=(Value.opaque(
                    TextKind.ANY, f"the job script {script.describe()}"),), language="bash"))
                return result
            first = text.split("\n", 1)[0]
            if not first.startswith("#!"):
                return broken(call, "sbatch: error: This does not look like a batch script.  The first line must "
                                    "start with #! followed by the path to an interpreter.")
            # sbatch runs the script on a node with the interpreter of its #! line: it need not be executable.
            words_of = first[2:].split()
            if words_of and words_of[0].rsplit("/", 1)[-1] == "env":
                words_of = [w for w in words_of[1:] if not w.startswith("-")][:1] + \
                    [w for w in words_of[2:] if w.startswith("-")]
            # The program the node finds by name (/bin/bash: bash), as the job does.
            interpreter = [Arg(Text.literal(w.rsplit("/", 1)[-1] if i == 0 else w)) for i, w in enumerate(words_of)]
            if not interpreter:
                return broken(call, "sbatch: error: This does not look like a batch script.")
            result.runs.append(_in_folder(argv_run((*interpreter, script, *words[1:])), directory))
            return result
        if not words:
            if name == "srun":
                return broken(call, "srun: fatal: No command given to execute.")
            return result                   # salloc: an interactive shell
        run = argv_run(tuple(words))
        if name == "srun":
            result.runs.append(_in_folder(run, directory))
        else:
            result.then = run               # salloc runs its command here, with the allocation
        return result


def _in_folder(run: CodeRun, directory: Text | None) -> CodeRun:
    if directory is None:
        return run
    return dataclasses.replace(run, code='cd -- "$1" || exit 1; shift; ' + run.code,
                               positional=(Value.of(directory), *run.positional))


MODELS = (Kubectl(), WindowsKubectl(), Helm(), WindowsHelm(), Slurm())
