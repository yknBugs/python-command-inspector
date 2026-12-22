"""System package managers, judged the way pacman is (``packages.py``):

- installing, reinstalling and upgrading is system.package-install (a
  package file named is read, one named by URL downloaded); an upgrade
  without packages is the "system upgrade";
- removing is system.package-uninstall;
- refreshing the package lists, cleaning caches, holds, repositories and
  other configuration is system.package-change;
- queries of what is installed here (list, ``dpkg -l``, ``rpm -qa``) read
  the package database (system.read, subject "packages"), as ``which``
  reads the PATH; lookups in the repositories' catalog (search, show, info)
  report nothing, as ``pip install`` reports no request to its index;
- a simulation (``apt-get -s``, ``--dry-run``, ``choco --noop``) reads
  the package database (system.read): it tells what is installed and what
  would change, more than a probe. Probing (a search, a version) reports
  nothing, as ``python --version`` does;
- running an installed app (``flatpak run``, ``snap run``) runs code that
  cannot be read (execution.code-unavailable).

POSIX: apt, apt-get, aptitude, apt-cache, add-apt-repository, dpkg, rpm, dnf,
yum, microdnf, zypper, apk, brew, flatpak, snap, pkg. Windows: winget, choco,
scoop. Verbs and options not listed are execution.unknown-option.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..core.effects import Action, Effect, Reach
from ..core.targets import SystemTarget, UnknownReason, UnknownTarget
from ..core.text import Arg, Text, TextKind
from ..core.values import Value
from .base import CommandResult, Invocation, broken, information, unmodeled_options
from .packages import _done, _downloads, _package

INSTALL, UPGRADE, UNINSTALL, CHANGE, REFRESH, QUERY, HELP, RUN = (
    "install", "upgrade", "uninstall", "change", "refresh", "query", "help", "run")
LOOKUP = "lookup"       # the repositories' catalog: nothing of this machine
SOURCES, IMPORT, EXPORT, SERVICE = "sources", "import", "export", "service"

_PACKAGE_FILE = re.compile(r"(?i).*\.(deb|rpm|apk|pkg|txz|tzst|snap|flatpak|flatpakref|msi|msix|msixbundle|appx|"
                           r"appxbundle|nupkg)$")
_URL = re.compile(r"(?i)^(https?|ftp)://")


def _is_file(arg: Arg) -> bool:
    word = arg.known
    if word is None or _URL.match(word):
        return False
    return bool(_PACKAGE_FILE.fullmatch(word)) or word.startswith(("./", "../", "/", "~/", ".\\", "..\\")) or \
        bool(re.match(r"[A-Za-z]:[\\/]", word))


def _installing(call: Invocation, packages: list[Arg], fallback: str | None = None) -> list[Effect]:
    """Install ``packages``: the files among them are read, the URLs downloaded."""
    effects = [Effect(Action.READ, call.paths.target(a.text)) for a in packages if _is_file(a)]
    effects += _downloads(call, [a for a in packages if a.known is not None and _URL.match(a.known)],
                          runs_code=False)
    effects.append(_package("package-install", "packages", packages, fallback))
    return effects


def packages_read() -> Effect:
    """A query of the package database: system.read."""
    return Effect(Action.READ, SystemTarget("packages"))


def _unknown_operation(call: Invocation) -> Effect:
    return Effect(Action.UNKNOWN, UnknownTarget(UnknownReason.CODE_UNAVAILABLE,
                                                f"{call.name}: an operation that is not known"),
                  reach=Reach.POSSIBLE)


def _app_runs(call: Invocation, app: Arg | None) -> Effect:
    what = f"the app {app.describe()}" if app is not None else "an app"
    return Effect(Action.UNKNOWN, UnknownTarget(UnknownReason.CODE_UNAVAILABLE, f"{call.name}: {what}"))


@dataclass(frozen=True)
class Manager:
    """One verb-driven package manager. ``verbs`` maps a verb to its kind,
    or to a table of second words (``dnf group install``; the key ``""``
    is the verb alone). ``flags``/``valued`` are the options it accepts
    (short letters may be clustered: ``-qy``); ``dry`` the ones that only
    simulate. ``fold``: verbs and options are case-insensitive (Windows)."""
    names: tuple[str, ...]
    verbs: dict[str, object]
    flags: frozenset[str]
    valued: frozenset[str] = frozenset()
    dry: frozenset[str] = frozenset()
    platform: str = "posix"
    fold: bool = False
    queries: frozenset[str] = frozenset()      # options that make the line a query (brew --prefix [FORMULA])
    alone: dict[str, str] = field(default_factory=dict)   # a verb's kind without packages (scoop update)
    everything: frozenset[str] = frozenset()   # options that name every package (winget upgrade --all)
    installed: frozenset[str] = frozenset()    # options that make a lookup a query of this machine
    help_words: frozenset[str] = frozenset({"-h", "--help", "help", "--version", "-v", "-V", "/?", "-?"})
    package_options: tuple[str, ...] = ()       # options naming packages (winget --id)
    file_options: dict[str, str] = field(default_factory=dict)   # option -> "read" | "write"
    requires: frozenset[str] = frozenset()     # verbs that fail without a package (brew install)


def _flag_set(text: str) -> frozenset[str]:
    return frozenset(text.split())


class ManagerModel:
    def __init__(self, manager: Manager):
        self.manager = manager
        self.names = frozenset(manager.names)
        self.platform = manager.platform

    def _norm(self, word: str) -> str:
        return word.casefold() if self.manager.fold else word

    def _known(self, name: str) -> str | None:
        """The option's name as declared, or None when not accepted."""
        m = self.manager
        accepted = m.flags | m.valued | m.dry
        if m.fold:
            lookup = {o.casefold(): o for o in accepted}
            return lookup.get(name.casefold())
        if name in accepted:
            return name
        if not name.startswith("--") and len(name) > 2 and all(f"-{c}" in m.flags | m.dry for c in name[1:]):
            return name
        return None

    def run(self, call: Invocation) -> CommandResult:
        m = self.manager
        operands: list[Arg] = []
        options: dict[str, list[Arg | None]] = {}
        unknown: list[str] = []
        words = list(call.args)
        index = 0
        while index < len(words):
            arg = words[index]
            word = arg.known
            index += 1
            if word == "--":
                operands.extend(words[index:])
                break
            if word is None or not (word.startswith("-") or (m.fold and word.startswith("/") and len(word) > 1
                                                             and "\\" not in word and ":" not in word[:3])) \
                    or word == "-":
                operands.append(arg)
                continue
            if not operands and self._norm(word) in {self._norm(h) for h in m.help_words}:
                return information(call)
            name, equals, value = word.partition("=")
            known = self._known(name)
            if known is None:
                unknown.append(name)
                continue
            if known in m.valued and not equals:
                if index < len(words):
                    options.setdefault(known, []).append(words[index])
                    index += 1
                else:
                    unknown.append(name)
            else:
                options.setdefault(known, []).append(Arg(Text.literal(value)) if equals else None)
            # A short cluster's letters count as given (-sy: -s and -y).
            if not known.startswith("--") and len(known) > 2 and known not in m.flags | m.valued | m.dry:
                for c in known[1:]:
                    options.setdefault(f"-{c}", []).append(None)
        if unknown:
            return unmodeled_options(call, unknown)
        if options.keys() & m.queries:
            return _done(call, [packages_read()])
        if not operands:
            return information(call)
        verb_arg, rest = operands[0], operands[1:]
        if verb_arg.known is None:
            return _done(call, [_unknown_operation(call)])
        verb = self._norm(verb_arg.known)
        if verb in {self._norm(h) for h in m.help_words}:
            return information(call)
        kind = m.verbs.get(verb)
        if isinstance(kind, dict):
            second = self._norm(rest[0].known) if rest and rest[0].known is not None else (None if rest else "")
            if second is None:
                return _done(call, [_unknown_operation(call)])
            sub = kind.get(second)
            if sub is None:
                return unmodeled_options(call, [f"{call.name} {verb_arg.known} {second}"])
            return self._kind(call, sub, f"{verb} {second}".strip(), rest[1:] if second else rest, options)
        if kind is None:
            return unmodeled_options(call, [f"{call.name} {verb_arg.known}"])
        return self._kind(call, kind, verb, rest, options)  # type: ignore[arg-type]

    def _kind(self, call: Invocation, kind: str, verb: str, rest: list[Arg],
              options: dict[str, list[Arg | None]]) -> CommandResult:
        m = self.manager
        if kind == HELP:
            return information(call)
        packages = rest + [v for name in m.package_options for v in options.get(name, []) if v is not None]
        if not packages and verb in m.alone and not options.keys() & m.everything:
            kind = m.alone[verb]
        if kind == LOOKUP and options.keys() & m.installed:
            kind = QUERY
        if kind == "bundle":
            return _brew_bundle(call, verb, options)
        if verb in m.requires and not packages:
            return broken(call, f"{verb} requires at least one package")
        if options.keys() & m.dry and kind not in (QUERY, LOOKUP, RUN):
            return _done(call, [packages_read()])        # a simulation
        effects: list[Effect] = []
        for name, how in m.file_options.items():
            for value in options.get(name, []):
                if value is None:
                    continue
                if how == "read":
                    effects.append(Effect(Action.READ, call.paths.target(value.text)))
                else:
                    effects.append(Effect(Action.WRITE, call.paths.target(value.text),
                                          Value.opaque(TextKind.ANY, f"output of {call.name}")))
        if kind == QUERY:
            return _done(call, effects + [packages_read()])
        if kind == LOOKUP:
            return _done(call, effects)
        if kind == INSTALL:
            return _done(call, effects + _installing(call, packages))
        if kind == UPGRADE:
            return _done(call, effects + _installing(call, packages, "system upgrade"))
        if kind == UNINSTALL:
            return _done(call, effects + [_package("package-uninstall", "packages", packages, "unneeded packages")])
        if kind == REFRESH:
            return _done(call, effects + [_package("package-change", "package lists", [])])
        if kind == SOURCES:
            return _done(call, effects + [_package("package-change", "package sources", rest, verb)])
        if kind == SERVICE:
            return _done(call, effects + [Effect(Action.CONFIGURE, SystemTarget(
                "service", Text.literal(verb) if not rest else rest[0].text, "service"))])
        if kind == RUN:
            app = next((a for a in rest), None)
            return _done(call, effects + [_app_runs(call, app)])
        if kind == IMPORT:
            if not effects and not rest:
                return broken(call, "no file given")
            effects += [Effect(Action.READ, call.paths.target(a.text)) for a in rest[:1]]
            return _done(call, effects + [_package("package-install", "packages", [], "packages listed in a file")])
        if kind == EXPORT:
            effects += [Effect(Action.WRITE, call.paths.target(a.text),
                               Value.opaque(TextKind.ANY, "a package list")) for a in rest[:1]]
            return _done(call, effects)
        return _done(call, effects + [_package("package-change", "packages", rest, verb or None)])


def _brew_bundle(call: Invocation, verb: str, options: dict[str, list[Arg | None]]) -> CommandResult:
    """``brew bundle [install|check|list|cleanup|dump] [--file F]``: the
    Brewfile (``./Brewfile``, ``--global`` ``~/.Brewfile``) is read, or
    written by dump; cleanup only lists what it would remove without
    ``--force``."""
    given = (options.get("--file") or [None])[-1]
    brewfile = given.text if given is not None else Text.literal("~/.Brewfile" if "--global" in options
                                                                 else "Brewfile")
    target = call.paths.target(brewfile)
    action = verb.removeprefix("bundle").strip() or "install"
    if action == "dump":
        return _done(call, [packages_read(), Effect(Action.WRITE, target, Value.opaque(TextKind.ANY, "a Brewfile"),
                                                    clobbers="--force" in options)])
    read = Effect(Action.READ, target)
    if action in ("check", "list") or action == "cleanup" and "--force" not in options:
        return _done(call, [read, packages_read()])
    if action == "cleanup":
        return _done(call, [read, _package("package-uninstall", "packages", [], "packages not in the Brewfile")])
    return _done(call, [read, _package("package-install", "packages", [], "packages listed in the Brewfile")])


# apt ---------------------------------------------------------------------------------------------

_APT_VERBS: dict[str, object] = {
    "install": INSTALL, "reinstall": INSTALL, "build-dep": INSTALL,
    "upgrade": UPGRADE, "full-upgrade": UPGRADE, "dist-upgrade": UPGRADE, "safe-upgrade": UPGRADE,
    "remove": UNINSTALL, "purge": UNINSTALL, "autoremove": UNINSTALL, "autopurge": UNINSTALL,
    "update": REFRESH, "clean": CHANGE, "autoclean": CHANGE, "edit-sources": SOURCES, "hold": CHANGE,
    "unhold": CHANGE, "markauto": CHANGE, "unmarkauto": CHANGE,
    "list": LOOKUP, "search": LOOKUP, "show": LOOKUP, "showsrc": LOOKUP, "policy": LOOKUP, "depends": LOOKUP,
    "rdepends": LOOKUP, "madison": LOOKUP, "check": QUERY, "why": LOOKUP, "why-not": LOOKUP, "versions": LOOKUP,
    "changelog": LOOKUP,
}
_APT_FLAGS = _flag_set(
    "-y --yes --assume-yes --assume-no -q -qq --quiet -f --fix-broken --no-install-recommends --install-recommends "
    "--install-suggests --no-install-suggests -m --fix-missing --reinstall --allow-downgrades "
    "--allow-remove-essential --allow-change-held-packages --purge --auto-remove --autoremove --only-upgrade "
    "--no-upgrade -V --verbose-versions --show-progress --force-yes --allow-unauthenticated --list-cleanup "
    "--installed --upgradable --all-versions -a --full --names-only --mark-auto --no-remove --ignore-missing "
    "--ignore-hold --show-upgraded -u --with-new-pkgs --no-download")
_APT_VALUED = _flag_set("-t --target-release -o --option -c --config-file")
_APT_DRY = _flag_set("-s --simulate --dry-run --just-print --no-act --recon")

_APT_CACHE_VERBS: dict[str, object] = {v: LOOKUP for v in (
    "search", "show", "showsrc", "policy", "depends", "rdepends", "madison", "pkgnames", "showpkg", "stats",
    "dump", "dumpavail", "unmet", "dotty", "xvcg")}
_APT_CACHE_VERBS["gencaches"] = REFRESH

# dnf, yum ----------------------------------------------------------------------------------------

_DNF_GROUP = {"install": INSTALL, "remove": UNINSTALL, "upgrade": UPGRADE, "update": UPGRADE, "list": LOOKUP,
              "info": LOOKUP, "summary": LOOKUP, "mark": CHANGE}
_DNF_MODULE = {"install": INSTALL, "remove": UNINSTALL, "update": UPGRADE, "enable": CHANGE, "disable": CHANGE,
               "reset": CHANGE, "switch-to": CHANGE, "list": LOOKUP, "info": LOOKUP, "provides": LOOKUP}
_DNF_HISTORY = {"": QUERY, "list": QUERY, "info": QUERY, "summary": QUERY, "userinstalled": QUERY,
                "undo": CHANGE, "redo": CHANGE, "rollback": CHANGE}
_DNF_VERBS: dict[str, object] = {
    "install": INSTALL, "in": INSTALL, "reinstall": INSTALL, "localinstall": INSTALL, "groupinstall": INSTALL,
    "builddep": INSTALL, "swap": INSTALL,
    "upgrade": UPGRADE, "update": UPGRADE, "up": UPGRADE, "distro-sync": UPGRADE, "dsync": UPGRADE,
    "downgrade": UPGRADE, "upgrade-minimal": UPGRADE, "update-minimal": UPGRADE, "groupupdate": UPGRADE,
    "remove": UNINSTALL, "erase": UNINSTALL, "rm": UNINSTALL, "autoremove": UNINSTALL, "groupremove": UNINSTALL,
    "makecache": REFRESH, "clean": CHANGE, "config-manager": SOURCES, "mark": CHANGE,
    "list": QUERY, "info": LOOKUP, "search": LOOKUP, "provides": LOOKUP, "whatprovides": LOOKUP, "repolist": QUERY,
    "repoinfo": LOOKUP, "repoquery": LOOKUP, "deplist": LOOKUP, "grouplist": LOOKUP, "check-update": QUERY,
    "check-upgrade": QUERY, "updateinfo": QUERY, "check": QUERY,
    "group": _DNF_GROUP, "groups": _DNF_GROUP, "module": _DNF_MODULE, "history": _DNF_HISTORY,
}
_DNF_FLAGS = _flag_set(
    "-y --assumeyes -q --quiet -v --verbose --nogpgcheck --refresh --best --nobest --allowerasing --skip-broken "
    "-C --cacheonly --noautoremove --showduplicates --installed --available --upgrades --updates --all --enabled "
    "--disabled --security --bugfix --obsoletes --recent --extras --noplugins --skip-unavailable --allow-downgrade")
_DNF_VALUED = _flag_set("--setopt --enablerepo --disablerepo --repo --repoid --exclude -x --installroot "
                        "--releasever --add-repo --set-enabled --set-disabled -c --config")
_DNF_DRY = _flag_set("--assumeno")

# zypper ------------------------------------------------------------------------------------------

_ZYPPER_VERBS: dict[str, object] = {
    "install": INSTALL, "in": INSTALL, "source-install": INSTALL, "si": INSTALL,
    "update": UPGRADE, "up": UPGRADE, "dist-upgrade": UPGRADE, "dup": UPGRADE, "patch": UPGRADE,
    "remove": UNINSTALL, "rm": UNINSTALL, "refresh": REFRESH, "ref": REFRESH, "clean": CHANGE, "cc": CHANGE,
    "addrepo": SOURCES, "ar": SOURCES, "removerepo": SOURCES, "rr": SOURCES, "modifyrepo": SOURCES, "mr": SOURCES,
    "addlock": CHANGE, "al": CHANGE, "removelock": CHANGE, "rl": CHANGE,
    "search": LOOKUP, "se": LOOKUP, "info": LOOKUP, "if": LOOKUP, "repos": QUERY, "lr": QUERY, "list-updates": QUERY,
    "lu": QUERY, "packages": LOOKUP, "pa": LOOKUP, "patches": QUERY, "list-patches": QUERY, "lp": QUERY,
    "what-provides": LOOKUP, "wp": LOOKUP, "locks": QUERY, "ll": QUERY, "products": LOOKUP, "pd": LOOKUP,
    "patterns": LOOKUP, "pt": LOOKUP, "patch-check": QUERY, "pchk": QUERY,
}
_ZYPPER_FLAGS = _flag_set(
    "-n --non-interactive -y --no-confirm -q --quiet -v --verbose --no-recommends --recommends -l "
    "--auto-agree-with-licenses --force -f --details -i --installed-only -u --uninstalled-only "
    "--gpg-auto-import-keys --no-gpg-checks --no-refresh --allow-vendor-change --clean-deps -s --match-exact")
_ZYPPER_VALUED = _flag_set("-t --type -r --repo --from --root")
_ZYPPER_DRY = _flag_set("-D --dry-run")

# apk ---------------------------------------------------------------------------------------------

_APK_VERBS: dict[str, object] = {
    "add": INSTALL, "del": UNINSTALL, "upgrade": UPGRADE, "update": REFRESH, "fix": CHANGE,
    "cache": {"clean": CHANGE, "sync": CHANGE, "download": CHANGE, "purge": CHANGE},
    "search": LOOKUP, "info": QUERY, "list": QUERY, "policy": LOOKUP, "dot": LOOKUP, "stats": QUERY,
    "version": QUERY, "audit": QUERY, "verify": QUERY,
}
_APK_FLAGS = _flag_set("--no-cache -U --update-cache -q --quiet -v --verbose -i --interactive --allow-untrusted "
                       "-l --latest -a --available --force-broken-world --no-progress -u --installed --upgradable "
                       "--purge --clean-protected --no-network -d --description -L --contents")
_APK_VALUED = _flag_set("-t --virtual -X --repository -p --root --arch")
_APK_DRY = _flag_set("-s --simulate")

# brew --------------------------------------------------------------------------------------------

_BREW_VERBS: dict[str, object] = {
    "install": INSTALL, "reinstall": INSTALL, "upgrade": UPGRADE,
    "uninstall": UNINSTALL, "remove": UNINSTALL, "rm": UNINSTALL, "autoremove": UNINSTALL,
    "update": REFRESH, "cleanup": CHANGE, "link": CHANGE, "ln": CHANGE, "unlink": CHANGE, "pin": CHANGE,
    "unpin": CHANGE, "tap": SOURCES, "untap": SOURCES,
    "list": QUERY, "ls": QUERY, "info": LOOKUP, "abv": LOOKUP, "search": LOOKUP, "outdated": QUERY, "deps": LOOKUP,
    "uses": QUERY, "leaves": QUERY, "doctor": QUERY, "dr": QUERY, "config": QUERY, "home": LOOKUP, "desc": LOOKUP, "commands": QUERY,
    "tap-info": QUERY, "missing": QUERY, "log": QUERY, "livecheck": LOOKUP, "shellenv": QUERY, "services": {
        "": QUERY, "list": QUERY, "info": LOOKUP, "start": SERVICE, "stop": SERVICE, "restart": SERVICE,
        "run": SERVICE, "kill": SERVICE, "cleanup": SERVICE},
    "bundle": dict.fromkeys(("", "install", "check", "list", "cleanup", "dump"), "bundle"),
}
_BREW_FLAGS = _flag_set(
    "--cask --casks --formula --formulae -v --verbose -q --quiet -d --debug -f --force --greedy --zap "
    "--ignore-dependencies -s --build-from-source --HEAD --overwrite --json --installed --versions --full-name -1 "
    "-l --no-quarantine --adopt --fetch-HEAD --all --global --prune --display-times --force-bottle "
    "--only-dependencies --skip-cask-deps --no-upgrade --describe --tree --direct --eval-all --desc "
    "--prefix --cellar --repository --cache --env --caskroom")
_BREW_VALUED = _flag_set("--file --appdir")
_BREW_DRY = _flag_set("-n --dry-run")

# flatpak, snap -----------------------------------------------------------------------------------

_FLATPAK_VERBS: dict[str, object] = {
    "install": INSTALL, "update": UPGRADE, "upgrade": UPGRADE, "uninstall": UNINSTALL, "remove": UNINSTALL,
    "run": RUN, "repair": CHANGE, "override": CHANGE, "mask": CHANGE, "pin": CHANGE, "make-current": CHANGE,
    "remote-add": SOURCES, "remote-delete": SOURCES, "remote-modify": SOURCES,
    "list": QUERY, "info": QUERY, "search": LOOKUP, "remotes": QUERY, "remote-ls": LOOKUP, "remote-info": LOOKUP,
    "history": QUERY, "ps": QUERY, "documents": QUERY, "permissions": QUERY,
}
_FLATPAK_FLAGS = _flag_set(
    "-y --assumeyes --user --system --noninteractive -v --verbose --or-update --app --runtime --no-related "
    "--no-deps --reinstall --delete-data --unused --if-not-exists --bundle --all --show-details -d --columns")
_FLATPAK_VALUED = _flag_set("--installation --arch --from --branch --command")

_SNAP_VERBS: dict[str, object] = {
    "install": INSTALL, "refresh": UPGRADE, "remove": UNINSTALL, "revert": CHANGE, "run": RUN,
    "enable": CHANGE, "disable": CHANGE, "connect": CHANGE, "disconnect": CHANGE, "alias": CHANGE,
    "unalias": CHANGE, "set": CHANGE, "unset": CHANGE, "start": SERVICE, "stop": SERVICE, "restart": SERVICE,
    "list": QUERY, "info": LOOKUP, "find": LOOKUP, "search": LOOKUP, "connections": QUERY, "interfaces": QUERY,
    "services": QUERY, "changes": QUERY, "tasks": QUERY, "version": QUERY, "get": QUERY, "logs": QUERY,
    "warnings": QUERY, "aliases": QUERY,
}
_SNAP_FLAGS = _flag_set("--classic --devmode --dangerous --edge --beta --candidate --stable --purge --jailmode "
                        "--all --unicode --list --abs-time --no-wait")
_SNAP_VALUED = _flag_set("--channel --revision --color")

# pkg (FreeBSD, Termux) ---------------------------------------------------------------------------

_PKG_VERBS: dict[str, object] = {
    "install": INSTALL, "add": INSTALL, "reinstall": INSTALL, "upgrade": UPGRADE,
    "delete": UNINSTALL, "remove": UNINSTALL, "uninstall": UNINSTALL, "autoremove": UNINSTALL,
    "update": REFRESH, "clean": CHANGE, "lock": CHANGE, "unlock": CHANGE,
    "info": QUERY, "search": LOOKUP, "list-installed": QUERY, "list-all": LOOKUP, "show": LOOKUP, "query": QUERY,
    "audit": QUERY, "which": QUERY, "version": QUERY, "check": QUERY, "files": QUERY, "stats": QUERY,
}
_PKG_FLAGS = _flag_set("-y --yes -f --force -q --quiet -A --automatic -g --glob -x --regex -a --all -U --no-repo-update")
_PKG_VALUED = _flag_set("-r --repository -C -j --jail")
_PKG_DRY = _flag_set("-n --dry-run")

# winget, choco, scoop ----------------------------------------------------------------------------

_WINGET_SOURCE = {"add": SOURCES, "remove": SOURCES, "reset": SOURCES, "list": QUERY, "update": REFRESH,
                  "export": QUERY}
_WINGET_PIN = {"add": CHANGE, "remove": CHANGE, "reset": CHANGE, "list": QUERY}
_WINGET_VERBS: dict[str, object] = {
    "install": INSTALL, "add": INSTALL, "upgrade": UPGRADE, "update": UPGRADE,
    "uninstall": UNINSTALL, "remove": UNINSTALL, "rm": UNINSTALL, "repair": CHANGE,
    "list": QUERY, "ls": QUERY, "search": LOOKUP, "find": LOOKUP, "show": LOOKUP, "view": LOOKUP, "features": QUERY,
    "--info": QUERY, "source": _WINGET_SOURCE, "pin": _WINGET_PIN, "import": IMPORT, "export": QUERY,
}
_WINGET_FLAGS = _flag_set(
    "-e --exact -i --interactive -h --silent --accept-package-agreements --accept-source-agreements --force "
    "--all -r --recurse --include-unknown -u --unknown --disable-interactivity --ignore-security-hash "
    "--skip-dependencies --no-upgrade --wait --verbose-logs --verbose --purge --preserve --uninstall-previous "
    "--include-pinned --ignore-warnings --allow-reboot --open-logs")
_WINGET_VALUED = _flag_set(
    "--id --name --moniker -v --version -s --source --scope --override --custom -l --location -a --architecture "
    "--locale -o --log --output -q --query --header --count --tag --cmd --installer-type -m --manifest -i "
    "--import-file --product-code")

_CHOCO_VERBS: dict[str, object] = {
    "install": INSTALL, "upgrade": UPGRADE, "uninstall": UNINSTALL,
    "list": QUERY, "search": LOOKUP, "find": LOOKUP, "info": LOOKUP, "outdated": QUERY,
    "source": {"": QUERY, "list": QUERY, "add": SOURCES, "remove": SOURCES, "disable": SOURCES, "enable": SOURCES},
    "sources": {"": QUERY, "list": QUERY, "add": SOURCES, "remove": SOURCES, "disable": SOURCES,
                "enable": SOURCES},
    "pin": {"": QUERY, "list": QUERY, "add": CHANGE, "remove": CHANGE},
    "config": {"": QUERY, "list": QUERY, "get": QUERY, "set": CHANGE, "unset": CHANGE},
    "feature": {"": QUERY, "list": QUERY, "get": QUERY, "enable": CHANGE, "disable": CHANGE},
    "features": {"": QUERY, "list": QUERY, "get": QUERY, "enable": CHANGE, "disable": CHANGE},
}
_CHOCO_FLAGS = _flag_set(
    "-y --yes --confirm -f --force -x --forcedependencies --pre --prerelease --ignore-checksums --no-progress -r "
    "--limit-output -d --debug -v --verbose --all -a --allversions --exact -e -n --skippowershell -l --localonly "
    "--id-only --idonly --ignore-dependencies -i --includeprograms --side-by-side --allow-downgrade "
    "--fail-on-standard-error --use-system-powershell --require-checksums --not-silent")
_CHOCO_VALUED = _flag_set("--version -s --source --params --package-parameters --ia --install-arguments "
                          "--installargs --except --name --value -u --user -p --password --cache-location")
_CHOCO_DRY = _flag_set("--noop --whatif --what-if")

_SCOOP_VERBS: dict[str, object] = {
    "install": INSTALL, "update": UPGRADE, "uninstall": UNINSTALL, "cleanup": CHANGE, "hold": CHANGE,
    "unhold": CHANGE, "reset": CHANGE, "import": IMPORT,
    "list": QUERY, "search": LOOKUP, "info": LOOKUP, "status": QUERY, "which": QUERY, "home": LOOKUP, "cat": LOOKUP,
    "depends": LOOKUP, "prefix": QUERY, "checkup": QUERY, "export": QUERY,
    "bucket": {"": QUERY, "list": QUERY, "known": LOOKUP, "add": SOURCES, "rm": SOURCES},
    "cache": {"": QUERY, "show": QUERY, "rm": CHANGE},
}
_SCOOP_FLAGS = _flag_set("-g --global -k --no-cache -s --skip-hash-check --skip -u --no-update-scoop -i "
                         "--independent -p --purge -f --force -q --quiet --all")
_SCOOP_VALUED = _flag_set("--arch")


MANAGERS = (
    Manager(("apt", "apt-get", "aptitude"), _APT_VERBS, _APT_FLAGS, _APT_VALUED, _APT_DRY,
            installed=frozenset({"--installed", "--upgradable"})),
    Manager(("apt-cache",), _APT_CACHE_VERBS, _APT_FLAGS, _APT_VALUED),
    Manager(("dnf", "yum", "microdnf", "tdnf"), _DNF_VERBS, _DNF_FLAGS, _DNF_VALUED, _DNF_DRY),
    Manager(("zypper",), _ZYPPER_VERBS, _ZYPPER_FLAGS, _ZYPPER_VALUED, _ZYPPER_DRY),
    Manager(("apk",), _APK_VERBS, _APK_FLAGS, _APK_VALUED, _APK_DRY),
    Manager(("brew",), _BREW_VERBS, _BREW_FLAGS, _BREW_VALUED, _BREW_DRY, file_options={"--file": "read"},
            requires=frozenset({"install", "reinstall", "uninstall", "remove", "rm", "link", "ln", "unlink", "pin",
                                "unpin"}),
            queries=frozenset({"--prefix", "--cellar", "--repository", "--cache", "--env", "--caskroom"}),
            help_words=frozenset({"-h", "--help", "help", "--version", "-v"})),
    Manager(("flatpak",), _FLATPAK_VERBS, _FLATPAK_FLAGS, _FLATPAK_VALUED,
            help_words=frozenset({"-h", "--help", "--version"})),
    Manager(("snap",), _SNAP_VERBS, _SNAP_FLAGS, _SNAP_VALUED,
            requires=frozenset({"install", "remove", "revert", "enable", "disable"}), help_words=frozenset({"-h", "--help", "help",
                                                                                     "--version"})),
    Manager(("pkg",), _PKG_VERBS, _PKG_FLAGS, _PKG_VALUED, _PKG_DRY),
    Manager(("winget",), _WINGET_VERBS, _WINGET_FLAGS, _WINGET_VALUED, platform="windows", fold=True,
            alone={"upgrade": QUERY, "update": QUERY}, everything=frozenset({"--all", "-r", "--recurse"}),
            help_words=frozenset({"--help", "-?", "/?", "--version", "-v"}), package_options=("--id", "--name",
                                                                                         "-q", "--query"),
            file_options={"-o": "write", "--output": "write", "-i": "read", "--import-file": "read",
                          "--manifest": "read", "-m": "read", "--log": "write"}),
    Manager(("choco",), _CHOCO_VERBS, _CHOCO_FLAGS, _CHOCO_VALUED, _CHOCO_DRY, platform="windows", fold=True,
            help_words=frozenset({"-?", "/?", "--help", "-h", "help", "--version", "-v"})),
    Manager(("scoop",), _SCOOP_VERBS, _SCOOP_FLAGS, _SCOOP_VALUED, platform="windows", fold=True,
            alone={"update": REFRESH}, everything=frozenset({"--all"})),
)


# add-apt-repository ------------------------------------------------------------------------------

class AddAptRepository:
    """``add-apt-repository [-r] REPOSITORY``: adds (or removes) a
    package source: system.package-change."""
    names = frozenset({"add-apt-repository", "apt-add-repository"})

    def run(self, call: Invocation) -> CommandResult:
        words = [a.known for a in call.args]
        if any(w in ("-h", "--help") for w in words):
            return information(call)
        unknown = [w for w in words if w is not None and w.startswith("-") and w not in (
            "-y", "--yes", "-r", "--remove", "-n", "--no-update", "-s", "--enable-source", "-u", "--update",
            "-P", "--ppa", "-U", "--uri", "-C", "--component", "-L", "--login")]
        if unknown:
            return unmodeled_options(call, unknown)
        repositories = [a for a in call.args if not (a.known or "").startswith("-")]
        if not repositories:
            return broken(call, "no repository given")
        return _done(call, [_package("package-change", "package sources", repositories)])


# dpkg, rpm: the operation is an option -----------------------------------------------------------

_DPKG_INSTALL = {"-i", "--install", "--unpack"}
_DPKG_REMOVE = {"-r", "--remove", "-P", "--purge"}
_DPKG_CHANGE = {"--configure", "--set-selections", "--clear-selections", "--add-architecture",
                "--remove-architecture", "--triggers-only"}
_DPKG_QUERY = {"-l", "--list", "-L", "--listfiles", "-s", "--status", "-S", "--search", "--get-selections",
               "-V", "--verify", "-C", "--audit"}
# The catalog of available packages, the machine's architecture, two version strings: nothing installed.
_DPKG_LOOKUP = {"-p", "--print-avail", "--print-architecture", "--print-foreign-architectures",
                "--compare-versions"}
_DPKG_READS = {"-c", "--contents", "-I", "--info", "-f", "--field"}
_DPKG_FLAGS = {"-R", "--recursive", "-G", "-E", "-B", "--auto-deconfigure", "--no-triggers", "-a", "--pending",
               "--refuse-downgrade", "--skip-same-version", "-D", "--debug"}
_DPKG_VALUED = {"--admindir", "--root", "--instdir", "--log"}
_DPKG_DRY = {"--no-act", "--dry-run", "--simulate"}


class Dpkg:
    """``dpkg -i FILE.deb`` installs (the file is read), ``-r``/``-P``
    remove, ``--configure`` and the selections change; ``-l``, ``-L``,
    ``-s``, ``-S`` query; ``-c``/``-I`` read the file they name; ``-x FILE
    DIR`` extracts FILE into DIR. ``--force-*`` options are accepted."""
    names = frozenset({"dpkg"})

    def run(self, call: Invocation) -> CommandResult:
        operation: str | None = None
        operands: list[Arg] = []
        words = list(call.args)
        index = 0
        while index < len(words):
            arg, word = words[index], words[index].known
            index += 1
            if word is None or not word.startswith("-") or word == "-":
                operands.append(arg)
                continue
            if word in ("-h", "--help", "--version", "-?"):
                return information(call)
            if word in _DPKG_VALUED:
                index += 1
                continue
            if word.startswith("--force-") or word.startswith("--no-force-") or word.startswith(
                    tuple(f"{v}=" for v in _DPKG_VALUED)) or word in _DPKG_FLAGS:
                continue
            if word in _DPKG_DRY:
                operation = operation or "dry"
                if operation != "dry":
                    return _done(call, [packages_read()])
                continue
            if word in _DPKG_INSTALL | _DPKG_REMOVE | _DPKG_CHANGE | _DPKG_QUERY | _DPKG_LOOKUP | _DPKG_READS | \
                    {"-x", "--extract"}:
                if operation not in (None, "dry"):
                    return broken(call, "conflicting actions")
                dry = operation == "dry"
                operation = word
                if dry:
                    return _done(call, [packages_read()])
                continue
            return unmodeled_options(call, [word])
        if operation is None or operation == "dry":
            return broken(call, "need an action option") if operation is None else _done(call, [packages_read()])
        if any(a.known is not None and a.known in _DPKG_DRY for a in call.args):
            return _done(call, [packages_read()])
        if operation in _DPKG_QUERY:
            return _done(call, [packages_read()])
        if operation in _DPKG_LOOKUP:
            return _done(call, [])
        if operation in _DPKG_READS:
            return _done(call, [Effect(Action.READ, call.paths.target(a.text)) for a in operands[:1]])
        if operation in ("-x", "--extract"):
            if len(operands) < 2:
                return broken(call, "--extract needs .deb filename and directory arguments")
            return _done(call, [Effect(Action.READ, call.paths.target(operands[0].text)),
                                Effect(Action.WRITE, call.paths.target(operands[1].text),
                                       Value.opaque(TextKind.ANY, "files of a package"), recursive=None)])
        if not operands and operation not in ("--configure", "--clear-selections", "--set-selections"):
            return broken(call, f"{operation} needs at least one package")
        if operation in _DPKG_INSTALL:
            recursive = any(a.known in ("-R", "--recursive") for a in call.args)
            effects = [Effect(Action.READ, call.paths.target(a.text), recursive=True if recursive else None)
                       for a in operands]
            return _done(call, effects + [_package("package-install", "packages", operands)])
        if operation in _DPKG_REMOVE:
            return _done(call, [_package("package-uninstall", "packages", operands)])
        return _done(call, [_package("package-change", "packages", operands, operation)])


_RPM_FLAGS = set("vh") | {"--hash", "--nodeps", "--force", "--nosignature", "--nodigest", "--replacepkgs",
                          "--replacefiles", "--oldpackage", "--noscripts", "--percent", "--quiet", "--verbose",
                          "--allmatches", "--excludedocs", "--justdb", "--notriggers", "--info", "--list",
                          "--all", "--changelog", "--requires", "--provides", "--scripts", "--configfiles",
                          "--docfiles", "--state", "--dump", "--last", "--whatprovides", "--whatrequires",
                          "--file", "--package", "--group"}
_RPM_VALUED = {"--root", "--dbpath", "--queryformat", "--qf", "--define", "-D", "--prefix", "--relocate"}


class Rpm:
    """``rpm -i|-U|-F PACKAGE.rpm`` installs (files read, URLs
    downloaded), ``-e`` removes; ``-q`` queries (``-qp FILE`` reads FILE),
    ``-V`` verifies; ``--import KEY`` trusts a signing key (KEY is read:
    system.package-change), ``--rebuilddb`` changes the database;
    ``--test`` only checks."""
    names = frozenset({"rpm"})

    def run(self, call: Invocation) -> CommandResult:
        letters: set[str] = set()
        longs: set[str] = set()
        operands: list[Arg] = []
        words = list(call.args)
        index = 0
        while index < len(words):
            arg, word = words[index], words[index].known
            index += 1
            if word is None or not word.startswith("-") or word == "-":
                operands.append(arg)
                continue
            if word in ("--help", "--version", "-?", "--usage"):
                return information(call)
            name = word.partition("=")[0]
            if name in _RPM_VALUED:
                index += 0 if "=" in word else 1
                continue
            if word.startswith("--"):
                if word in _RPM_FLAGS or word in ("--install", "--upgrade", "--freshen", "--erase", "--query",
                                                  "--verify", "--import", "--rebuilddb", "--initdb", "--test",
                                                  "--reinstall", "--setperms", "--setugids", "--restore"):
                    longs.add(word)
                    continue
                return unmodeled_options(call, [word])
            cluster = set(word[1:])
            if not cluster <= set("iUFeqVvhalpdcsfR"):
                return unmodeled_options(call, [word])
            letters |= cluster
        query = "q" in letters or "--query" in longs
        if query or "V" in letters or "--verify" in longs:
            if "p" in letters or "--package" in longs:     # the package files named, not the database
                return _done(call, [Effect(Action.READ, call.paths.target(a.text)) for a in operands])
            return _done(call, [packages_read()])
        if "--test" in longs:
            return _done(call, [packages_read()])       # a simulation
        if "--import" in longs:
            if not operands:
                return broken(call, "--import needs a key file")
            return _done(call, [Effect(Action.READ, call.paths.target(a.text)) for a in operands if not (
                a.known or "").startswith(("http://", "https://"))] + _downloads(
                call, [a for a in operands if (a.known or "").startswith(("http://", "https://"))], runs_code=False)
                + [_package("package-change", "package signing keys", operands)])
        if "--rebuilddb" in longs or "--initdb" in longs or longs & {"--setperms", "--setugids", "--restore"}:
            return _done(call, [_package("package-change", "package database", operands)])
        if "e" in letters or "--erase" in longs:
            if not operands:
                return broken(call, "no packages given for erase")
            return _done(call, [_package("package-uninstall", "packages", operands)])
        if letters & set("iUF") or longs & {"--install", "--upgrade", "--freshen", "--reinstall"}:
            if not operands:
                return broken(call, "no packages given for install")
            return _done(call, _installing(call, operands))
        return broken(call, "no operation given")


MODELS = (*(ManagerModel(m) for m in MANAGERS), AddAptRepository(), Dpkg(), Rpm())
