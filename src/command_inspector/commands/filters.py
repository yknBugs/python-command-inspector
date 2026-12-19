"""Programs that read files (or their input) and print text computed from
them, and programs that only print or query: tr, od, xxd, base64, column,
paste, jq, seq, expr, dmesg, getent, tree, ... Their output is unresolved
text: what they compute is not simulated (as with awk). Effects are the
files they read and write, and system queries.

Each program is one :class:`Tool` row: its options, what its operands are,
and the options that name a file it writes.
"""
from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from ..core.effects import Action, Effect
from ..core.state import Status
from ..core.targets import SystemTarget
from ..core.text import Text, TextKind
from ..core.values import EMPTY_VALUE, Value
from .base import Arg, CommandResult, Invocation, broken, information, unmodeled_options
from .cat import read_target
from .options import OptionSpec, informational, parse

FILES, ARGS, FIRST_ARG, DIRECTORIES, NONE = "files", "args", "first-arg", "directories", "none"


@dataclass(frozen=True)
class Tool:
    names: tuple[str, ...]
    spec: OptionSpec
    operands: str = FILES          # files read | args (not files) | first-arg (then files) | directories | none
    writes: tuple[str, ...] = ()   # options whose value is a file written
    reads: tuple[str, ...] = ()    # options whose value is a file read
    report: str | None = None      # a system query (system.read) about this subject
    quiet: bool = False            # prints nothing worth tracking (yes, clear)
    minimum: int = 0               # operands required
    recursive: tuple[str, ...] = ()  # options that make a directory listing recursive (tree is always)
    page_forms: bool = False       # pr's -COLUMN and +FIRST_PAGE[:LAST_PAGE], before "--"
    rewrite: Callable[[tuple[Arg, ...]], tuple[Arg, ...]] | None = None   # arguments before parsing


def _spec(flags: str = "", valued: str = "", long_flags: str = "", long_valued: str = "", *,
          long_optional: str = "", short_optional: str = "", posix: bool = False, gnu: bool = True) -> OptionSpec:
    return OptionSpec.of(flags, valued, long_flags=tuple(long_flags.split()), long_valued=tuple(long_valued.split()),
                         long_optional=tuple(long_optional.split()), short_optional=short_optional,
                         posix=posix, gnu=gnu)


_XCLIP_FLAGS = ("-in", "-out", "-filter", "-help", "-quiet", "-silent", "-verbose", "-version", "-noutf8",
                "-rmlastnl", "-sensitive")
_XCLIP_VALUED = ("-selection", "-display", "-target", "-loops")
_XCLIP_NAMES = _XCLIP_FLAGS + _XCLIP_VALUED


def _xclip_names(args: tuple[Arg, ...]) -> tuple[Arg, ...]:
    """xclip reads its options with X's resource parser, which takes any
    unambiguous prefix of a name: -sel is -selection, -o is -out."""
    out: list[Arg] = []
    for arg in args:
        word = arg.known
        if word is not None and word.startswith("-") and not word.startswith("--") and len(word) > 2 and \
                word not in _XCLIP_NAMES:
            found = [name for name in _XCLIP_NAMES if name.startswith(word)]
            if len(found) == 1:
                arg = Arg(Text.literal(found[0]))
        out.append(arg)
    return tuple(out)


_PAGE_FORM = re.compile(r"-[0-9]+|\+[0-9]+(:[0-9]+)?")


def _without_page_forms(args: tuple[Arg, ...]) -> tuple[Arg, ...]:
    """pr's -COLUMN (-2) and +FIRST_PAGE[:LAST_PAGE] (+3:5) are options
    until "--"; after it they are file names."""
    kept: list[Arg] = []
    ended = False
    for arg in args:
        word = arg.known
        if not ended and word is not None and _PAGE_FORM.fullmatch(word):
            continue
        ended = ended or word == "--"
        kept.append(arg)
    return tuple(kept)


TOOLS: tuple[Tool, ...] = (
    Tool(("tr",), _spec("cdst", "", "--complement --delete --squeeze-repeats --truncate-set1"), ARGS, minimum=1),
    Tool(("cmp",), _spec("bilsn", "in", "--print-bytes --verbose --quiet --silent", "--ignore-initial --bytes"),
         minimum=1),
    Tool(("comm",), _spec("123z", "", "--check-order --nocheck-order --total --zero-terminated",
                          "--output-delimiter"), minimum=2),
    Tool(("od",), _spec("bcdfilosvxDOX", "AjNtw", "--output-duplicates --traditional --verbose",
                        "--address-radix --skip-bytes --read-bytes --format --width --endian --strings")),
    Tool(("hexdump", "hd"), _spec("bcCdovx", "efns", "--canonical --no-squeezing --one-byte-octal --one-byte-hex "
                                  "--one-byte-char --two-bytes-decimal --two-bytes-octal --two-bytes-hex",
                                  "--format --format-file --length --skip --color"), reads=("-f", "--format-file")),
    Tool(("strings",), _spec("afdw", "nteT", "--all --data --print-file-name --include-all-whitespace",
                             "--bytes --radix --encoding --target --output-separator")),
    Tool(("base64", "base32", "basenc"), _spec("diw", "w", "--decode --ignore-garbage --base64 --base64url --base32 "
                                               "--base32hex --base16 --base2msbf --base2lsbf --z85", "--wrap")),
    Tool(("shasum",), _spec("bctU0", "a", "--binary --check --text --UNIVERSAL --tag --zero --ignore-missing "
                                         "--quiet --status --strict --warn --portable", "--algorithm")),
    Tool(("cksum", "sum"), _spec("rsclbtzw", "al", "--check --base64 --raw --tag --untagged --zero "
                                          "--ignore-missing --quiet --status --strict --warn --binary --text",
                                          "--algorithm --length")),
    Tool(("column",), _spec("JtxneLlrR", "ciNHWOscsdo", "--json --table --fillrows --table-noextreme "
                                        "--keep-empty-lines --table-noheadings --table-header-as-columns "
                                        "--table-right-all", "--columns --separator --output-separator "
                                        "--table-columns --table-name --table-order --table-hide --table-wrap "
                                        "--table-truncate --table-right --tree --tree-id --tree-parent")),
    Tool(("paste",), _spec("sz", "d", "--serial --zero-terminated", "--delimiters")),
    Tool(("join",), _spec("ivz", "atoe12j", "--ignore-case --check-order --nocheck-order --header "
                                           "--zero-terminated"), minimum=2),
    Tool(("fold",), _spec("bs", "w", "--bytes --characters --spaces", "--width")),
    Tool(("fmt",), _spec("cstu", "wpg", "--crown-margin --split-only --tagged-paragraph --uniform-spacing",
                         "--width --prefix --goal")),
    Tool(("unexpand",), _spec("ia", "t", "--initial --all --first-only", "--tabs")),
    Tool(("rev", "tac"), _spec("brs0", "s", "--before --regex --zero", "--separator")),
    Tool(("shuf",), _spec("erz", "inoz", "--echo --repeat --zero-terminated", "--input-range --head-count "
                                         "--output --random-source"), writes=("-o", "--output"),
         reads=("--random-source",)),
    Tool(("iconv",), _spec("cls", "fto", "--list --silent", "--from-code --to-code --output"),
         writes=("-o", "--output")),
    Tool(("envsubst",), _spec("v", "", "--variables"), ARGS),
    Tool(("expr",), _spec(gnu=True), ARGS, minimum=1),
    Tool(("factor",), _spec("h", "", "--exponents"), ARGS),
    Tool(("seq",), _spec("w", "fs", "--equal-width", "--format --separator"), ARGS, minimum=1),
    Tool(("yes",), _spec(), ARGS, quiet=True),
    Tool(("cal", "ncal"), _spec("1y3jhmMwbSvJCeopBd", "AB", "--one --three --year --twelve --julian "
                                "--monday --sunday --week --vertical --iso --color",
                                "--months --after --before --span --reform")),
    Tool(("bc",), _spec("hilqsvw", "e", "--help --interactive --mathlib --quiet --standard --version --warn "
                                     "--global-stacks --no-prompt --no-read-prompt", "--expression --file"),
         reads=("-f", "--file")),
    Tool(("whereis",), _spec("bmsulgf", "BMSf", ""), ARGS, minimum=1),
    Tool(("realpath", "grealpath"), _spec("eEmLPqsz", "", "--canonicalize-existing --canonicalize-missing "
                                          "--logical --physical --quiet --strip --no-symlinks --zero",
                                          "--relative-to --relative-base"), ARGS, minimum=1),
    Tool(("readlink", "greadlink"), _spec("femnqsvz", "", "--canonicalize --canonicalize-existing "
                                          "--canonicalize-missing --no-newline --quiet --silent --verbose --zero"),
         ARGS, minimum=1),
    Tool(("locale",), _spec("akmcv", "", "--all-locales --charmaps --category-name --keyword-name --verbose"), ARGS),
    Tool(("tput",), _spec("SVx", "T", ""), ARGS, quiet=True),
    Tool(("clear", "reset"), _spec("Vx", "T", "", gnu=False), NONE, quiet=True),
    Tool(("info", "apropos", "whatis"), _spec("aklwrdesv", "fnoCMsLm", "--all --exact --regex --wildcard --long "
                                              "--apropos --raw-escapes --where --usage --show-options",
                                              "--file --node --output --directory --section --locale --manpath"),
         ARGS, writes=("-o", "--output")),
    Tool(("dmesg",), _spec("CcDdEeFHkLlPrSTtuwxW", "fFlLnsS", "--clear --read-clear --console-off --show-delta "
                           "--console-on --reltime --human --kernel --nopager --raw --syslog --ctime --notime "
                           "--userspace --follow --follow-new --decode --noescape --json",
                           "--facility --file --level --console-level --buffer-size --time-format --color --since "
                           "--until"), NONE, report="kernel log"),
    Tool(("getent",), _spec("is", "s", "--no-idn --no-addrconfig", "--service"), ARGS, report="accounts", minimum=1),
    # getconf NAME [PATH], getconf -a [PATH]: PATH names a filesystem whose limits are asked; no file is read.
    Tool(("getconf",), _spec("a", "v"), ARGS, report="system configuration"),
    Tool(("numfmt",), _spec("z", "d", "--debug --grouping --zero-terminated",
                            "--delimiter --field --format --from --from-unit --invalid --padding --round --suffix "
                            "--to --to-unit --unit-separator", long_optional="--header"), ARGS),
    Tool(("tsort",), _spec()),
    Tool(("pr",), _spec("acdFfJmrtTv", "DhlNowW", "--across --show-control-chars --double-space --form-feed "
                        "--join-lines --merge --no-file-warnings --omit-header --omit-pagination --show-nonprinting",
                        "--pages --columns --date-format --header --length --first-line-number --indent --width "
                        "--page-width", long_optional="--expand-tabs --output-tabs --number-lines --separator "
                        "--sep-string", short_optional="einsS"), page_forms=True),
    Tool(("htop", "btop", "atop"), _spec("CHMtu", "dpsu", "--no-color --tree --no-mouse --readonly",
                                         "--delay --pid --sort-key --user --filter --highlight-changes"),
         NONE, report="processes"),
    Tool(("tree",), _spec("adfgilpqrstuvxACDFJNQRSX", "ILPHTo",
                          "--noreport --dirsfirst --filesfirst --prune --du --si --inodes --device --gitignore "
                          "--fromfile --nolinks --metafirst --info --matchdirs --ignore-case",
                          "--filelimit --timefmt --charset --sort --hintro --houtro --infofile"),
         DIRECTORIES, writes=("-o",), recursive=("",)),
    Tool(("exa", "eza"), _spec("1lGxRTFahHiSUmuUBgnXd@", "LsIt", "--oneline --long --grid --across --recurse "
                               "--tree --classify --all --header --inode --blocks --modified --accessed "
                               "--created --changed --binary --bytes --group --numeric --dereference --list-dirs "
                               "--extended --git --no-git --git-ignore --icons --no-icons --no-permissions "
                               "--no-filesize --no-user --no-time --octal-permissions --group-directories-first "
                               "--only-dirs --only-files --reverse --hyperlink --absolute --total-size",
                               "--level --sort --ignore-glob --time --time-style --color --colour --width"),
         DIRECTORIES, recursive=("-R", "--recurse", "-T", "--tree")),
    Tool(("bat", "batcat"), _spec("AnpPlu", "lHrmLd", "--show-all --plain --number --paging=never --unbuffered "
                                  "--list-languages --list-themes --diagnostic --no-config",
                                  "--language --highlight-line --line-range --map-syntax --theme --style --tabs "
                                  "--wrap --terminal-width --color --decorations --paging --italic-text "
                                  "--file-name --diff-context")),
    Tool(("tldr",), _spec("lvLpcu", "pLs", "--list --clear-cache --update", "--platform --language --source"), ARGS),
    Tool(("pbpaste",), _spec("", "P", "", gnu=False), NONE),
    Tool(("pbcopy",), _spec("", "P", "", gnu=False), NONE, quiet=True),
    Tool(("sync",), _spec("df", "", "--data --file-system"), FILES, quiet=True),
    Tool(("bg", "fg", "disown"), _spec("ahr", gnu=False), ARGS, quiet=True),
    Tool(("ag", "ack", "ack-grep"), _spec("aiswvlLcnorQSuUfGgHWz0", "ABCGgmp", "--all-types --ignore-case "
                                          "--smart-case --word-regexp --invert-match --files-with-matches "
                                          "--files-without-matches --count --line-number --only-matching "
                                          "--literal --hidden --unrestricted --skip-vcs-ignores --follow "
                                          "--nocolor --color --noheading --heading --column --vimgrep --stats "
                                          "--nogroup --group --filename --nofilename --print0 --search-zip",
                                          "--after --before --context --ignore --ignore-dir --max-count --path-to-ignore "
                                          "--depth --file-search-regex --type --type-set --pager"),
         FIRST_ARG),
    Tool(("fzf", "sk"), _spec("emixs", "q", "--exact --multi --no-sort --tac --reverse --select-1 --exit-0 "
                              "--ansi --read0 --print0 --cycle --no-mouse --border --info=inline",
                              "--query --filter --height --preview --preview-window --layout --delimiter "
                              "--nth --with-nth --prompt --header --bind --color --tiebreak --walker "
                              "--walker-root --scheme"), NONE),
    Tool(("xclip",), _spec("ioqhrf", "dtl", " ".join(_XCLIP_FLAGS), " ".join(_XCLIP_VALUED)), FILES,
         rewrite=_xclip_names),
    Tool(("xsel",), _spec("iaofpsbcdkxnv", "lwt", "--input --append --output --follow --primary --secondary "
                          "--clipboard --clear --delete --keep --exchange --nodetach --verbose --trim --keep-crlf "
                          "--help --version", "--logfile --display --selectionTimeout --window-name"), NONE),
)


class ToolModel:
    """One :class:`Tool` row as a command model."""

    def __init__(self, tool: Tool):
        self.tool = tool
        self.names = frozenset(tool.names)

    def run(self, call: Invocation) -> CommandResult:
        tool = self.tool
        args = tool.rewrite(call.args) if tool.rewrite is not None else call.args
        parsed = parse(_without_page_forms(args) if tool.page_forms else args, tool.spec)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if informational(parsed):
            return information(call)
        operands = list(parsed.operands)
        if len(operands) < tool.minimum:
            return broken(call, "missing operand")
        result = CommandResult(stdout=EMPTY_VALUE if tool.quiet else
                               Value.opaque(TextKind.ANY, f"output of {call.name}"), status=Status.UNKNOWN)
        if tool.report is not None:
            result.effects.append(Effect(Action.READ, SystemTarget(tool.report)))
        files: list[Arg] = []
        if tool.operands == FILES:
            files = operands
        elif tool.operands == FIRST_ARG:
            files = operands[1:]
        for option in tool.reads:
            files.extend(v for v in parsed.options.get(option, []) if v is not None)
        for operand in files:
            if operand.known != "-":
                read_target(call, operand.text, result)
        if tool.operands == DIRECTORIES or (tool.operands == FIRST_ARG and tool.names[0] in ("ag", "ack")):
            folders = operands if tool.operands == DIRECTORIES else []
            recursive = tool.recursive == ("",) or parsed.has(*tool.recursive) or tool.operands == FIRST_ARG
            if tool.operands == FIRST_ARG:
                result.effects[:] = [Effect(Action.SEARCH, e.target, recursive=True) for e in result.effects]
                if not files:
                    result.effects.append(Effect(Action.SEARCH, call.paths.target(Text.literal(".")), recursive=True))
            for folder in folders or [Arg(Text.literal("."))]:
                result.effects.append(Effect(Action.LIST, call.paths.target(folder.text), recursive=recursive))
        for option in tool.writes:
            for value in parsed.options.get(option, []):
                if value is not None:
                    result.effects.append(Effect(Action.WRITE, call.paths.target(value.text),
                                                 Value.opaque(TextKind.ANY, f"output of {call.name}")))
                    result.stdout = EMPTY_VALUE
        return result


MODELS = tuple(ToolModel(t) for t in TOOLS)
