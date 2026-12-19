"""``diff``, ``sort``, ``uniq``: read files and write text computed from
them. They report nothing by themselves; the files they read and write are
file effects (``sort -o FILE``, ``uniq IN OUT``)."""
from __future__ import annotations

from ..core.effects import Action, Effect, Reach
from ..core.state import Status
from ..core.text import Opaque, Text, TextKind
from ..core.values import EMPTY_VALUE, Value
from .base import CodeRun, CommandResult, Invocation, broken, information, unmodeled_options
from .cat import listed_names, read_target
from .options import OptionSpec, parse


def _status(statuses: set[Status]) -> Status:
    if statuses <= {Status.SUCCESS}:
        return Status.SUCCESS
    return Status.FAILURE if statuses == {Status.FAILURE} else Status.UNKNOWN


_DIFF = OptionSpec.of(
    "abBcdeEfilnNpPqrsStTuvwyZ", "CDFILSUWxX",
    long_flags=("--normal", "--brief", "--report-identical-files", "--context", "--unified", "--ed", "--rcs",
                "--side-by-side", "--left-column", "--suppress-common-lines", "--show-c-function",
                "--expand-tabs", "--initial-tab", "--recursive", "--no-dereference", "--new-file",
                "--unidirectional-new-file", "--ignore-file-name-case", "--no-ignore-file-name-case", "--text",
                "--strip-trailing-cr", "--ignore-case", "--ignore-tab-expansion", "--ignore-trailing-space",
                "--ignore-space-change", "--ignore-all-space", "--ignore-blank-lines", "--minimal",
                "--speed-large-files", "--suppress-blank-empty", "--paginate", "--color"),
    long_valued=("--show-function-line", "--label", "--width", "--tabsize", "--exclude", "--exclude-from",
                 "--starting-file", "--from-file", "--to-file", "--ignore-matching-lines", "--ifdef",
                 "--old-group-format", "--new-group-format", "--unchanged-group-format", "--changed-group-format",
                 "--line-format", "--old-line-format", "--new-line-format", "--unchanged-line-format",
                 "--horizon-lines"),
    long_optional=("--context", "--unified", "--color"))


class Diff:
    """GNU ``diff [OPTIONS] FILE1 FILE2`` (or ``--from-file``/``--to-file``
    with several): read both; ``-r`` compares directory trees."""
    names = frozenset({"diff"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _DIFF)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("--help", "--version", "-v"):
            return information(call)
        names = [a.text for a in parsed.operands]
        for option in ("--from-file", "--to-file"):
            names += [v.text for v in parsed.options.get(option, []) if v is not None]
        if len(names) < 2 and not (parsed.has("--from-file", "--to-file") and names):
            return broken(call, "missing operand")
        recursive = parsed.has("-r", "--recursive")
        result = CommandResult(stdout=Value.opaque(TextKind.ANY, "differences"), status=Status.UNKNOWN)
        for name in [v for o in ("-X", "--exclude-from") for v in parsed.options.get(o, []) if v is not None]:
            result.effects.append(Effect(Action.READ, call.paths.target(name.text)))
        for name in names:
            if name.known == "-":
                continue
            result.effects.append(Effect(Action.READ, call.paths.target(name), recursive=recursive))
        return result


_SORT = OptionSpec.of(
    "bdfgiMhnRrVcCmsuz", "kotTS",
    long_flags=("--ignore-leading-blanks", "--dictionary-order", "--ignore-case", "--general-numeric-sort",
                "--ignore-nonprinting", "--month-sort", "--human-numeric-sort", "--numeric-sort", "--random-sort",
                "--reverse", "--version-sort", "--merge", "--stable", "--unique", "--zero-terminated", "--debug"),
    long_valued=("--key", "--output", "--field-separator", "--temporary-directory", "--buffer-size",
                 "--parallel", "--batch-size", "--random-source", "--files0-from", "--compress-program", "--sort"),
    long_optional=("--check",))


class Sort:
    """``sort [OPTIONS] [FILE...]``: the lines of the files (or input),
    sorted, on standard output or into ``-o FILE`` (not when an input
    cannot be read). ``-T DIR`` possibly writes temporary files in DIR.
    ``-c`` only checks.
    Known text sorted plainly (no keys, ``-r``, ``-u``) stays known."""
    names = frozenset({"sort"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _SORT)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("--help", "--version"):
            return information(call)
        result = CommandResult()
        statuses: set[Status] = set()
        for value in parsed.options.get("--random-source", []):
            if value is not None and value.known != "-":
                result.effects.append(Effect(Action.READ, call.paths.target(value.text)))
        listed = [name for value in parsed.options.get("--files0-from", []) if value is not None
                  for name in listed_names(call, value, result, call.limits.arguments)]
        program = parsed.value("--compress-program")
        if program is not None:
            result.runs.append(CodeRun(program.known, certain=False) if program.known is not None else
                               CodeRun("\"$1\"", positional=(Value.of(program.text),), language="bash",
                                       certain=False))
        contents: list[Value] = []
        for operand in parsed.operands or []:
            if operand.known == "-":
                contents.append(call.stdin)
                continue
            content, status = read_target(call, operand.text, result)
            contents.append(content)
            statuses.add(status)
        for name in listed:                     # the files --files0-from names, sorted with the rest
            content, status = read_target(call, name, result)
            contents.append(content)
            statuses.add(status)
        if not parsed.operands and not parsed.has("--files0-from"):
            contents.append(call.stdin)
        for value in parsed.options.get("-T", []) + parsed.options.get("--temporary-directory", []):
            if value is not None:
                # Temporary files for input too large for memory: possible, with names sort picks.
                temporary = value.text + Text(("/", Opaque(TextKind.SAFE, "a temporary file of sort")))
                result.effects.append(Effect(Action.WRITE, call.paths.target(temporary),
                                             Value.opaque(TextKind.ANY, "sorted runs"), reach=Reach.POSSIBLE))
        if parsed.has("-c", "-C", "--check"):
            result.status = Status.UNKNOWN
            return result
        output = _sorted(contents, parsed, call)
        destination = parsed.value("-o", "--output")
        if Status.FAILURE in statuses:
            # sort writes its output only after reading every input.
            result.status = Status.FAILURE
            return result
        if destination is not None:
            result.effects.append(Effect(Action.WRITE, call.paths.target(destination.text), output))
        else:
            result.stdout = output
        result.status = _status(statuses)
        return result


def _sorted(contents: list[Value], parsed, call: Invocation) -> Value:  # type: ignore[no-untyped-def]
    plain = set(parsed.options) <= {"-r", "--reverse", "-u", "--unique", "-o", "--output"}
    texts = []
    for content in contents:
        if content.single is None or content.single.known is None:
            return Value.opaque(TextKind.ANY, "sorted lines")
        texts.append(content.single.known)
    if not plain:
        return Value.opaque(TextKind.ANY, "sorted lines")
    lines = [line for text in texts for line in text.splitlines()]
    lines = sorted(set(lines) if parsed.has("-u", "--unique") else lines, reverse=parsed.has("-r", "--reverse"))
    return Value.literal("".join(line + "\n" for line in lines))


_UNIQ = OptionSpec.of("cdDiuz", "fsw", long_flags=("--count", "--repeated", "--ignore-case", "--unique",
                                                   "--zero-terminated"),
                      long_valued=("--skip-fields", "--skip-chars", "--check-chars"),
                      long_optional=("--all-repeated", "--group"))


class Uniq:
    """``uniq [OPTIONS] [INPUT [OUTPUT]]``: adjacent repeated lines merged,
    from INPUT (or the input) to OUTPUT (or standard output)."""
    names = frozenset({"uniq"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _UNIQ)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("--help", "--version"):
            return information(call)
        if len(parsed.operands) > 2:
            return broken(call, f"extra operand '{parsed.operands[2].describe()}'")
        result = CommandResult()
        status = Status.SUCCESS
        if parsed.operands and parsed.operands[0].known != "-":
            content, status = read_target(call, parsed.operands[0].text, result)
        else:
            content = call.stdin
        output = Value.opaque(TextKind.ANY, "unique lines")
        if not parsed.options and content.single is not None and content.single.known is not None:
            lines = content.single.known.splitlines()
            kept = [line for index, line in enumerate(lines) if index == 0 or lines[index - 1] != line]
            output = Value.literal("".join(line + "\n" for line in kept))
        if status is Status.FAILURE:
            result.status = status                  # uniq opens OUTPUT only after INPUT
            return result
        if len(parsed.operands) == 2 and parsed.operands[1].known != "-":
            result.effects.append(Effect(Action.WRITE, call.paths.target(parsed.operands[1].text), output))
            result.stdout = EMPTY_VALUE
        else:
            result.stdout = output
        result.status = status
        return result

