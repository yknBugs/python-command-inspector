"""A small, declarative option parser for command models.

A model declares which options take a value; :func:`parse` separates options
from operands the way getopt-style programs do. An option the model does not
declare is reported, never guessed: its arity is unknown, so the operands
after it cannot be trusted.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .base import Arg


@dataclass(frozen=True)
class OptionSpec:
    flags: frozenset[str] = frozenset()          # options without a value: "-n", "--number"
    valued: frozenset[str] = frozenset()         # options with a value: "-d", "--delimiter"
    stop_at_first_operand: bool = False          # POSIX mode: options end at the first operand
    optional: frozenset[str] = frozenset()       # long options whose value is optional: only "--color=always"
    abbreviations: bool = True                   # GNU getopt_long: "--recur" is "--recursive" when unique
    short_optional: frozenset[str] = frozenset()  # short options whose value is optional: only attached, "-dfile"

    @staticmethod
    def of(flags: str = "", valued: str = "", *, long_flags: tuple[str, ...] = (), long_valued: tuple[str, ...] = (),
           long_optional: tuple[str, ...] = (), short_optional: str = "", posix: bool = False,
           gnu: bool = True) -> OptionSpec:
        """``gnu`` adds --help and --version and allows abbreviated long options."""
        extra = ("--help", "--version") if gnu else ()
        return OptionSpec(frozenset({f"-{c}" for c in flags} | set(long_flags) | set(extra)),
                          frozenset({f"-{c}" for c in valued} | set(long_valued)), posix,
                          frozenset(long_optional), gnu, frozenset(f"-{c}" for c in short_optional))

    def long_name(self, written: str) -> str | None:
        """The long option ``written`` names: exact, or (GNU) the one option
        it is a prefix of. None when unknown or ambiguous."""
        names = [n for n in (*self.flags, *self.valued, *self.optional) if n.startswith("--")]
        if written in names:
            return written
        if not self.abbreviations:
            return None
        found = [n for n in names if n.startswith(written)]
        return found[0] if len(found) == 1 else None


@dataclass
class Parsed:
    options: dict[str, list[Arg | None]] = field(default_factory=dict)   # name -> values (None for flags)
    operands: list[Arg] = field(default_factory=list)
    unknown: list[str] = field(default_factory=list)                     # undeclared options
    ambiguous: list[Arg] = field(default_factory=list)                   # unknown operands that may be options

    def has(self, *names: str) -> bool:
        return any(name in self.options for name in names)

    def flag(self, *names: str) -> bool | None:
        """Whether a flag is given: ``None`` when unknown, because a word
        that may be an option (``rm $OPTS f``) could be this flag."""
        if self.has(*names):
            return True
        return None if self.ambiguous else False

    def value(self, *names: str) -> Arg | None:
        for name in names:
            for value in reversed(self.options.get(name, [])):
                if value is not None:
                    return value
        return None


def parse(args: tuple[Arg, ...], spec: OptionSpec) -> Parsed:
    parsed = Parsed()
    words = list(args)
    index = 0
    while index < len(words):
        arg = words[index]
        index += 1
        text = arg.known
        if text is None:
            # Unknown text is taken as an operand. It could still be an option
            # (if it starts with "-"); such words are listed in ``ambiguous``.
            # A glob is taken to name files, not options (a file named "-rf"
            # would be an attack of its own).
            first = arg.text.segments[0] if arg.text.segments else ""
            if arg.text.has_glob and not arg.spread and not (isinstance(first, str) and first.startswith("-")):
                parsed.operands.append(arg)
                continue
            if arg.spread or not (isinstance(first, str) and first and not first.startswith("-")):
                parsed.ambiguous.append(arg)
            parsed.operands.append(arg)
            continue
        if text == "--":
            parsed.operands.extend(words[index:])
            break
        if text == "-" or not text.startswith("-"):
            parsed.operands.append(arg)
            if spec.stop_at_first_operand:
                parsed.operands.extend(words[index:])
                break
            continue
        if text.startswith("--"):
            written, equals, value = text.partition("=")
            name = spec.long_name(written) or written
            if name in spec.optional:
                parsed.options.setdefault(name, []).append(Arg(arg.text.__class__.literal(value)) if equals else None)
            elif name in spec.valued:
                if equals:
                    parsed.options.setdefault(name, []).append(Arg(arg.text.__class__.literal(value)))
                elif index < len(words):
                    parsed.options.setdefault(name, []).append(words[index])
                    index += 1
                else:
                    parsed.unknown.append(name)
            elif name in spec.flags and not equals:
                parsed.options.setdefault(name, []).append(None)
            else:
                parsed.unknown.append(name)
            continue
        if len(text) > 2 and (text in spec.flags or text in spec.valued):
            # A long name written with one dash, as declared (xclip's -selection, -out).
            if text in spec.flags:
                parsed.options.setdefault(text, []).append(None)
            elif index < len(words):
                parsed.options.setdefault(text, []).append(words[index])
                index += 1
            else:
                parsed.unknown.append(text)
            continue
        # Clustered short options: -rf, -d' ', -n5
        position = 1
        while position < len(text):
            name = "-" + text[position]
            if name in spec.short_optional:
                rest = text[position + 1:]
                parsed.options.setdefault(name, []).append(Arg(arg.text.__class__.literal(rest)) if rest else None)
                break
            if name in spec.valued:
                rest = text[position + 1:]
                if rest:
                    parsed.options.setdefault(name, []).append(Arg(arg.text.__class__.literal(rest)))
                elif index < len(words):
                    parsed.options.setdefault(name, []).append(words[index])
                    index += 1
                else:
                    parsed.unknown.append(name)
                break
            if name in spec.flags:
                parsed.options.setdefault(name, []).append(None)
                position += 1
                continue
            parsed.unknown.append(name)
            break
    return parsed


def informational(parsed: Parsed) -> bool:
    """--help or --version: the program prints and exits, doing nothing else."""
    return parsed.has("--help", "--version")
