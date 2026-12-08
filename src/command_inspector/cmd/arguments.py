"""How a parsed CMD command's text becomes arguments.

CMD hands a command its raw tail, and who splits it decides the arguments:

* **Internal commands** (``rd``, ``del``, ``copy``, ...) split it themselves.
  Backslash is never an escape in CMD.
* **External programs** get a Windows command line. Most split it with the
  C runtime's rules, where ``\\"`` *is* an escaped quote
  (:func:`windows_argv`). The same text can mean different arguments to
  ``rd`` and to ``python.exe``.
* **cmd /c** takes the rest of its command line as a new CMD line, after
  its own quote rule (:func:`cmd_invocation`).

The model of how ``rd``/``del``/``md`` split paths is :func:`path_arguments`.
"""
from __future__ import annotations

from dataclasses import dataclass

DELIMITERS = frozenset(" \t;,=\x0b\x0c\xff")

# CMD's internal commands. These are part of the language, not policy.
INTERNAL_COMMANDS = frozenset({
    "assoc", "break", "call", "cd", "chdir", "cls", "color", "copy", "date", "del", "dir", "dpath", "echo",
    "endlocal", "erase", "exit", "for", "ftype", "goto", "if", "keys", "md", "mkdir", "mklink", "move", "path",
    "pause", "popd", "prompt", "pushd", "rd", "rem", "ren", "rename", "rmdir", "set", "setlocal", "shift",
    "start", "time", "title", "type", "ver", "verify", "vol",
})


def split_tail(tail: str) -> list[str]:
    """Tokens separated by CMD delimiters outside quotes; quotes kept."""
    tokens, current, quoted = [], [], False
    for c in tail:
        if c == '"':
            quoted = not quoted
        elif c in DELIMITERS and not quoted:
            if current:
                tokens.append("".join(current))
                current = []
            continue
        current.append(c)
    if current:
        tokens.append("".join(current))
    return tokens


@dataclass(frozen=True, slots=True)
class PathArgument:
    text: str
    quoted: bool


def path_arguments(tail: str) -> list[PathArgument]:
    """Path operands as ``rd``, ``rmdir``, ``del``, ``erase``, ``md`` and
    ``mkdir`` read them: delimiters separate operands outside quotes, and a
    quote both starts and ends an operand. So ``\\"C:\\x\\"`` is two
    operands, ``\\`` (the root of the current drive) and ``C:\\x\\``.

    This is how agents' ``rd /s /q \\"D:\\dir\\"`` commands deleted whole
    drives (reported on the Cursor and Google AI developer forums). The
    exact rule for text glued to a quote on both sides is not documented;
    splitting at every quote reports the root deletion the reports show."""
    operands, current, quoted = [], [], False
    for c in tail:
        if quoted:
            if c == '"':
                operands.append(PathArgument("".join(current), True))
                current, quoted = [], False
            else:
                current.append(c)
            continue
        if c == '"':
            if current:
                operands.append(PathArgument("".join(current), False))
                current = []
            quoted = True
        elif c in DELIMITERS:
            if current:
                operands.append(PathArgument("".join(current), False))
                current = []
        else:
            current.append(c)
    if quoted:
        operands.append(PathArgument("".join(current), True))
    elif current:
        operands.append(PathArgument("".join(current), False))
    return operands


def internal_command(token: str) -> tuple[str, str] | None:
    """The internal command a command token runs, and the part of the token
    that becomes the start of its arguments (``echo.`` runs ``echo`` with
    ``.``; ``cd..`` runs ``cd`` with ``..``). None for an external command.

    Phase 7.1 of the parser model; it ignores the rare case where the text
    before ``.``, ``\\`` or ``:`` names an existing file."""
    if token.startswith('"'):
        return None
    lowered = token.lower()
    if lowered in INTERNAL_COMMANDS:
        return lowered, ""
    for stops in ("+/[] \t,;=", ".\\:"):
        cut = next((i for i, c in enumerate(token) if c in stops), None)
        if cut is not None and lowered[:cut] in INTERNAL_COMMANDS:
            return lowered[:cut], token[cut:]
    return None


def windows_argv(command_line: str) -> list[str]:
    """Arguments as the Microsoft C runtime (2008 and later) splits a command
    line. The program name ends at the first space outside quotes and takes
    no escapes; afterwards ``2n`` backslashes before ``"`` are ``n``
    backslashes and a quote toggle, ``2n+1`` are ``n`` and a literal quote,
    and ``""`` inside quotes is a literal quote."""
    size, i = len(command_line), 0
    args: list[str] = []
    current: list[str] = []
    quoted = False
    while i < size and (quoted or command_line[i] not in " \t"):
        if command_line[i] == '"':
            quoted = not quoted
        else:
            current.append(command_line[i])
        i += 1
    args.append("".join(current))
    while True:
        while i < size and command_line[i] in " \t":
            i += 1
        if i >= size:
            return args
        current, quoted = [], False
        while i < size:
            c = command_line[i]
            if c in " \t" and not quoted:
                break
            if c == "\\":
                end = i
                while end < size and command_line[end] == "\\":
                    end += 1
                count = end - i
                if end < size and command_line[end] == '"':
                    current.append("\\" * (count // 2))
                    if count % 2:
                        current.append('"')
                        end += 1
                else:
                    current.append("\\" * count)
                i = end
                continue
            if c == '"':
                if quoted and command_line[i + 1:i + 2] == '"':
                    current.append('"')
                    i += 2
                    continue
                quoted = not quoted
                i += 1
                continue
            current.append(c)
            i += 1
        args.append("".join(current))


def windows_command_line(argv: list[str]) -> str:
    """The command line a C-runtime-style caller (Python's subprocess, .NET,
    PowerShell's ``Standard`` argument passing) builds from ``argv``."""
    parts = []
    for arg in argv:
        if arg and not any(c in arg for c in ' \t"'):
            parts.append(arg)
            continue
        out, backslashes = ['"'], 0
        for c in arg:
            if c == "\\":
                backslashes += 1
                continue
            if c == '"':
                out.append("\\" * (backslashes * 2 + 1) + '"')
            else:
                out.append("\\" * backslashes + c)
            backslashes = 0
        out.append("\\" * (backslashes * 2) + '"')
        parts.append("".join(out))
    return " ".join(parts)


def legacy_command_line(argv: list[str], *, windows_powershell: bool = False) -> str:
    """The command line PowerShell's Legacy argument passing builds, which
    PowerShell 7 uses for cmd, .bat and .cmd files: an argument with a blank
    outside quotes is put in quotes as it is (quotes in it are not escaped);
    empty arguments are left out. PowerShell 7 doubles the backslashes that
    end a quoted argument and does not count a quote after a backslash;
    Windows PowerShell does neither ("a \\" stays "a \\", which cmd reads as
    the root of the current drive)."""
    parts = []
    for arg in argv:
        if not arg:
            continue
        quotes, after_backslash, needs = 0, False, False
        for c in arg:
            if c == '"' and (windows_powershell or not after_backslash):
                quotes += 1
            elif c.isspace() and quotes % 2 == 0:
                needs = True
            after_backslash = c == "\\"
        if not needs:
            parts.append(arg)
            continue
        trailing = len(arg) - len(arg.rstrip("\\"))
        parts.append('"' + arg + ("" if windows_powershell else "\\" * trailing) + '"')
    return " ".join(parts)


_SWITCHES = frozenset({"/s", "/q", "/d", "/a", "/u", "/e", "/e:on", "/e:off", "/f:on", "/f:off", "/v:on", "/v:off",
                       "/x", "/y"})
_SPECIAL = frozenset('&<>()@^|')


@dataclass(frozen=True, slots=True)
class CmdInvocation:
    """What ``cmd [switches] /c string`` runs.

    ``command`` is the line CMD parses. Its quote rule (``cmd /?``): the
    quotes are kept only without ``/s``, with exactly two quotes, no
    ``&<>()@^|`` and some whitespace between them, and when the quoted text
    names an executable file. Otherwise, if the string starts with a quote,
    that quote and the *last* quote are removed and everything else is kept.
    When every condition but the last holds, ``executable`` is the quoted
    text and ``command_if_executable`` the line kept as written.
    """
    switches: tuple[str, ...]
    unknown: tuple[str, ...]
    run: str | None                   # "/c" or "/k"; None starts an interactive shell
    command: str | None
    executable: str | None = None
    command_if_executable: str | None = None

    @property
    def delayed_expansion(self) -> bool | None:
        """True or False when ``/v`` says so; None leaves it to the registry."""
        for switch in reversed(self.switches):
            if switch in ("/v:on", "/v:off"):
                return switch == "/v:on"
        return None


def cmd_invocation(arguments: str) -> CmdInvocation:
    """Interpret CMD's own command line after the program name."""
    switches: list[str] = []
    unknown: list[str] = []
    i, size = 0, len(arguments)
    while True:
        while i < size and arguments[i] in " \t":
            i += 1
        if i >= size or arguments[i] != "/":
            return CmdInvocation(tuple(switches), tuple(unknown), None, None)
        end = i + 1
        while end < size and arguments[end] not in ' \t/"':
            end += 1
        switch = arguments[i:end].lower()
        i = end
        if switch in ("/c", "/k", "/r"):
            break
        if switch in _SWITCHES or switch.startswith("/t:"):
            switches.append(switch)
        else:
            unknown.append(switch)
    string = arguments[i:].lstrip(" \t")
    run = "/k" if switch == "/k" else "/c"
    executable = kept = None
    if "/s" not in switches and string.count('"') == 2:
        first = string.index('"')
        second = string.index('"', first + 1)
        inside = string[first + 1:second]
        if not (set(inside) & _SPECIAL) and any(c in " \t" for c in inside):
            executable, kept = inside, string
    command = string
    if string.startswith('"'):
        last = string.rindex('"')
        command = string[1:last] + string[last + 1:] if last > 0 else string[1:]
    return CmdInvocation(tuple(switches), tuple(unknown), run, command, executable, kept)
