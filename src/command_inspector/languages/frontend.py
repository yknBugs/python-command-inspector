"""Python, JavaScript and SQL as languages of their own: their source is
analyzed directly, with no shell command around it (``python -c``,
``node -e``, ``psql -c``). The process has the working directory and the
environment it was started with; code it hands to a shell (``os.system``,
``subprocess.run(shell=True)``, ``child_process.exec``) runs in the system
shell: bash on POSIX, cmd on Windows.
"""
from __future__ import annotations

from ..core.effects import Span
from ..core.state import State
from ..core.text import Text, TextKind
from ..core.values import Value
from ..shell.runtime import Context, Io, Outcome, run_handed_code

#: The languages analyzed without a shell.
CODE_LANGUAGES = ("python", "javascript", "sql")

#: A file's language by its extension (case ignored).
EXTENSIONS = {
    ".py": "python", ".pyw": "python",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".sql": "sql",
    ".sh": "bash", ".bash": "bash",
    ".ps1": "pwsh", ".psm1": "pwsh",
    ".bat": "cmd", ".cmd": "cmd",
}


def file_language(name: str, content: str) -> str | None:
    """The language of a file: its extension, else its #! line."""
    from ..shell.runtime import script_language
    base = name.replace("\\", "/").rsplit("/", 1)[-1].casefold()
    dot = base.rfind(".")
    if dot > 0 and base[dot:] in EXTENSIONS:
        return EXTENSIONS[base[dot:]]
    language = script_language(name, content)
    return "javascript" if language == "node" else language


def run_code(language: str, source: str, ctx: Context, state: State, io: Io, nested,  # type: ignore[no-untyped-def]
             *, origin: str, base: Text | None = None, dialect: str | None = None,
             file: str | None = None) -> Outcome:
    """What ``source`` in ``language`` does. ``origin`` names it in
    diagnostics; ``base`` is the folder JavaScript's ``require("./x")``
    starts from; ``dialect`` is the SQL dialect (sqlglot's name)."""
    from ..bash.interpreter import _PathTools
    from ..commands.base import Invocation
    from ..commands.interpreters import javascript_code, python_code
    from ..commands.sql import sql_code
    cwd = state.cwd.single
    assert cwd is not None
    call = Invocation(language, (), Value.opaque(TextKind.ANY, "standard input"), cwd, state.environment(),
                      ctx.fs(state), _PathTools(ctx, state), ctx.limits)
    if language == "python":
        result = python_code(call, source, origin, Text.literal(file) if file is not None else None)
    elif language == "javascript":
        result = javascript_code(call, source, origin, base)
    else:
        result = sql_code(call, source, dialect)
    span = Span(0, len(source))
    for effect in result.effects:
        state = ctx.emit(state, effect, command=language, span=span)
    state = run_handed_code(ctx, nested, result.runs, state, language, span)
    if result.shown is not None:
        # What the program is known to print reaches the caller: a file's content it prints carries
        # that file's secrets (credentials.read), a caller's variable its name (environment value shown).
        state = ctx.write_output(state, io.stdout, result.shown, command=language, span=span)
    return Outcome.of(state, result.status)
