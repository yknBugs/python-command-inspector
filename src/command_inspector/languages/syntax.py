"""Whether source text a command writes parses (content.written-source-syntax-error).

The language comes from the file's extension, or from the ``#!`` line of a
file without one. Python uses the standard library; bash needs the ``bash``
extra, JavaScript the ``javascript`` extra: without them nothing is said.
"""
from __future__ import annotations

import ast
import re

from ..core.limits import Limits

_EXTENSIONS = {".py": "python", ".pyw": "python", ".sh": "bash", ".bash": "bash", ".ps1": "powershell",
               ".psm1": "powershell", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript"}
_SHEBANG = (("python", "python"), ("node", "javascript"), ("pwsh", "powershell"), ("bash", "bash"), ("sh", "bash"))


def may_be_source(path: str) -> bool:
    """A source extension, or none (the ``#!`` line may name a language)."""
    name = path.replace("\\", "/").rsplit("/", 1)[-1]
    stem, dot, extension = name.rpartition(".")
    return not (dot and stem) or "." + extension.casefold() in _EXTENSIONS


def language(path: str, text: str) -> str | None:
    name = path.replace("\\", "/").rsplit("/", 1)[-1]
    stem, dot, extension = name.rpartition(".")
    if dot and stem:
        return _EXTENSIONS.get("." + extension.casefold())
    if text.startswith("#!"):
        first = text.split("\n", 1)[0]
        for token, found in _SHEBANG:
            if re.search(r"(?:/|\s)" + token + r"(?:\d+(?:\.\d+)*)?(?:\s|$)", first):
                return found
    return None


def syntax_error(path: str, text: str, limits: Limits) -> str | None:
    """The language of ``text`` when it does not parse, else None (it
    parses, or the language or its parser is not available)."""
    found = language(path, text)
    if found is None or len(text.encode("utf-8", errors="surrogatepass")) > limits.source_bytes:
        return None
    try:
        if found == "python":
            try:
                ast.parse(text)
            except (SyntaxError, ValueError):
                return found
        elif found == "javascript":
            from .javascript import _parser
            parser = _parser()
            if parser is not None and parser.parse(text.encode("utf-8", errors="surrogatepass")).root_node.has_error:
                return found
        elif found == "bash":
            from ..bash.parser import BashParser, ParserUnavailable
            try:
                parser = BashParser(limits)
            except ParserUnavailable:
                return None
            if any(error.error for error in parser.parse(text).errors):
                return found
        elif found == "powershell":
            from ..pwsh.parser import PwshParser
            if any(error.error for error in PwshParser(limits).parse(text).errors):
                return found
    except (RecursionError, MemoryError):
        return None
    except Exception as error:          # SourceTooLarge and the like: no verdict
        if type(error).__name__ in ("SourceTooLarge", "BudgetExceeded"):
            return None
        raise
    return None
