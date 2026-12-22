"""Every analysis budget, in one configurable record.

No other module defines its own limit. Code that can grow (joins, loops,
nesting, evidence reads) takes a :class:`Limits` explicitly, so a forgotten
limit is a type error rather than a silent hardcoded default.
"""
from __future__ import annotations

from dataclasses import dataclass, fields


@dataclass(frozen=True, slots=True)
class Limits:
    # Values
    possible_values: int = 16       # alternatives kept per value before widening
    value_bytes: int = 65536        # longest literal text kept before widening
    invocations: int = 64           # concrete invocations fanned out from one command
    variables: int = 1024           # shell variables tracked; a new one past them may hold anything
    # Control flow
    steps: int = 4096               # constructs interpreted per analysis
    depth: int = 8                  # nesting of functions, eval, source and substitutions
    loop_iterations: int = 32       # loop iterations followed before widening
    code_statements: int = 65536    # Python/JavaScript statements run per analysis (calls run their bodies)
    code_iterations: int = 16       # Python/JavaScript loop items and call combinations followed one by one
    # Source
    source_bytes: int = 524288      # largest command or script parsed
    source_nodes: int = 65536       # largest syntax tree converted
    syntax_nesting: int = 50        # deepest nesting of brackets, blocks and expressions parsed
    # Evidence
    file_bytes: int = 524288        # largest file whose content is read
    total_read_bytes: int = 4194304 # file content read per analysis
    directory_entries: int = 32768  # directory entries listed per analysis
    evidence_paths: int = 4096      # distinct paths whose metadata or content is asked for per analysis
    glob_matches: int = 1024        # paths one pattern may expand to
    tree_depth: int = 16            # folder levels a recursive search (del /s, find -name) walks in the evidence
    file_changes: int = 1024        # file changes tracked before anything may have changed
    effects: int = 4096             # effects recorded per analysis
    arguments: int = 512            # arguments one modeled command is analyzed with
    # Report
    findings_per_rule: int = 256    # findings one rule reports; the rest are counted (omitted_findings)

    def __post_init__(self) -> None:
        for item in fields(self):
            value = getattr(self, item.name)
            if type(value) is not int or value <= 0:
                raise ValueError(f"limit {item.name} must be a positive integer")

    @classmethod
    def from_mapping(cls, mapping: dict[str, object]) -> Limits:
        unknown = set(mapping) - {item.name for item in fields(cls)}
        if unknown:
            raise ValueError(f"unknown limits: {', '.join(sorted(map(str, unknown)))}")
        return cls(**mapping)  # type: ignore[arg-type]


class SourceTooLarge(ValueError):
    """The source exceeds ``source_bytes``, ``source_nodes`` or ``syntax_nesting``."""
