"""The parser turns Bash into the shell AST, including the grammar quirks
of tree-sitter-bash that it works around."""
import pytest

from command_inspector.bash.parser import BashParser
from command_inspector.core.limits import Limits
from command_inspector.shell import ast


def parse(source):
    return BashParser(Limits()).parse(source)


def test_simple_command_with_assignment_and_redirect():
    root = parse("A=1 cmd 'x' >> out").root
    assert isinstance(root, ast.SimpleCommand)
    assert [a.name for a in root.assignments] == ["A"]
    assert [w.literal for w in root.words] == ["cmd", "x"]
    assert root.redirects[0].op is ast.RedirectOp.APPEND


def test_lists_keep_semicolon_and_and_or_apart():
    root = parse("a; b && c || d").root
    assert isinstance(root, ast.Sequence)
    assert isinstance(root.items[1], ast.AndOr)


def test_negation_covers_the_whole_pipeline():
    root = parse("! a | b").root
    assert isinstance(root, ast.Pipeline) and root.negated and len(root.commands) == 2


@pytest.mark.parametrize("source, assignments, words", [
    ("time A=1 B=$X ls -l", ["A", "B"], ["time", "ls", "-l"]),
    ("time -p LC_ALL=C grep x f", ["LC_ALL"], ["time", "-p", "grep", "x", "f"]),
    ("time A=1", ["A"], []),                                  # a timed assignment
    ("'time' A=1 ls", [], ["time", "A=1", "ls"]),             # quoted: the time program
    ("ls A=1", [], ["ls", "A=1"]),
])
def test_assignments_after_time_belong_to_the_timed_command(source, assignments, words):
    root = parse(source).root
    assert [a.name for a in root.assignments] == assignments
    assert [w.literal for w in root.words] == words


def test_split_assignment_value_is_rejoined():
    root = parse("X=$W/a:$W/b Y=$A/c:$A/d rm -rf /etc").root
    assert [a.name for a in root.assignments] == ["X", "Y"]
    assert [w.literal for w in root.words] == ["rm", "-rf", "/etc"]
    assert [type(p).__name__ for p in root.assignments[0].value.parts] == ["Param", "Lit", "Param", "Lit"]


def test_arithmetic_condition_in_loops():
    root = parse("while ((i < 3)); do :; done").root
    assert isinstance(root, ast.While) and isinstance(root.condition, ast.ArithCommand)
    assert root.condition.expression == "i < 3"


def test_unterminated_heredoc_is_closed():
    result = parse("cat <<EOF\nhello")
    assert isinstance(result.root, ast.SimpleCommand)
    assert result.root.redirects[0].op is ast.RedirectOp.HEREDOC


def test_c_style_for_becomes_a_while_loop():
    root = parse("for ((i=0; i<2; i++)); do echo $i; done").root
    assert isinstance(root, ast.Sequence) and isinstance(root.items[1], ast.While)


@pytest.mark.parametrize("source", [
    "case $x in a) echo a;& b) echo b;; esac",
    "f() { local x=1; return 2; }",
    "a=(1 2 3); echo ${a[@]} ${#a[@]}",
    "echo ${x:-d} ${x#*/} ${x//a/b} ${x^^}",
    "diff <(sort a) <(sort b)",
    "[[ -f x && $y == a* ]]",
    "echo $'a\\tb' \"$(echo 'q')\"",
    "cat <<-'EOF'\n\tbody $x\n\tEOF",
    "declare -x A=1 B",
    "if a; then b; elif c; then d; else e; fi",
    "until false; do break; done",
    "{ a; b; } > out 2>&1",
    "{\ta; }", "{\na; }", "{(a); }", "{<x cat; }", "f(){(a);}", ":(){ :|:& };:",
])
def test_constructs_parse_without_errors(source):
    assert parse(source).errors == []


@pytest.mark.parametrize("source", [":(){:|:&};:", "{echo hi; }", "f(){echo hi; }"])
def test_a_brace_joined_to_the_next_word_is_not_a_block(source):
    # bash -n: syntax error near unexpected token `{:' (or `}'): "{" is a word of its own.
    errors = parse(source).errors
    assert errors and all(error.error for error in errors)


@pytest.mark.parametrize("source, words, target", [
    # The words after a redirection's target belong to the command.
    ("ls > a b c", ["ls", "b", "c"], "a"),
    ("rm -rf > log /", ["rm", "-rf", "/"], "log"),
    ("ls 2>&1 x", ["ls", "x"], "1"),
    ("> out echo hi", ["echo", "hi"], "out"),
    ("ls 2>/dev/null -la /tmp", ["ls", "-la", "/tmp"], "/dev/null"),
    # <&- and >&- close a descriptor: "-" is not a file.
    ("ls 2>&- /etc", ["ls", "/etc"], "-"),
    ("cat <&- x", ["cat", "x"], "-"),
])
def test_words_after_a_redirection(source, words, target):
    from command_inspector.bash.parser import BashParser
    from command_inspector.core.limits import Limits
    root = BashParser(Limits()).parse(source).root
    assert ["".join(p.text for p in w.parts) for w in root.words] == words
    assert "".join(p.text for p in root.redirects[0].target.parts) == target


@pytest.mark.parametrize("source, words", [
    # The grammar leaves a plain word before a heredoc out of every node.
    ("psql -f - <<'SQL'\nDROP TABLE t;\nSQL", ["psql", "-f", "-"]),
    ("diff - b <<EOF\nx\nEOF", ["diff", "-", "b"]),
    # ... and the last command of a list or pipeline.
    ("git add -A && git commit -q -F - <<EOF\nm\nEOF", ["git", "commit", "-q", "-F", "-"]),
    ("true || psql -f - <<EOF\nx\nEOF", ["psql", "-f", "-"]),
    ("echo a | diff - b <<EOF\nx\nEOF", ["diff", "-", "b"]),
])
def test_words_before_a_heredoc(source, words):
    root = parse(source).root
    while not isinstance(root, ast.SimpleCommand):
        root = root.right if isinstance(root, ast.AndOr) else root.commands[-1]
    assert ["".join(p.text for p in w.parts) for w in root.words] == words


def _shape(node):
    """Statement kinds and command names, to compare structure."""
    if isinstance(node, ast.SimpleCommand):
        return " ".join("".join(p.text for p in w.parts) for w in node.words) + \
            "".join(f" <{r.op.value}" for r in node.redirects)
    if isinstance(node, ast.Pipeline):
        return " | ".join(_shape(c) for c in node.commands)
    if isinstance(node, ast.AndOr):
        return f"{_shape(node.left)} {node.connector.value} {_shape(node.right)}"
    if isinstance(node, ast.Sequence):
        return "; ".join(_shape(c) + (" &" if bg else "") for c, bg in zip(node.items, node.background))
    return type(node).__name__


@pytest.mark.parametrize("line, shape", [
    # tree-sitter-bash reads what follows a heredoc on its line as part of it.
    ("cat <<'EOF' | python3 -", "cat <<< | python3 -"),
    ("python3 - <<'EOF' 2>&1 | tail -5", "python3 - <<< <>& | tail -5"),
    ("cat <<EOF && rm x", "cat <<< && rm x"),
    ("cat <<EOF; rm x", "cat <<<; rm x"),
    ("cat <<EOF & rm x", "cat <<< &; rm x"),
    ("cat <<EOF >out | tail", "cat <<< <> | tail"),
])
def test_what_follows_a_heredoc_on_its_line(line, shape):
    result = parse(line + "\nrm -rf /etc\nEOF\n")
    assert result.errors == []
    assert _shape(result.root) == shape
    heredoc = next(r for r in _commands(result.root)[0].redirects if r.op.value == "<<")
    assert "".join(p.text for p in heredoc.body.parts) == "rm -rf /etc\n"


def _commands(node):
    if isinstance(node, ast.SimpleCommand):
        return [node]
    children = [getattr(node, name) for name in ("commands", "items", "left", "right", "body", "inner")
                if hasattr(node, name)]
    out = []
    for child in children:
        for item in child if isinstance(child, tuple) else (child,):
            out += _commands(item)
    return out


@pytest.mark.parametrize("source, parts", [
    ("echo -$$", [("Lit", "-"), ("Param", "$")]),
    ("echo a$!", [("Lit", "a"), ("Param", "!")]),
    ("echo x\\$$", [("Lit", "x"), ("Lit", "$"), ("Lit", "$")]),
])
def test_a_special_parameter_ending_a_word_is_expanded(source, parts):
    from command_inspector.bash.parser import BashParser
    from command_inspector.core.limits import Limits
    word = BashParser(Limits()).parse(source).root.words[1]
    assert [(type(p).__name__, getattr(p, "text", getattr(p, "name", None))) for p in word.parts] == parts


@pytest.mark.parametrize("source", [
    "echo a; fi", "echo a\nfi", "echo a; fi x", "then", "else", "elif", "do", "done", "esac", "}", "in", "]]",
    "a | fi", "a && done", "(fi)", "echo $(fi)", "{ fi; }", "f() { fi; }",
])
def test_a_reserved_word_that_ends_a_construct_is_not_a_command(source):
    # bash -n: syntax error near unexpected token `fi'.
    errors = parse(source).errors
    assert errors and all(error.error for error in errors)


@pytest.mark.parametrize("source", [
    "echo fi", 'echo a; "fi"', "echo a; \\fi", "echo a; fi=1", "echo a; fix", "x=1 fi",
    "if a; then b; elif c; then d; else e; fi", "case x in a) b;; esac", "for i in 1; do b; done", "[[ -f x ]]",
])
def test_a_reserved_word_quoted_or_in_its_construct_is_fine(source):
    assert parse(source).errors == []
