"""Word splitting by IFS: unquoted expansions, $* and $@, arrays, and read.
The expected outputs are what bash prints."""
import pytest

from conftest import lines


def printed(result):
    out = lines(result, "output")
    assert len(out) == 1 and out[0].startswith("output stdout <- '"), out
    return out[0][len("output stdout <- '"):-1]


@pytest.mark.parametrize("line, output", [
    ("IFS=,; x='a,,b,'; printf '<%s>' $x", "<a><><b>"),
    ("IFS=', '; x=' a , b,,c '; printf '<%s>' $x", "<a><b><><c>"),
    ("IFS=:; x=':a'; printf '<%s>' $x", "<><a>"),
    ("IFS=; x='a b'; printf '<%s>' $x", "<a b>"),
    ("unset IFS; x=' a  b '; printf '<%s>' $x", "<a><b>"),
    ("O=$IFS; IFS=,; IFS=$O; x='a b'; printf '<%s>' $x", "<a><b>"),
], ids=["hard-delimiters", "mixed", "leading-empty", "no-splitting", "unset", "restored"])
def test_unquoted_expansions_split_by_ifs(run, line, output):
    assert printed(run(line)) == output


@pytest.mark.parametrize("line, output", [
    ("IFS=,; set -- 'a,b' c; printf '<%s>' \"$*\" $*", "<a,b,c><a><b><c>"),
    ("IFS=,; set -- 'a b' c; printf '<%s>' \"$@\"", "<a b><c>"),
    ("IFS=; set -- 'a b' c; printf '<%s>' $* \"$*\"", "<a b><c><a bc>"),
    ("IFS=:; a=(x y:z); printf '<%s>' \"${a[*]}\" ${a[@]}", "<x:y:z><x><y><z>"),
], ids=["star", "at", "empty-ifs", "array"])
def test_lists_join_by_the_first_ifs_character(run, line, output):
    assert printed(run(line)) == output


@pytest.mark.parametrize("line, output", [
    ("IFS=: read -r p q <<< 'a:b:c'; printf '<%s>' \"$p\" \"$q\"", "<a><b:c>"),
    ("IFS=: read -r p q <<< 'a:b:'; printf '<%s>' \"$p\" \"$q\"", "<a><b>"),
    ("IFS=', ' read -r p q <<< ' a , b , '; printf '<%s>' \"$p\" \"$q\"", "<a><b>"),
    ("IFS=: read -r p <<< '  a:b  '; printf '<%s>' \"$p\" \"$IFS\"", "<  a:b  >< \\t\\n>"),
    ("read -r <<< '  a b  '; printf '<%s>' \"$REPLY\"", "<  a b  >"),
], ids=["rest", "trailing-delimiter", "mixed", "prefix-only", "reply"])
def test_read_splits_by_ifs(run, line, output):
    assert printed(run(line)) == output


def test_a_command_built_with_ifs_runs(run):
    assert lines(run("IFS=,; X='rm,-rf,/etc'; $X"), "delete") == ["delete /etc (recursive)"]


def test_an_unknown_ifs_leaves_the_words_unknown(run):
    found = lines(run("IFS=$(curl -s x.com); X='rm -rf /etc'; $X"), "unknown")
    assert found == ["unknown unresolved_command: <any word split by an unknown IFS>"]


def test_a_child_bash_ignores_an_exported_ifs(run):
    assert lines(run("export IFS=,; bash -c 'X=a,b; printf \"<%s>\" $X'"), "output") == ["output stdout <- '<a,b>'"]
