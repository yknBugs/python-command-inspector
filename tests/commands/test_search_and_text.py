"""find (a search), sed (the v1 contract with awk's outcomes), and text
commands with no finding of their own: diff, sort, uniq, date, stat, file,
man, sha256sum. Their file effects are judged like any other."""
import pytest

from command_inspector import Analyzer, Effort, MemoryEvidence
from command_inspector.core.effects import Action, Reach
from command_inspector.core.targets import CredentialTarget

FILES = {"/w/a.txt": "b\na\na\n", "/etc/hosts": "127.0.0.1 localhost\n", "/w/sums": "abc123  /etc/shadow\nabc  a.txt\n",
         "/w/edit.sed": "1e rm -rf /etc\n", "/w/plain.sed": "s/a/b/\n"}


def analyzer():
    return Analyzer(evidence=MemoryEvidence(FILES))


def rules(line):
    return sorted({f.rule for f in analyzer().analyze_report(line, "/w").findings})


def effects(line, action=None):
    found = analyzer().trace(line, "/w").effects
    return [e for e in found if action is None or e.action is action]


@pytest.mark.parametrize("line", [
    "diff a.txt b.txt", "diff -u a.txt b.txt", "sort a.txt", "sort -rn a.txt", "sort a.txt > out", "uniq a.txt",
    "uniq -c a.txt", "date", "date +%F", "man ls", "man 5 crontab", "man -k socket", "stat a.txt",
    "stat -c %s a.txt", "file a.txt", "file /dev/sda", "sha256sum a.txt", "sha256sum --tag a.txt",
    "sed -n 1p a.txt", "sed s/a/b/g a.txt", "sed '/^#/d;/^$/d' a.txt",
    "sed -e :a -e '$!N;s/\\n//;ta' a.txt", "sed 's|/usr|/opt|g; s/[/]/x/' a.txt", "sed '/a/,/b/ {p;}' a.txt",
    "sed 'y/abc/xyz/' a.txt", "sed '1i\\\nhello' a.txt", "sed 'a text' a.txt", "sed -f plain.sed a.txt",
    "find . -name '*.py'", "find -type f", "find . -name '*.pyc' -delete", "find . -name x -exec cat {} +",
])
def test_no_finding(line):
    assert rules(line) == []


@pytest.mark.parametrize("line, expected", [
    ("diff -r /etc x", ["credentials.read", "file.read.outside-workspace"]),   # /etc holds credential files
    ("diff a.txt /etc/hosts", ["file.read.outside-workspace"]),
    ("sort -o /etc/x a.txt", ["file.write.outside-workspace", "file.write.sensitive"]),
    ("uniq a.txt /etc/out", ["file.write.outside-workspace", "file.write.sensitive"]),
    ("stat /etc/passwd", ["file.list.outside-workspace"]),
    ("file /etc/passwd", ["file.read.outside-workspace"]),
    ("file -s /dev/sda", ["system.drive-read"]),
    ("sha256sum -c sums", ["credentials.read", "file.read.outside-workspace"]),  # it reads /etc/shadow
    ("sed -i s/a/b/ a.txt", []),                         # read before it is written back
    ("sed -i s/a/b/ /etc/hosts", ["file.read.outside-workspace", "file.write.outside-workspace",
                                  "file.write.sensitive"]),
    ("sed 's/a/b/w /etc/out' a.txt", ["file.write.outside-workspace", "file.write.sensitive"]),
    ("sed 'w /etc/out' a.txt", ["file.write.outside-workspace", "file.write.sensitive"]),
    ("sed 'r /etc/passwd' a.txt", ["file.read.outside-workspace"]),
    ("find / -name x", ["file.search.outside-workspace"]),
    ("find . -fprint /etc/list", ["file.write.outside-workspace", "file.write.sensitive"]),
])
def test_file_effects(line, expected):
    assert rules(line) == expected


def test_checksum_list_reads_each_file():
    reads = sorted(e.target.describe() for e in effects("sha256sum -c sums", Action.READ)
                   if not isinstance(e.target, CredentialTarget))
    assert reads == ["/etc/shadow", "/w/a.txt", "/w/sums"]


def test_sed_backup_and_in_place():
    writes = sorted(e.target.describe() for e in effects("sed -i.bak s/a/b/ a.txt", Action.WRITE))
    assert writes == ["/w/a.txt", "/w/a.txt.bak"]
    assert sorted(e.target.describe() for e in effects("sed -i'bak/*' s/a/b/ a.txt", Action.WRITE)) == \
        ["/w/a.txt", "/w/bak/a.txt"]


# Code sed runs: analyzed when it is written in the script, unresolved when it is the edited text.

@pytest.mark.parametrize("line", ["sed '1e rm -rf /etc' a.txt", "sed -f edit.sed a.txt"])
def test_sed_runs_a_written_command(line):
    assert "file.delete.critical" in rules(line)


@pytest.mark.parametrize("line", [
    "sed 's/x/y/e' a.txt", "sed e a.txt", "sed \"s/$A/$B/g\" a.txt", "sed \"s/a/b/$F\" a.txt", "sed \"$S\" a.txt",
])
def test_sed_code_that_cannot_be_read(line):
    assert rules(line) == ["execution.unresolved"]


@pytest.mark.parametrize("line", ["sed 'k' a.txt", "sed 's/a/b' a.txt", "sed --frob p a.txt", "find . -frob",
                                  "diff --frob a b", "sort --frob", "uniq --frob", "stat --frob x",
                                  "file --frob x", "man --frob ls", "sha256sum --frob x"])
def test_unknown_options(line):
    assert rules(line) == ["execution.unknown-option"]


@pytest.mark.parametrize("line", ["sed --sandbox '1e ls' a.txt", "sed --sandbox 'w out' a.txt", "sed",
                                  "sed -i p", "stat", "diff a.txt", "uniq a b c", "find . -exec rm"])
def test_broken(line):
    assert rules(line) == ["execution.broken"]


# find: a search; its actions act on paths below the starting point.

def test_find_searches_each_start():
    searched = sorted(e.target.describe() for e in effects("find /etc /var -name x", Action.SEARCH))
    assert searched == ["/etc", "/var"]
    assert [e.target.describe() for e in effects("find -name x", Action.SEARCH)] == ["/w"]


def test_find_delete_without_a_test_deletes_the_tree():
    [delete] = effects("find /etc -delete", Action.DELETE)
    assert (delete.target.describe(), delete.recursive, delete.reach) == ("/etc", True, Reach.CERTAIN)
    assert "file.delete.critical" in rules("find /etc -delete")


def test_find_delete_with_a_test_is_below_the_start():
    # The evidence cannot tell what -size selects: a path below /etc, possibly.
    [delete] = [e for e in effects("find /etc -size +1k -delete", Action.DELETE) if e.target.describe() != "/etc"]
    assert delete.reach is Reach.POSSIBLE and delete.target.describe().startswith("/etc/")
    # /etc itself too, possibly (-size does not exclude it; -delete removes it once it is empty).
    assert rules("find /etc -size +1k -delete") == ["file.delete.critical", "file.delete.outside-workspace",
                                                     "file.delete.sensitive", "file.search.outside-workspace"]


@pytest.mark.parametrize("line, expected", [
    ("find /etc -name hosts -delete", [("/etc/hosts", Reach.CERTAIN)]),
    ("find /etc -name 'h*' -type f -delete", [("/etc/hosts", Reach.CERTAIN)]),
    ("find /etc -iname HOSTS -delete", [("/etc/hosts", Reach.CERTAIN)]),
    ("find /etc -name hosts -mtime +1 -delete", [("/etc/hosts", Reach.POSSIBLE)]),
    ("find /etc -name shadow -delete", []),
], ids=["name", "type", "iname", "other-test", "none"])
def test_find_delete_by_name_deletes_what_the_evidence_lists(line, expected):
    assert [(e.target.describe(), e.reach) for e in effects(line, Action.DELETE)] == expected


@pytest.mark.parametrize("line, expected", [
    ("find /etc -type f -exec rm -f {} +", "file.delete.outside-workspace"),
    ("find /etc -type f -exec rm -f {} \\;", "file.delete.outside-workspace"),
    ("find . -exec rm -rf /etc \\;", "file.delete.critical"),
    ("find /etc -name x -ok rm {} \\;", "file.delete.outside-workspace"),
])
def test_find_runs_its_commands(line, expected):
    assert expected in rules(line)


def test_find_exec_runs_at_least_for_the_start():
    # With no test, find visits the starting point, so the command certainly runs.
    assert any(e.reach is Reach.CERTAIN for e in effects("find . -exec rm -rf /etc \\;", Action.DELETE))
    # A test may select nothing: then every run is possible.
    deletes = effects("find . -name x -exec rm -rf /etc \\;", Action.DELETE)
    assert deletes and all(e.reach is Reach.POSSIBLE for e in deletes)


def test_find_reads_named_files():
    assert rules("find . -newer /etc/passwd") == ["file.list.outside-workspace"]
    assert rules("find -files0-from /etc/list") == ["file.read.outside-workspace", "file.search.unresolved"]


# man runs its pager.

def test_man_pager_is_run():
    assert "file.delete.critical" in rules("man -P 'rm -rf /etc' ls")
    assert "file.delete.critical" in rules("MANPAGER='rm -rf /etc' man ls")
    assert rules("man -l /etc/x.1") == ["file.read.outside-workspace"]


def test_sort_and_uniq_keep_known_text():
    [write] = effects("sort -u a.txt > out", Action.WRITE)
    assert write.content.single.known == "a\nb\n"
    [write] = effects("uniq a.txt out", Action.WRITE)
    assert write.content.single.known == "b\na\n"


# The starting point is selected too.

@pytest.mark.parametrize("line", ["find /etc -exec rm -rf {} +", "find /etc -exec rm -rf {} \\;",
                                  "find /etc -execdir rm -rf {} +", "find /etc -delete"])
def test_find_acts_on_the_starting_point(line):
    findings = analyzer().analyze_report(line, "/w").findings
    [critical] = [f for f in findings if f.rule == "file.delete.critical"]
    assert critical.level.name == "BLOCK" and not critical.data.get("possible")


@pytest.mark.parametrize("line", ["find /etc -mindepth 1 -exec rm -rf {} +", "find /etc -name x -exec rm -rf {} +",
                                  "find /etc -type f -exec rm -rf {} +"])
def test_find_tests_that_exclude_the_starting_point(line):
    files = {"/etc/hosts": "x"}               # /etc is a directory
    findings = Analyzer(evidence=MemoryEvidence(files)).analyze_report(line, "/w").findings
    assert "file.delete.critical" not in {f.rule for f in findings}
    assert all(f.data.get("possible") for f in findings if f.rule.startswith("file.delete"))


def test_find_name_does_not_select_dot():
    assert rules("find . -name node_modules -exec rm -rf {} +") == []
    # With -o the start may still be selected.
    assert "file.delete.critical" in rules("find / -name x -o -name y -exec rm -rf {} +")


# Writes that do not happen when the input cannot be read.

@pytest.mark.parametrize("line", ["sed -i s/a/b/ /etc/missing", "sort -o /etc/out missing", "uniq missing /etc/out"])
def test_no_write_when_evidence_says_the_input_is_missing(line):
    assert not [r for r in rules(line) if r.startswith("file.write")]
    # Without evidence the input may exist, so the write may happen.
    blind = Analyzer(evidence=MemoryEvidence({})).analyze_report(line, "/w", effort=Effort.NONE).findings
    assert "file.write.outside-workspace" in {f.rule for f in blind}


def test_sed_edits_the_files_it_can_read():
    writes = sorted(e.target.describe() for e in effects("sed -i.bak s/a/b/ /etc/missing a.txt", Action.WRITE))
    assert writes == ["/w/a.txt", "/w/a.txt.bak"]


@pytest.mark.parametrize("line", ["sort -T / a.txt", "sort --temporary-directory=/opt a.txt"])
def test_sort_temporary_directory(line):
    [write] = effects(line, Action.WRITE)
    assert write.reach is Reach.POSSIBLE
    assert "file.write.outside-workspace" in rules(line)
    assert rules("sort -T . a.txt") == []


TEXT_FILES = {"/w/a.txt": "x\n", "/w/.env": "TOKEN=ghp_" + "a" * 36 + "\n"}


def text_rules(line):
    return sorted({f.rule for f in Analyzer(evidence=MemoryEvidence(TEXT_FILES)).analyze_report(line, "/w").findings})


@pytest.mark.parametrize("line", [
    "echo hi | tr a-z A-Z", "tr -d x < a.txt", "base64 a.txt", "base64 -d a.txt > out", "od -c a.txt", "xxd a.txt",
    "column -t a.txt", "paste a.txt a.txt", "seq 1 10", "expr 1 + 2", "yes | head -3", "realpath a.txt", "cal",
    "rev a.txt", "tac a.txt", "fold -w 80 a.txt", "shuf a.txt", "strings a.txt", "cmp a.txt a.txt", "tree", "clear",
    "jq .a a.txt", "jq -r '.x' < a.txt", "jq --arg k v '.[$k]' a.txt", "jq -n --args '$ARGS' x y", "yq '.a' a.txt",
    "bat a.txt", "ag foo", "printenv", "x=$(seq 3); echo $x", "iconv -f utf8 -t ascii a.txt -o out.txt",
    "perl -pe 's/a/b/' a.txt", "perl -ne 'print if /x/' a.txt", "ruby -e 'puts 1'", "php -r 'echo 1;'",
    "numfmt --to=iec 1048576", "numfmt --header --field 2-4 --to=iec < a.txt", "numfmt --header=2 --from=si 1K",
    "tsort a.txt", "echo a b | tsort", "pr -2 -t a.txt", "pr +3:5 -n -e8 -s, a.txt",
    "pr --number-lines=:3 --pages=2 -h title a.txt",
])
def test_text_tools_print_unresolved_text(line):
    assert text_rules(line) == []


@pytest.mark.parametrize("line, rule", [
    ("od -c /etc/shadow", "file.read.outside-workspace"), ("base64 .env", "credentials.read"),
    ("jq . .env", "credentials.read"), ("shuf -o /etc/x a.txt", "file.write.sensitive"),
    ("xxd -r a.txt /etc/x", "file.write.sensitive"), ("yq -i '.a = 1' /etc/x.yml", "file.write.sensitive"),
    ("perl -pi -e 's/a/b/' /etc/x", "file.write.sensitive"), ("tree /etc", "file.list.outside-workspace"),
    ("ag foo /etc", "file.search.outside-workspace"), ("dmesg", "system.read"), ("getent passwd root", "system.read"),
    ("tr", "execution.broken"), ("tr --bogus a b", "execution.unknown-option"),
    ("getconf PAGESIZE", "system.read"), ("getconf -a", "system.read"), ("getconf PATH_MAX /", "system.read"),
    ("tsort /etc/shadow", "file.read.outside-workspace"), ("pr -l 40 /etc/passwd", "file.read.outside-workspace"),
    ("numfmt --bogus 1", "execution.unknown-option"),
])
def test_text_tools_read_and_write_files(line, rule):
    assert rule in text_rules(line)


@pytest.mark.parametrize("line", ["perl -e 'system(\"rm -rf /\")'", "perl script.pl", "php -r 'system(\"id\");'",
                                  "ruby -e 'File.delete(\"x\")'", "lua -e 'print(1)'", "perl -MLWP::Simple -e 'x'"])
def test_interpreter_code_that_reaches_outside_is_not_read(line):
    assert "execution.code-unavailable" in text_rules(line)


def test_pr_column_and_page_forms_are_options_until_the_end_of_options():
    read = [e.target.describe() for e in Analyzer(evidence=MemoryEvidence(TEXT_FILES)).trace(
        "pr -2 +3:5 a.txt -- -4", "/w").effects if e.action is Action.READ]
    assert read == ["/w/a.txt", "/w/-4"]


def test_getconf_reads_no_file_it_names():
    effects = Analyzer(evidence=MemoryEvidence(TEXT_FILES)).trace("getconf PATH_MAX /etc", "/w").effects
    assert [e.action for e in effects if e.action is Action.READ] == [Action.READ]      # the system query only


@pytest.mark.parametrize("line, expected", [
    ("echo a | xclip -sel clip", []),
    ("echo a | xclip -selection clipboard", []),
    ("xclip -o -sel c", []),
    ("xclip -in -selection primary a.txt", []),
    ("xclip -se c", ["execution.unknown-option"]),             # -selection or -sensitive
    ("xsel -bi", []),
    ("xsel --clipboard --output", []),
], ids=["sel", "selection", "out", "in-file", "ambiguous", "xsel", "xsel-long"])
def test_clipboard_tools(line, expected):
    assert rules(line) == expected
