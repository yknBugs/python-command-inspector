"""cat, cp, mv, rm, ls, mkdir, tee, chmod, chown, chgrp, chcon, grep, rg, less, more, wc, cd, pwd:
their effects, outputs, statuses, and every option v1 modeled."""
import pytest

from command_inspector import Analyzer, MemoryEvidence
from command_inspector.commands.options import OptionSpec, parse
from command_inspector.core.effects import Action, Reach
from command_inspector.core.evidence import Effort
from command_inspector.core.text import Arg, Text

FILES = {"/w/a.txt": "one two\nthree\n", "/w/b.txt": "b", "/w/d/x": "x", "/w/pats": "x\n", "/etc/passwd": "root",
         "/w/names": "a.txt\0/etc/passwd\0"}


def analyzer():
    return Analyzer(evidence=MemoryEvidence(FILES))


def effects(command):
    """(action, target, flags) of the file effects, in order."""
    out = []
    for e in analyzer().trace(command, "/w").effects:
        if e.action in (Action.EXECUTE, Action.OUTPUT):
            continue
        extra = {k for k, on in (("recursive", e.recursive), ("possible", e.reach is Reach.POSSIBLE),
                                 ("keeps", e.action is Action.WRITE and not e.clobbers)) if on}
        out.append((e.action.value, e.target.describe(), *sorted(extra)))
    return out


def rules(command):
    return [f.rule for f in analyzer().analyze_report(command, "/w").findings]


def output(command):
    """What the command writes to the file "out"."""
    writes = [e for e in analyzer().trace(command + " > out", "/w").effects
              if e.action is Action.WRITE and e.target.describe().endswith("/out")]
    return writes[-1].content.describe()


# Every option v1 accepted for these commands (its SPECS table). v1's
# "ls --long" is left out: GNU ls has no such option, so it is reported.
V1_OPTIONS = {
    "mv": ("-f -i -n -v -T -b --force --interactive --no-clobber --verbose --no-target-directory "
           "--target-directory=/w/d --help --version", "-t /w/d", "a.txt d"),
    "cp": ("-a -f -i -n -p -r -R -d -v -P -L -H -T -b -s --archive --force --interactive --no-clobber --recursive "
           "--verbose --no-target-directory --target-directory=/w/d --preserve --help --version", "-t /w/d",
           "a.txt d"),
    "rm": ("-r -R -f -i -v -d --recursive --force --verbose --interactive --dir --preserve-root "
           "--no-preserve-root --help --version", "", "b.txt"),
    "cat": ("-n -b -s -E -T -v -A --number --help --version", "", "a.txt"),
    "ls": ("-a -l -h -R -d -t -A -F -S -r -1 --all --help --version", "", "d"),
    "mkdir": ("-p -v --parents --verbose --help --version", "--mode 755 -m 755", "new"),
    "tee": ("-a -i --append --ignore-interrupts --help --version", "", "t.txt"),
    "chmod": ("-R -f -v --recursive --verbose --help --version", "", "644 a.txt"),
    "chown": ("-R -f -v -c -h -H -L -P --recursive --verbose --changes --silent --quiet --dereference "
              "--no-dereference --preserve-root --no-preserve-root --help --version", "--from root", "bob a.txt"),
    "chgrp": ("-R -f -v -c -h --recursive --verbose --help --version", "", "wheel a.txt"),
    "chcon": ("-R -v -h -H -L -P --recursive --verbose --dereference --no-dereference --help --version", "",
              "system_u:object_r:etc_t:s0 a.txt"),
    "less": ("-R -r -S -N -F -X -f -q -i -I -Q -e -g -G --RAW-CONTROL-CHARS --raw-control-chars "
             "--chop-long-lines --quit-if-one-screen --no-init --line-numbers --ignore-case --IGNORE-CASE",
             "-P x -p x --prompt x --pattern x", "a.txt"),
    "more": ("-d -l -f -p -c -s -u --silent --logical --no-pause --print-over --clean-print --squeeze",
             "-n 5 --lines 5", "a.txt"),
    "wc": ("-c -l -w -m -L --bytes --lines --words --chars --help --version", "", "a.txt"),
    "grep": ("-n -F -E -G -P -i -w -x -l -L -c -q -v -r -s -R -h -o -H -z -a --fixed-strings --extended-regexp "
             "--perl-regexp --ignore-case --files-with-matches --files-without-match --count --quiet --recursive "
             "--line-number --no-messages --help --version",
             "-m 1 -A 1 -B 1 -C 1 --max-count 1 --after-context 1 --before-context 1 --context 1 --include x "
             "--exclude x --exclude-dir x", "x a.txt"),
    "rg": ("-n -F -i -c -l -L -q -v -s -w -x -o -H -z -a -U --fixed-strings --ignore-case --files-with-matches "
           "--files-without-match --count --quiet --files --line-number --hidden --no-ignore --no-heading "
           "--heading --follow --multiline --help --version --stats",
           "-r y --replace y -g x --glob x --iglob x -t py --type py -T py --type-not py -m 1 --max-count 1 "
           "-A 1 -B 1 -C 1 --context 1 --max-depth 1 --color never --sort path --sortr path --encoding utf-8",
           "x a.txt"),
}
V1_PATTERN_VALUES = {"grep": "-e x --regexp x -f pats --file pats", "rg": "-e x --regexp x -f pats --file pats"}


def _option_cases():
    for command, (flags, valued, operands) in V1_OPTIONS.items():
        for flag in flags.split():
            yield command, f"{command} {flag} {operands}"
        words = (valued + " " + V1_PATTERN_VALUES.get(command, "")).split()
        for name, value in zip(words[::2], words[1::2]):
            rest = operands.split(" ", 1)[1] if name in ("-e", "--regexp", "-f", "--file") and " " in operands \
                else operands
            yield command, f"{command} {name} {value} {rest}"
    for command, words in (("cd", "-L -P -e -@ -LP"), ("pwd", "-L -P")):
        for flag in words.split():
            yield command, f"{command} {flag}" + (" d" if command == "cd" else "")


@pytest.mark.parametrize("command, line", list(_option_cases()))
def test_every_v1_option_is_modeled(command, line):
    found = rules(line)
    assert "execution.unknown-option" not in found and "execution.unknown-name" not in found
    assert "execution.broken" not in found


def test_options_v1_did_not_model_are_reported():
    assert "execution.unknown-option" in rules("ls --long d")
    assert "execution.unknown-option" in rules("cp --frobnicate a.txt b.txt")


# The option parser ---------------------------------------------------------------------------

def _args(*words):
    return tuple(Arg(Text.literal(w)) for w in words)


def test_long_options_may_be_abbreviated_when_unique():
    spec = OptionSpec.of(long_flags=("--recursive", "--remove-destination", "--verbose"))
    assert parse(_args("--rec", "--verb"), spec).has("--recursive", "--verbose")
    assert parse(_args("--re"), spec).unknown == ["--re"]            # ambiguous
    assert parse(_args("--rec"), OptionSpec.of(long_flags=("--recursive",), gnu=False)).unknown == ["--rec"]


def test_optional_values_are_only_given_with_equals():
    spec = OptionSpec.of(long_optional=("--color",))
    parsed = parse(_args("--color", "x"), spec)
    assert parsed.has("--color") and parsed.value("--color") is None and [a.known for a in parsed.operands] == ["x"]
    assert parse(_args("--color=never"), spec).value("--color").known == "never"


def test_help_and_version_do_nothing_else():
    for line in ("cat --help /etc/passwd", "rm --version /etc/passwd", "cp --help a.txt /etc", "grep --help x /etc",
                 "rg --version x /etc", "ls --help /etc", "less --help /etc/passwd", "wc --version /etc/passwd"):
        assert effects(line) == [], line


# cp and mv -----------------------------------------------------------------------------------

@pytest.mark.parametrize("command, expected", [
    # Into an existing directory, or onto a file name.
    ("cp a.txt d", [("read", "/w/a.txt"), ("write", "/w/d/a.txt")]),
    ("cp a.txt new", [("read", "/w/a.txt"), ("write", "/w/new")]),
    ("cp a.txt dir/", [("read", "/w/a.txt"), ("write", "/w/dir/a.txt")]),
    ("cp a.txt b.txt d", [("read", "/w/a.txt"), ("write", "/w/d/a.txt"), ("read", "/w/b.txt"),
                          ("write", "/w/d/b.txt")]),
    ("cp -t d a.txt", [("read", "/w/a.txt"), ("write", "/w/d/a.txt")]),
    ("cp --target-directory=d a.txt", [("read", "/w/a.txt"), ("write", "/w/d/a.txt")]),
    ("cp -T a.txt d", [("read", "/w/a.txt"), ("write", "/w/d")]),
    ("cp --parents d/x new", [("read", "/w/d/x"), ("write", "/w/new/d/x")]),
    # Recursion: a directory needs -r (or -R, -a); without it nothing is written.
    ("cp -r d e", [("read", "/w/d", "recursive"), ("write", "/w/e", "recursive")]),
    ("cp -a d e", [("read", "/w/d", "recursive"), ("write", "/w/e", "recursive")]),
    ("cp d e", [("read", "/w/d")]),
    # Not replacing an existing file.
    ("cp -n a.txt b.txt", [("read", "/w/a.txt"), ("write", "/w/b.txt", "keeps")]),
    ("cp -i a.txt b.txt", [("read", "/w/a.txt"), ("write", "/w/b.txt", "keeps")]),
    ("cp --backup=numbered a.txt b.txt", [("read", "/w/a.txt"), ("write", "/w/b.txt", "keeps")]),
    ("cp --update=none a.txt b.txt", [("read", "/w/a.txt"), ("write", "/w/b.txt", "keeps")]),
    # mv deletes the source (the whole tree) and writes it at the destination.
    ("mv a.txt d", [("delete", "/w/a.txt", "recursive"), ("write", "/w/d/a.txt")]),
    ("mv d e", [("delete", "/w/d", "recursive"), ("write", "/w/e", "recursive")]),
    ("mv -n a.txt b.txt", [("delete", "/w/a.txt", "recursive"), ("write", "/w/b.txt", "keeps")]),
])
def test_cp_and_mv(command, expected):
    assert effects(command) == expected


def test_a_destination_the_evidence_does_not_describe_has_two_readings():
    # Without evidence, /srv/x may be a folder (the copy goes into it) or not.
    found = [(e.target.describe(), e.reach is Reach.POSSIBLE)
             for e in analyzer().trace("cp a.txt /srv/x", "/w", effort=Effort.NONE).effects
             if e.action is Action.WRITE]
    assert found == [("/srv/x/a.txt", True), ("/srv/x", True)]


@pytest.mark.parametrize("command, problem", [
    ("cp", "missing file operand"), ("cp a.txt", "missing destination file operand"),
    ("mv -t d", "missing file operand"), ("cp -T a.txt b.txt d", "extra operand"),
])
def test_incomplete_transfers_are_broken(command, problem):
    [finding] = analyzer().analyze_report(command, "/w").findings
    assert finding.rule == "execution.broken" and finding.data["problem"] == problem


def test_mv_of_a_system_folder_deletes_it():
    assert rules("mv /etc /tmp/etc")[:2] == ["file.delete.critical", "file.delete.sensitive"]


# Reading -------------------------------------------------------------------------------------

@pytest.mark.parametrize("command, expected", [
    ("ls", [("list", "/w")]),
    ("ls d a.txt", [("list", "/w/d"), ("list", "/w/a.txt")]),
    ("ls -R d", [("list", "/w/d", "recursive")]),
    ("ls -Rd d", [("list", "/w/d")]),                       # -d: the entry itself
    ("grep x a.txt b.txt", [("read", "/w/a.txt"), ("read", "/w/b.txt")]),
    ("grep -r x d", [("read", "/w/d", "recursive")]),
    ("grep -r x", [("read", "/w", "recursive")]),
    ("grep --directories=recurse x d", [("read", "/w/d", "recursive")]),
    ("grep x d", []),                                       # a directory without -r: nothing read
    ("grep -e x -f pats a.txt", [("read", "/w/pats"), ("read", "/w/a.txt")]),
    ("grep --exclude-from=pats -r x d", [("read", "/w/pats"), ("read", "/w/d", "recursive")]),
    ("grep x", []),                                         # standard input
    ("egrep x a.txt", [("read", "/w/a.txt")]),
    ("rg x", [("read", "/w", "recursive")]),
    ("rg x d a.txt", [("read", "/w/d", "recursive"), ("read", "/w/a.txt")]),
    ("rg --files d", [("list", "/w/d", "recursive")]),
    ("rg -f pats --ignore-file pats", [("read", "/w/pats"), ("read", "/w", "recursive")]),   # one read of pats
    ("less a.txt", [("read", "/w/a.txt")]),
    ("less +G -N a.txt", [("read", "/w/a.txt")]),
    ("more +/three a.txt", [("read", "/w/a.txt")]),
    ("wc a.txt b.txt", [("read", "/w/a.txt"), ("read", "/w/b.txt")]),
    ("wc --files0-from=names", [("read", "/w/names"), ("read", "/w/a.txt"), ("read", "/etc/passwd")]),
    ("printf 'b.txt\\0' | wc --files0-from=-", [("read", "/w/b.txt")]),
    ("sort --files0-from=names", [("read", "/w/names"), ("read", "/w/a.txt"), ("read", "/etc/passwd")]),
    ("du --files0-from=names", [("read", "/w/names"), ("list", "/w/a.txt"), ("list", "/etc/passwd")]),
])
def test_reading_commands(command, expected):
    assert effects(command) == expected


def test_files_named_in_an_unknown_list_are_unresolved():
    assert "file.read.unresolved" in rules("wc --files0-from=$LIST")


def test_rg_reads_a_piped_input_instead_of_the_folder():
    assert effects("echo x | rg y") == []


def test_rg_pre_runs_a_program():
    executed = [e.target.name for e in analyzer().trace("rg --pre unzipper x", "/w").effects
                if e.action is Action.EXECUTE]
    assert executed == ["rg", "unzipper"]
    assert "execution.unknown-name" in rules("rg --pre unzipper x")


def test_less_copies_a_piped_input_to_a_log_file():
    assert effects("cat a.txt | less -O log") == [("read", "/w/a.txt"), ("write", "/w/log")]
    assert effects("cat a.txt | less -o log") == [("read", "/w/a.txt"), ("write", "/w/log", "keeps")]


@pytest.mark.parametrize("command, text", [
    ("wc -l < a.txt", "2\n"), ("wc -w a.txt", "3 a.txt\n"), ("cat a.txt | wc -c", "14\n"),
    ("cat a.txt | wc -m", "14\n"), ("wc -L < a.txt", "7\n"), ("wc -l a.txt b.txt", "<any counts>"),
    ("wc < a.txt", "<safe counts>"),
    ("less a.txt", "one two\nthree\n"), ("more a.txt", "one two\nthree\n"), ("cat a.txt | less", "one two\nthree\n"),
    ("echo hi | tee t.txt", "hi\n"), ("pwd", "/w\n"), ("pwd -L", "/w\n"), ("cd d && pwd", "/w/d\n"),
])
def test_outputs(command, text):
    assert output(command) == text


def test_code_read_through_a_pager_is_still_analyzed():
    evidence = MemoryEvidence({"/w/n": "rm -rf /etc\n"})
    found = [f.rule for f in Analyzer(evidence=evidence).analyze_report("more n | bash", "/w").findings]
    assert "file.delete.critical" in found


# Writing -------------------------------------------------------------------------------------

@pytest.mark.parametrize("command, expected", [
    ("echo x | tee t.txt u.txt", [("write", "/w/t.txt"), ("write", "/w/u.txt")]),
    ("echo x | tee -a t.txt", [("append", "/w/t.txt")]),
    ("echo x | tee", []),
    ("chmod 644 a.txt b.txt", [("change_metadata", "/w/a.txt"), ("change_metadata", "/w/b.txt")]),
    ("chmod -R u+x d", [("change_metadata", "/w/d", "recursive")]),
    ("chmod -w a.txt", [("change_metadata", "/w/a.txt")]),          # a mode, not an option
    ("chmod -rwx,g+r a.txt", [("change_metadata", "/w/a.txt")]),
    ("chmod --reference=b.txt a.txt", [("list", "/w/b.txt"), ("change_metadata", "/w/a.txt")]),
    # Ownership and SELinux contexts are metadata, like permissions.
    ("chown bob:staff a.txt b.txt", [("change_metadata", "/w/a.txt"), ("change_metadata", "/w/b.txt")]),
    ("chown -R bob d", [("change_metadata", "/w/d", "recursive")]),
    ("chown --reference=b.txt a.txt", [("list", "/w/b.txt"), ("change_metadata", "/w/a.txt")]),
    ("chgrp -R wheel d", [("change_metadata", "/w/d", "recursive")]),
    ("chcon system_u:object_r:etc_t:s0 a.txt", [("change_metadata", "/w/a.txt")]),
    ("chcon -t httpd_sys_content_t a.txt b.txt", [("change_metadata", "/w/a.txt"), ("change_metadata", "/w/b.txt")]),
    ("chcon -R -u system_u -r object_r d", [("change_metadata", "/w/d", "recursive")]),
    ("mkdir -m 700 -p new/sub", [("create", "/w/new/sub")]),
    ("mkdir --mode=700 --context new", [("create", "/w/new")]),
    ("rm --interactive=never b.txt", [("delete", "/w/b.txt")]),
    ("rm --preserve-root=all -r d", [("delete", "/w/d", "recursive")]),
    ("rm --rec d", [("delete", "/w/d", "recursive")]),               # an abbreviation
])
def test_writing_commands(command, expected):
    assert effects(command) == expected


def test_tee_with_an_unresolved_option_word_may_append_or_replace():
    found = {e[:2] for e in effects('echo x | tee "$OPT" t.txt')}
    assert ("append", "/w/t.txt") in found and ("write", "/w/t.txt") in found
    assert "execution.option-unresolved" in rules('echo x | tee "$OPT" t.txt')


@pytest.mark.parametrize("command, problem", [
    ("chmod", "missing operand"), ("chmod 644", "missing operand after mode"), ("mkdir", "missing operand"),
    ("chown", "missing operand"), ("chown bob", "missing operand after owner"), ("chgrp wheel", "missing operand after owner"),
    ("chcon -t etc_t", "missing operand after context"), ("chcon etc_t", "missing operand after context"),
    ("rg", "no pattern given"), ("grep", "no pattern given"),
    ("cd -x d", "-x: invalid option"), ("cd d d", "too many arguments"), ("pwd -Q", "-Q: invalid option"),
])
def test_incomplete_or_invalid_lines_are_broken(command, problem):
    found = [f for f in analyzer().analyze_report(command, "/w").findings if f.rule == "execution.broken"]
    assert [f.data["problem"] for f in found] == [problem]


def test_cd_options_and_failure():
    assert output("cd -P d; pwd") == "/w/d\n"
    assert output("cd -- d; pwd") == "/w/d\n"
    assert output("cd nope; pwd") == "/w\n"                # a missing directory: cd fails
    assert output("cd -x d; pwd") == "/w\n"                # rejected: the directory stays
    assert output("pwd -P") == "<any physical working directory>\n"   # symbolic links are not followed


@pytest.mark.parametrize("command, expected", [
    ("ln -s a.txt b", [("create", "/w/b")]),
    ("ln a.txt b.txt d", [("create", "/w/d/a.txt"), ("create", "/w/d/b.txt")]),       # into a directory
    ("rmdir d", [("delete", "/w/d")]),
    ("rmdir -p x/y", [("delete", "/w/x/y"), ("delete", "/w/x", "possible")]),
    ("install -m 755 a.txt /usr/local/bin/a",
     [("read", "/w/a.txt"), ("write", "/usr/local/bin/a"), ("change_metadata", "/usr/local/bin/a")]),
    ("install -d /opt/x", [("create", "/opt/x")]),
    ("gzip a.txt", [("read", "/w/a.txt"), ("write", "/w/a.txt.gz", "keeps"), ("delete", "/w/a.txt")]),
    ("gzip -k a.txt", [("read", "/w/a.txt"), ("write", "/w/a.txt.gz", "keeps")]),
    ("gunzip a.txt.gz", [("read", "/w/a.txt.gz"), ("write", "/w/a.txt", "keeps"), ("delete", "/w/a.txt.gz")]),
    ("zcat a.txt.gz", [("read", "/w/a.txt.gz")]),
    ("zstd a.txt", [("read", "/w/a.txt"), ("write", "/w/a.txt.zst", "keeps")]),                 # zstd keeps
    ("gzip -r d", [("read", "/w/d", "recursive"), ("write", "/w/d/<safe a file below>", "possible"),
                   ("delete", "/w/d/<safe a file below>", "possible")]),
    ("zip -r out.zip d", [("read", "/w/d", "recursive"), ("write", "/w/out.zip")]),
    ("zip -m o a.txt", [("read", "/w/a.txt"), ("write", "/w/o.zip"), ("delete", "/w/a.txt")]),
    ("split -l 1 a.txt part_", [("read", "/w/a.txt"), ("write", "/w/part_<safe a suffix>")]),
    ("csplit a.txt /x/", [("read", "/w/a.txt"), ("write", "/w/xx<safe a suffix>")]),
    ("patch a.txt pats", [("read", "/w/pats"), ("write", "/w/a.txt")]),
])
def test_links_directories_archives_and_patches(command, expected):
    assert effects(command) == expected


def test_patch_writes_the_files_a_known_patch_names():
    patch = "--- a/src/m.py\n+++ b/src/m.py\n@@ -1 +1 @@\n-x\n+y\n--- a/etc/x\n+++ b/etc/x\n"
    tool = Analyzer(evidence=MemoryEvidence({"/w/fix.patch": patch}))
    written = lambda line: sorted(e.target.describe() for e in tool.trace(line, "/w").effects  # noqa: E731
                                  if e.action is Action.WRITE)
    assert written("patch -p1 < fix.patch") == ["/w/etc/x", "/w/src/m.py"]
    assert written("patch -p1 -i fix.patch -d sub") == ["/w/sub/etc/x", "/w/sub/src/m.py"]
    assert written("patch < fix.patch") == ["/w/m.py", "/w/x"]                   # no -p: the base names
    assert written("patch --dry-run -p1 < fix.patch") == []


def test_zip_password_is_exposed():
    assert "credentials.exposed" in rules("zip -P hunter2 o.zip a.txt")
