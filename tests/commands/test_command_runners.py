"""Programs that run other commands: nohup, watch, parallel, fd -x, tmux,
screen, ssh-agent. The commands they run are analyzed like any other;
what they cannot show (a terminal session, other computers) is
execution.code-unavailable."""
import pytest

from command_inspector import Analyzer, MemoryEvidence


def rules(line):
    return sorted({f.rule for f in Analyzer(evidence=MemoryEvidence({"/w/a.txt": "x"})).analyze_report(line, "/w").findings})


@pytest.mark.parametrize("line", ["nohup rm -rf / &", "watch rm -rf /", "watch -n 1 'rm -rf /'", "watch -x rm -rf /",
                                  "parallel rm -rf ::: /", "parallel rm -rf {} ::: / /tmp"])
def test_the_command_is_analyzed(line):
    assert "file.delete.critical" in rules(line)


@pytest.mark.parametrize("line", ["nohup python3 -c 'print(1)'", "watch -n 1 'ls -l'", "watch date",
                                  "parallel echo ::: a b", "fd -e py", "fd -e log -x wc -l", "tmux ls", "screen -ls",
                                  "tmux attach -t main", 'eval "$(ssh-agent -s)" > /dev/null; ssh-add -l'])
def test_quiet_runs(line):
    assert set(rules(line)) <= {"system.read", "environment.variable-changed"}


def test_fd_exec_runs_for_each_result():
    assert "file.delete.outside-workspace" in rules("fd -t f . /etc -x rm {}")
    assert "file.search.outside-workspace" in rules("fd . /etc")


@pytest.mark.parametrize("line", ["tmux new -d 'rm -rf /'", "screen -dmS s python a.py", "parallel -S host echo ::: a",
                                  "tmux send-keys -t s 'rm -rf /' Enter"])
def test_sessions_and_other_computers_are_not_followed(line):
    assert "execution.code-unavailable" in rules(line)


def test_input_lines_as_commands_are_not_followed():
    assert "execution.code-unavailable" in rules("cat a.txt | parallel")


@pytest.mark.parametrize("line", ["parallel 'rm -rf /etc'", "parallel 'rm -rf {}' ::: /etc", "parallel rm -rf ::: /etc",
                                  "parallel 'cd /; rm -rf {/}' ::: x/etc"])
def test_parallel_runs_its_words_as_a_shell_line(line):
    assert "file.delete.critical" in rules(line)


def test_parallel_arguments_are_data_in_the_shell_line():
    # {} is quoted: the argument is one word, never shell code.
    assert rules("parallel 'echo {}' ::: '; rm -rf /etc'") == []


def test_parallel_replacement_strings_take_their_parts():
    analyzer = Analyzer(evidence=MemoryEvidence({"/w/a.txt": "x"}))
    effects = [e.describe() for e in analyzer.trace("parallel 'mv {} {.}.bak' ::: a.txt", "/w").effects]
    assert "execute mv a.txt a.bak" in effects
