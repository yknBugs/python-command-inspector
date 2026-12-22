"""Each analyzer carries its own configuration and policy; two analyzers with
different settings can run side by side without affecting each other."""
from conftest import lines

import pytest

from command_inspector import Analyzer, AnalyzerConfig, MemoryEvidence
from command_inspector.config import load_config
from command_inspector.policy import DEFAULT_POLICY, load_policy

COMMAND = 'PROJECT_ROOT=/; rm -rf "$PROJECT_ROOT"/x'
ENV = {"PROJECT_ROOT": "/work"}


def deletes(analyzer):
    return lines(analyzer.trace(COMMAND, "/work", env=ENV), "delete")


def test_two_analyzers_with_different_policies_from_mappings():
    strict = Analyzer(AnalyzerConfig(policy=load_policy({"variables": {"bash": {"extend_readonly": ["PROJECT_ROOT"]}}})),
                      evidence=MemoryEvidence({}))
    plain = Analyzer(evidence=MemoryEvidence({}))
    for _ in range(2):              # interleaved, in both orders
        assert deletes(strict) == ["delete /work/x (recursive)"]     # read-only there: the old value stays
        assert deletes(plain) == ["delete /x (recursive)"]
    assert not DEFAULT_POLICY.variables["bash"].is_readonly("PROJECT_ROOT")


def test_two_analyzers_from_toml_files(tmp_path):
    (tmp_path / "strict.toml").write_text('policy = "strict-policy.toml"\n[limits]\npossible_values = 4\n')
    (tmp_path / "strict-policy.toml").write_text('[variables.bash]\nextend_readonly = ["PROJECT_ROOT"]\n')
    (tmp_path / "inline.toml").write_text('[policy.devices.posix]\nextend_null = ["/dev/zero"]\n')
    strict, inline = load_config(tmp_path / "strict.toml"), load_config(tmp_path / "inline.toml")
    assert strict.limits.possible_values == 4 and inline.limits.possible_values != 4
    assert deletes(Analyzer(strict, evidence=MemoryEvidence({}))) == ["delete /work/x (recursive)"]
    assert deletes(Analyzer(inline, evidence=MemoryEvidence({}))) == ["delete /x (recursive)"]
    assert "/dev/zero" in inline.policy.devices[next(iter(inline.policy.devices))].null
    assert "/dev/zero" not in DEFAULT_POLICY.devices[next(iter(DEFAULT_POLICY.devices))].null


def test_a_policy_cannot_be_changed_after_loading():
    policy = load_policy()
    with pytest.raises(TypeError):
        policy.variables["bash"] = None
    with pytest.raises(AttributeError):
        policy.devices.clear()


@pytest.mark.parametrize("mapping, message", [
    ([], "must be a table"), ({"rules": []}, "rules must be a table"), ({"rules": 5}, "rules must be a table"),
    ({"rules": {"disabled": 5}}, "list of rule ids"), ({"rules": {"disabled": "file.*"}}, "list of rule ids"),
    ({"limits": []}, "limits must be a table"), ({"limits": {"steps": "5"}}, "positive integer"),
    ({"limits": {5: 1}}, "unknown limits"), ({"shell": 5}, "shell must be a string"),
], ids=["list", "rules-list", "rules-int", "disabled-int", "disabled-str", "limits-list", "limit-str", "limit-key",
        "shell"])
def test_a_malformed_configuration_is_a_configuration_error(mapping, message):
    from command_inspector import ConfigurationError
    with pytest.raises(ConfigurationError, match=message):
        AnalyzerConfig.from_mapping(mapping)
