"""The report has a budget of its own: each rule reports at most
``findings_per_rule`` findings, so a long command cannot make a report many
times its size. What is left out is counted, per rule."""
from command_inspector import Analyzer, AnalyzerConfig, MemoryEvidence
from command_inspector.core.limits import Limits


def analyze(command, **limits):
    config = AnalyzerConfig(limits=Limits(**limits)) if limits else None
    return Analyzer(config, evidence=MemoryEvidence({"/w": None})).analyze(command, "/w")


def test_defaults():
    assert Limits().findings_per_rule == 256 and Limits().arguments == 512


def test_each_rule_keeps_its_first_findings_and_counts_the_rest():
    command = "; ".join(f"rm /etc/n{i}" for i in range(5))
    data = analyze(command, findings_per_rule=3)
    by_rule: dict[str, list] = {}
    for finding in data["findings"]:
        by_rule.setdefault(finding["rule"], []).append(finding)
    assert {rule: len(found) for rule, found in by_rule.items()} == {
        "file.delete.outside-workspace": 3, "file.delete.sensitive": 3, "file.delete.missing": 3}
    assert data["omitted_findings"] == {"file.delete.outside-workspace": 2, "file.delete.sensitive": 2,
                                        "file.delete.missing": 2}
    assert data["num_findings"] == 9
    # The first ones, in source order.
    assert [f["data"]["targets"] for f in by_rule["file.delete.missing"]] == [["/etc/n0"], ["/etc/n1"], ["/etc/n2"]]


def test_a_rule_under_its_limit_is_not_cut():
    data = analyze("rm /etc/a; rm /etc/b; kubectl get pods", findings_per_rule=2)
    assert "omitted_findings" not in data
    data = analyze("rm /etc/a; rm /etc/b; rm /etc/c; kubectl get pods", findings_per_rule=2)
    assert sum(f["rule"] == "execution.tool-invoked" for f in data["findings"]) == 1
    assert "execution.tool-invoked" not in data["omitted_findings"]


def test_highest_level_findings_are_kept_first():
    from command_inspector.rules import _bounded
    from command_inspector.rules.catalog import Level
    from command_inspector.rules.report import Finding

    def finding(level, title):
        return Finding("execution.tool-invoked", level, "t", title, "")
    ordered = sorted([finding(Level.LOW, "a"), finding(Level.HIGH, "b"), finding(Level.MEDIUM, "c")],
                     key=lambda f: -f.level)   # as evaluate orders them
    report = _bounded(ordered, 2)
    assert [f.title for f in report.findings] == ["b", "c"]
    assert report.omitted == {"execution.tool-invoked": 1}


def test_a_long_command_keeps_a_report_of_bounded_size():
    import json
    command = "; ".join(f"rm -rf /etc/n{i}" for i in range(2000))
    data = analyze(command)
    assert all(count <= 256 for count in _counts(data).values())
    assert len(json.dumps(data)) < 2 * 1024 * 1024


def _counts(data):
    counts: dict[str, int] = {}
    for finding in data["findings"]:
        counts[finding["rule"]] = counts.get(finding["rule"], 0) + 1
    return counts
