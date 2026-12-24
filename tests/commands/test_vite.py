"""vite: dev and preview servers, and builds into the output folder."""
import pytest

from command_inspector import Analyzer, MemoryEvidence


def findings(line):
    evidence = MemoryEvidence({"/w": None, "/w/dist": None, "/w/dist/a.js": "x", "/srv": None, "/srv/www": None})
    return Analyzer(evidence=evidence).analyze_report(line, "/w").findings


def rules(line):
    return sorted({f.rule for f in findings(line)})


@pytest.mark.parametrize("line", ["vite", "vite dev", "vite preview", "vite build", "vite build web --watch",
                                  "vite optimize --force", "npx vite build", "vite --config other.config.ts"],
                         ids=["serve", "dev", "preview", "build", "watch", "optimize", "npx", "config"])
def test_work_in_the_workspace_on_localhost_is_quiet(line):
    assert findings(line) == ()


@pytest.mark.parametrize("line, where", [
    ("vite --host", "0.0.0.0:5173"), ("vite --host 0.0.0.0 --port 3000", "0.0.0.0:3000"),
    ("vite preview --host", "0.0.0.0:4173"), ("yarn vite --host", "0.0.0.0:5173"),
], ids=["host", "port", "preview", "yarn"])
def test_a_server_on_every_address_listens(line, where):
    [finding] = findings(line)
    assert finding.rule == "network.request" and finding.title == f"Listens on {where}"


def test_building_outside_the_workspace():
    assert rules("vite build --outDir /srv/www") == ["file.write.outside-workspace"]
    assert rules("vite build --outDir /srv/www --emptyOutDir") == ["file.delete.outside-workspace",
                                                                    "file.write.outside-workspace"]
    assert rules("pnpm vite build --outDir ../out") == ["file.write.outside-workspace"]


def test_options_it_does_not_model():
    assert "execution.unknown-option" in rules("vite --frob")
