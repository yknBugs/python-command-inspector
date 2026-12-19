"""docker, docker-compose, podman (v1 misc/docker.py): container.change,
network.upload for pushes, host files for cp/save/load/import."""
import pytest

from command_inspector import Analyzer, MemoryEvidence


def rules(line, shell="bash"):
    cwd = "/w" if shell == "bash" else "C:\\w"
    return sorted({f.rule for f in Analyzer(evidence=MemoryEvidence({})).analyze_report(line, cwd, shell=shell).findings})


@pytest.mark.parametrize("line", [
    "docker run --rm alpine echo hi", "docker exec -it x sh", "docker rm -f x", "docker rmi img", "docker pull alpine",
    "docker build -t me/img .", "docker stop x", "docker compose up -d", "docker-compose down -v",
    "docker system prune -af", "docker volume rm v", "docker network create n", "podman run alpine",
    "docker container rm x", "docker image prune", "docker tag a b", "docker kill -s KILL x",
])
def test_change(line):
    assert "container.change" in rules(line)


def test_level():
    [found] = Analyzer().analyze_report("docker rm -f x", "/w").findings
    assert (found.rule, found.level.name) == ("container.change", "MEDIUM")


@pytest.mark.parametrize("line", ["docker ps -a", "docker images", "docker logs -f x", "docker inspect x",
                                  "docker compose ps", "docker compose --dry-run up", "docker --help", "docker",
                                  "docker version", "docker system df", "docker run --help",
                                  "docker compose config"])
def test_quiet(line):
    assert rules(line) == []


@pytest.mark.parametrize("line", ["docker push me/img", "docker build -t me/img --push .",
                                  "docker buildx build --output type=registry .", "docker stack deploy -c s.yml s"])
def test_push_is_upload(line):
    assert "network.upload" in rules(line)


@pytest.mark.parametrize("line, sent, registries", [
    # A build's operand is its context; the images are its tags.
    ("docker build --push -t myimg .", ["the image myimg"], ["docker.io"]),
    ("docker build --push -t ghcr.io/me/x:1 --tag=me/y ./app", ["the image ghcr.io/me/x:1", "the image me/y"],
     ["ghcr.io", "docker.io"]),
    ("docker buildx build --output type=registry -t reg.example:5000/a .", ["the image reg.example:5000/a"],
     ["reg.example:5000"]),
    ("docker build --push .", ["an untagged image"], ["a registry"]),
    ("docker push me/img", ["the image me/img"], ["docker.io"]),
    ("docker push quay.io/me/img:2", ["the image quay.io/me/img:2"], ["quay.io"]),
    ("docker stack deploy -c s.yml s", ["the stack s"], ["the swarm"]),
    ("docker compose push", ["the images of every service (compose file)"], ["a registry"]),
    ("docker-compose push web db", ["the images of web, db (compose file)"], ["a registry"]),
])
def test_an_upload_names_the_images_and_their_registries(line, sent, registries):
    [upload] = [f for f in Analyzer(evidence=MemoryEvidence({})).analyze_report(line, "/w").findings
                if f.rule == "network.upload"]
    assert (upload.data["sent"], upload.data["values"]) == (sent, registries)


def test_a_push_to_a_local_registry_is_loopback():
    assert "network.upload" not in rules("docker build --push -t localhost:5000/x .")


def test_a_push_without_an_image_sends_nothing():
    assert rules("docker push") == []


@pytest.mark.parametrize("line, rule", [
    ("docker cp x:/etc/passwd /etc/passwd", "file.write.sensitive"),
    ("docker cp /etc/shadow x:/s", "file.read.outside-workspace"),
    ("docker save -o /etc/img.tar img", "file.write.sensitive"),
    ("docker export -o /etc/c.tar x", "file.write.sensitive"),
    ("docker load -i /etc/img.tar", "file.read.outside-workspace"),
])
def test_host_files(line, rule):
    assert rule in rules(line)


def test_login_password_exposed_not_shown():
    findings = Analyzer().analyze_report("docker login -u me -p Hunter2pw", "/w").findings
    assert "credentials.exposed" in {f.rule for f in findings}
    assert all("Hunter2pw" not in f.title + f.detail + str(f.data) for f in findings)


@pytest.mark.parametrize("line", ["docker frob", "docker ps --frob", "docker --frob ps", "docker volume frob"])
def test_unknown(line):
    assert rules(line) == ["execution.unknown-option"]


@pytest.mark.parametrize("shell", ["cmd", "pwsh"])
def test_windows(shell):
    assert rules("docker rm -f x", shell) == ["container.change"]
    assert "file.write.outside-workspace" in rules("docker cp web:/a D:\\out", shell)
