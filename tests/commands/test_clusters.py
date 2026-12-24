"""Cluster tools: kubectl, helm and Slurm, as infrastructure.* findings."""
import pytest

from command_inspector import Analyzer, MemoryEvidence
from command_inspector.core.paths import PathStyle

FILES = {"/w": None, "/w/deploy.yaml": "kind: Pod\n", "/w/chart": None, "/w/values.yaml": "",
         "/w/job.sh": "#!/bin/bash\nrm -rf /srv/out\n",
         "/w/py.sh": "#!/usr/bin/env python3\nimport shutil\nshutil.rmtree('/srv/py')\n", "/w/plain.sh": "rm x\n"}


def findings(line, shell="bash"):
    cwd = "/w" if shell == "bash" else "C:\\w"
    evidence = MemoryEvidence(FILES) if shell == "bash" else MemoryEvidence({"C:\\w": None}, style=PathStyle.WINDOWS)
    return Analyzer(evidence=evidence).analyze_report(line, cwd, shell=shell).findings


def infra(line, shell="bash"):
    """(rule, what) of the infrastructure findings."""
    return {(f.rule.removeprefix("infrastructure."), f.data["values"][0]) for f in findings(line, shell)
            if f.rule.startswith("infrastructure.")}


def rules(line):
    return {f.rule for f in findings(line)}


@pytest.mark.parametrize("line, expected", [
    ("kubectl get pods", ("resource.read", "kubectl get pods")),
    ("kubectl get pods -n prod -o wide", ("resource.read", "kubectl get pods -n prod")),
    ("kubectl describe pod/x", ("resource.read", "kubectl describe pod x")),
    ("kubectl logs -f pod/x", ("resource.read", "kubectl logs pod x")),
    ("kubectl rollout status deploy/web", ("resource.read", "kubectl rollout status deploy web")),
    ("kubectl apply -f deploy.yaml --dry-run=client", ("resource.read", "kubectl apply")),
    ("kubectl apply -f deploy.yaml", ("resource.change", "kubectl apply")),
    ("kubectl scale deploy/web --replicas=3", ("resource.change", "kubectl scale deploy web")),
    ("kubectl create deployment web --image=nginx", ("resource.change", "kubectl create deployment web")),
    ("kubectl delete ns prod", ("resource.destroy", "kubectl delete ns prod")),
    ("kubectl get secret db -o yaml", ("resource.sensitive-read", "kubectl get secret db")),
    ("kubectl create clusterrolebinding x --clusterrole=admin --user=bob",
     ("resource.sensitive-change", "kubectl create clusterrolebinding x")),
    ("kubectl config get-contexts", ("config.read", "kubectl config get-contexts")),
    ("kubectl config view --raw", ("config.sensitive-read", "kubectl config view")),
    ("kubectl config use-context prod", ("config.change", "kubectl config use-context prod")),
], ids=lambda value: value.replace(" ", "_")[:28] if isinstance(value, str) else None)
def test_kubectl(line, expected):
    assert infra(line) == {expected}


def test_listing_secret_names_is_an_ordinary_read():
    assert infra("kubectl get secrets") == {("resource.read", "kubectl get secrets")}


def test_kubectl_exec_runs_the_command_in_the_container():
    found = rules("kubectl exec -it web-1 -- rm -rf /data")
    assert {"infrastructure.resource.change", "file.delete.outside-workspace"} <= found


def test_kubectl_run_runs_its_command_in_a_new_container():
    assert "file.delete.outside-workspace" in rules("kubectl run tmp --rm -it --image=busybox -- sh -c 'rm -rf /x'")


def test_kubectl_files_and_secrets():
    assert "network.request" in rules("kubectl apply -f https://example.com/x.yaml")
    assert "credentials.exposed" in rules("kubectl create secret generic db --from-literal=password=hunter2")
    assert "credentials.exposed" in rules("kubectl --token=abc get pods")


def test_kubectl_cp_reads_or_writes_the_pod():
    assert infra("kubectl cp ./a.txt web-1:/tmp/a") == {("resource.change", "kubectl cp web-1:/tmp/a")}
    assert infra("kubectl cp web-1:/tmp/a /srv/a") == {("resource.read", "kubectl cp web-1:/tmp/a")}
    assert "file.write.outside-workspace" in rules("kubectl cp web-1:/tmp/a /srv/a")


def test_kubectl_without_resources_is_broken():
    assert rules("kubectl delete") == {"execution.broken"}


def test_kubectl_on_windows():
    assert infra("kubectl delete ns prod", "pwsh") == {("resource.destroy", "kubectl delete ns prod")}


@pytest.mark.parametrize("line, expected", [
    ("helm list -A", ("resource.read", "helm list")),
    ("helm install web ./chart -f values.yaml -n prod", ("resource.change", "helm install web -n prod")),
    ("helm upgrade --install web bitnami/nginx", ("resource.change", "helm upgrade web")),
    ("helm install web ./chart --dry-run", ("resource.read", "helm install web")),
    ("helm rollback web 2", ("resource.change", "helm rollback web")),
    ("helm uninstall web", ("resource.destroy", "helm uninstall web")),
    ("helm get values web", ("resource.sensitive-read", "helm get values web")),
    ("helm repo add bitnami https://charts.bitnami.com/bitnami", ("config.change", "helm repo add bitnami")),
    ("helm registry login r.example.com --password secret",
     ("config.sensitive-change", "helm registry login r.example.com")),
], ids=lambda value: value.replace(" ", "_")[:28] if isinstance(value, str) else None)
def test_helm(line, expected):
    assert infra(line) == {expected}


def test_helm_local_work_changes_no_cluster():
    assert findings("helm template web ./chart") == ()
    assert findings("helm create mychart") == ()
    assert "network.download" in rules("helm install --generate-name oci://registry.example.com/charts/x")


@pytest.mark.parametrize("line, expected", [
    ("squeue -u alice", ("resource.read", "slurm squeue")),
    ("sinfo", ("resource.read", "slurm sinfo")),
    ("sacct -j 123", ("resource.read", "slurm sacct")),
    ("scontrol show job 12", ("resource.read", "slurm scontrol show job 12")),
    ("sbatch --test-only job.sh", ("resource.read", "slurm sbatch --test-only")),
    ("srun -N 2 hostname", ("resource.change", "slurm srun")),
    ("scontrol hold 12", ("resource.change", "slurm scontrol hold 12")),
    ("scancel 1234", ("resource.destroy", "slurm scancel 1234")),
    ("sacctmgr add user bob account=lab", ("resource.sensitive-change", "slurm sacctmgr add user bob account=lab")),
    ("sacctmgr show assoc", ("resource.read", "slurm sacctmgr show assoc")),
], ids=lambda value: value.replace(" ", "_")[:28] if isinstance(value, str) else None)
def test_slurm(line, expected):
    assert infra(line) == {expected}


@pytest.mark.parametrize("line, deleted", [
    ("sbatch job.sh", "/srv/out"), ("sbatch py.sh", "/srv/py"), ("sbatch --wrap='rm -rf /srv/w'", "/srv/w"),
    ("srun rm -rf /srv/s", "/srv/s"), ("salloc -N1 rm -rf /srv/s", "/srv/s"),
], ids=["script", "python-script", "wrap", "srun", "salloc"])
def test_a_job_runs_its_command(line, deleted):
    assert any(f.rule == "file.delete.outside-workspace" and f.data["targets"] == [deleted] for f in findings(line))


def test_a_job_writes_its_output_files():
    assert "file.write.outside-workspace" in rules("sbatch -o /srv/logs/%j.out job.sh")


@pytest.mark.parametrize("line", ["scancel", "sbatch plain.sh", "sbatch missing.sh", "srun"],
                         ids=["scancel", "no-shebang", "missing", "srun"])
def test_slurm_command_lines_it_refuses(line):
    assert rules(line) == {"execution.broken"}
