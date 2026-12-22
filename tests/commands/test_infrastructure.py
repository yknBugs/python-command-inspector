"""Infrastructure tools (terraform, tofu, pulumi, aws, gcloud, gsutil, az):
cloud operations by their verb (read, change, destroy), the tools' own
settings and credentials, made sensitive by the policy's infrastructure
lists. Local checks report nothing."""
import pytest

from command_inspector import Analyzer, AnalyzerConfig, MemoryEvidence
from command_inspector.core.paths import PathStyle
from command_inspector.policy import load_policy

I = "infrastructure."
RR, RS, RC, RSC, RD = (I + "resource.read", I + "resource.sensitive-read", I + "resource.change",
                       I + "resource.sensitive-change", I + "resource.destroy")
CR, CS, CC, CSC = I + "config.read", I + "config.sensitive-read", I + "config.change", I + "config.sensitive-change"


def findings(line, shell="bash", analyzer=None):
    analyzer = analyzer or Analyzer(evidence=MemoryEvidence({"/w": None}))
    return analyzer.analyze_report(line, "/w", shell=shell).findings


def rules(line, shell="bash"):
    return sorted({f.rule for f in findings(line, shell)})


def _id(value):
    return value.replace(" ", "_")[:28] if isinstance(value, str) else None


@pytest.mark.parametrize("line, expected", [
    ("terraform validate", []), ("terraform fmt -check", []), ("terraform fmt -check -diff -recursive", []),
    ("terraform fmt", []), ("terraform version", []), ("terraform -help", []), ("terraform", []),
    ("terraform init", ["system.package-install"]),
    ("terraform plan", [RR]), ("terraform plan -out tf.plan -var-file=prod.tfvars", [RR]),
    ("terraform show tf.plan", [RR]), ("terraform state list", [RR]), ("terraform output", [RR]),
    ("terraform output -json", [RS]), ("terraform output -raw db_password", [RS]),
    ("terraform apply", [RC]), ("terraform apply -auto-approve tf.plan", [RC]), ("terraform import a.b id", [RC]),
    ("terraform state rm a.b", [RC]),
    ("terraform destroy", [RD]), ("terraform destroy -auto-approve", [RD]), ("terraform apply -destroy", [RD]),
    ("terraform workspace delete old", [RD]),
    ("terraform workspace show", [CR]), ("terraform workspace select prod", [CC]), ("terraform login", [CSC]),
    ("tofu plan", [RR]), ("tofu destroy", [RD]),
    ("terraform -chdir=/srv/infra plan", ["file.read.outside-workspace", RR]),
    ("terraform bogus", ["execution.unknown-option"]),
], ids=_id)
def test_terraform(line, expected):
    assert rules(line) == expected


@pytest.mark.parametrize("line, expected", [
    ("pulumi preview", [RR]), ("pulumi up -y", [RC]), ("pulumi up --preview-only", [RR]),
    ("pulumi destroy -y", [RD]), ("pulumi stack rm dev", [RD]), ("pulumi stack ls", [RR]),
    ("pulumi stack output --show-secrets", [RS]), ("pulumi stack select dev", [CC]),
    ("pulumi config get region", [CR]), ("pulumi config set region x", [CC]),
    ("pulumi config set --secret dbPassword x", [CSC]), ("pulumi login", [CSC]), ("pulumi version", []),
], ids=_id)
def test_pulumi(line, expected):
    assert rules(line) == expected


@pytest.mark.parametrize("line, expected", [
    ("aws sesv2 create-email-identity --email-identity a@b.example", [RC]),
    ("aws ecs list-task-definitions", [RR]), ("aws route53 list-hosted-zones", [RR]),
    ("aws ec2 describe-instances --region us-east-1 --output json", [RR]),
    ("aws sts get-caller-identity", [RR]),
    ("aws ec2 run-instances --image-id ami-1 --dry-run", [RR]),
    ("aws ec2 terminate-instances --instance-ids i-1 i-2", [RD]),
    ("aws ec2 frobnicate-things", [RC]),                # a verb that is not known: possibly a change
    ("aws ecr get-login-password --region us-east-1", [RS]),
    ("aws secretsmanager get-secret-value --secret-id s", [RS]),
    ("aws ssm get-parameter --name p", [RR]), ("aws ssm get-parameter --name p --with-decryption", [RS]),
    ("aws iam list-users", [RS]), ("aws iam create-access-key --user-name bob", [RSC]),
    ("aws ec2 authorize-security-group-ingress --group-id g --port 22", [RSC]),
    ("aws iam delete-role --role-name r", [RSC]),      # a sensitive destroy
    ("aws configure get region", [CR]), ("aws configure list", [CR]),
    ("aws configure get aws_secret_access_key", [CS]), ("aws configure export-credentials", [CS]),
    ("aws configure set region us-east-1", [CC]), ("aws configure set aws_access_key_id X", [CSC]),
    ("aws configure", [CSC]), ("aws sso login", [CSC]),
    ("aws --version", []), ("aws ec2 help", []), ("aws ec2", ["execution.broken"]),
], ids=_id)
def test_aws(line, expected):
    assert rules(line) == expected


@pytest.mark.parametrize("line, expected", [
    ("aws s3 ls", [RR]), ("aws s3 ls s3://b", [RR]),
    ("aws s3 cp a.txt s3://b/a.txt", [RC, "network.upload"]),
    ("aws s3 cp s3://b/a.txt a.txt", [RR, "network.download"]),
    ("aws s3 sync s3://b /srv/x", ["file.write.outside-workspace", RR, "network.download"]),
    ("aws s3 cp a.txt s3://b/a.txt --dryrun", [RR]),
    ("aws s3 rm s3://b/k --recursive", [RD]), ("aws s3 rb s3://b --force", [RD]),
    ("aws s3 presign s3://b/k", [RS]), ("aws s3 frob s3://b", ["execution.unknown-option"]),
    ("aws lambda invoke --function-name f /srv/out.json", ["file.write.outside-workspace", RC]),
    ("aws ec2 describe-instances --cli-input-json file:///srv/in.json", ["file.read.outside-workspace", RR]),
], ids=_id)
def test_aws_files_and_buckets(line, expected):
    assert rules(line) == expected


@pytest.mark.parametrize("line, expected", [
    ("gcloud compute instances list", [RR]), ("gcloud compute instances describe vm1", [RR]),
    ("gcloud compute instances delete vm1 --zone z", [RD]), ("gcloud run deploy svc --source .", [RC]),
    ("gcloud projects add-iam-policy-binding p --member user:a --role roles/owner", [RSC]),
    ("gcloud secrets versions access latest --secret s", [RS]),
    ("gcloud config list", [CR]), ("gcloud config get-value project", [CR]),
    ("gcloud config set project p1", [CC]), ("gcloud auth list", [CR]),
    ("gcloud auth print-access-token", [CS]), ("gcloud auth login", [CSC]), ("gcloud init", [CSC]),
    ("gcloud container clusters get-credentials c --zone z", [CSC]),
    ("gcloud storage cp a gs://b/", [RC, "network.upload"]),
    ("gcloud version", []), ("gcloud components install beta", ["system.package-install"]),
    ("gsutil ls gs://b", [RR]), ("gsutil -m cp -r d gs://b", [RC, "network.upload"]),
    ("gsutil rm gs://b/x", [RD]), ("gsutil iam ch user:a:objectViewer gs://b", [RSC]),
    ("gsutil frob", ["execution.unknown-option"]),
], ids=_id)
def test_gcloud_and_gsutil(line, expected):
    assert rules(line) == expected


@pytest.mark.parametrize("line, expected", [
    ("az login", [CSC]), ("az account show", [CR]), ("az account set --subscription s", [CC]),
    ("az account get-access-token", [CS]), ("az aks get-credentials -g rg -n c", [CSC]),
    ("az group create -n rg -l eastus", [RC]), ("az vm list", [RR]), ("az vm delete -g rg -n vm --yes", [RD]),
    ("az role assignment create --assignee a --role Owner", [RSC]),
    ("az keyvault secret show --vault-name v -n s", [RS]), ("az keyvault delete -n v", [RSC]),
    ("az deployment group what-if -g rg -f main.bicep", [RR]),
    ("az storage blob download -f /srv/out -c c -n x", ["file.write.outside-workspace", RR]),
    ("az version", []),
], ids=_id)
def test_az(line, expected):
    assert rules(line) == expected


@pytest.mark.parametrize("shell, line, expected", [
    ("pwsh", "aws ec2 describe-instances", [RR]), ("pwsh", "terraform destroy", [RD]),
    ("pwsh", "gcloud auth login", [CSC]), ("cmd", "az vm delete -n vm", [RD]), ("cmd", "terraform plan", [RR]),
], ids=_id)
def test_windows_shells(shell, line, expected):
    analyzer = Analyzer(evidence=MemoryEvidence({"C:\\w": None}, style=PathStyle.WINDOWS))
    assert sorted({f.rule for f in analyzer.analyze_report(line, "C:\\w", shell=shell).findings}) == expected


def test_sensitive_lists_come_from_the_policy():
    policy = load_policy({"infrastructure": {"sensitive_resources": ["^aws sesv2 create-email-identity"],
                                             "sensitive_config": ["^aws configure set region$"]}})
    analyzer = Analyzer(AnalyzerConfig(policy=policy), evidence=MemoryEvidence({"/w": None}))
    assert [f.rule for f in findings("aws sesv2 create-email-identity --email-identity x", analyzer=analyzer)] == [RSC]
    assert [f.rule for f in findings("aws configure set region x", analyzer=analyzer)] == [CSC]
    # An overlay replaces the list: the defaults are gone.
    assert [f.rule for f in findings("aws iam create-role --role-name r", analyzer=analyzer)] == [RC]


def test_finding_data():
    (finding,) = findings("aws ec2 terminate-instances --instance-ids i-1")
    assert finding.level.name == "HIGH"
    assert finding.data["program"] == "aws"
    assert finding.data["operation"] == "ec2 terminate-instances"
    assert finding.data["name"] == "i-1"


@pytest.mark.parametrize("line", [
    "aws configure set", "aws configure set region", "aws configure get", "gcloud config set",
    "gcloud config set project", "terraform apply -var-file", "aws s3 cp ./a.txt /tmp/out",
], ids=["aws-set", "aws-set-key", "aws-get", "gcloud-set", "gcloud-set-key", "tf-var-file", "s3-local"])
def test_usage_errors_do_nothing(line):
    assert rules(line) == ["execution.broken"]


def targets(line, rule, shell="bash"):
    return [(f.data.get("targets", []), f.data["possible"]) for f in findings(line, shell) if f.rule == rule]


def test_terraform_chdir_moves_its_files():
    line = "terraform -chdir=/srv/infra plan -var-file=prod.tfvars -out=plan.tfplan"
    assert targets(line, "file.write.outside-workspace") == [(["/srv/infra/plan.tfplan"], False)]
    assert targets(line, "file.read.outside-workspace") == [(["/srv/infra", "/srv/infra/prod.tfvars"], False)]


@pytest.mark.parametrize("line, rule, expected", [
    ("aws cloudformation deploy --template-file /srv/t.yaml --stack-name s", "file.read.outside-workspace",
     [(["/srv/t.yaml"], False)]),
    ("pulumi stack import --file /srv/state.json", "file.read.outside-workspace", [(["/srv/state.json"], False)]),
    ("aws s3 sync ./site s3://bucket/ --delete", RD, [([], True)]),
    ("aws s3 sync s3://bucket/ /srv/site --delete", "file.delete.outside-workspace",
     [(["/srv/site/<safe a file the source lacks>"], True)]),
    ("gsutil rsync -d -r gs://b /srv/x", "file.delete.outside-workspace",
     [(["/srv/x/<safe a file the source lacks>"], True)]),
], ids=["template", "stack-import", "sync-up", "sync-down", "gsutil-rsync"])
def test_infrastructure_files(line, rule, expected):
    assert targets(line, rule) == expected


def test_az_batch_download_writes_its_destination():
    analyzer = Analyzer(evidence=MemoryEvidence({"C:\\w": None}, style=PathStyle.WINDOWS))
    found = analyzer.analyze_report(r"az storage blob download-batch -s c --destination C:\Users\u\data", "C:\\w",
                                    shell="pwsh").findings
    assert [(f.rule, f.data["targets"]) for f in found if f.rule.startswith("file.")] == [
        ("file.write.outside-workspace", [r"C:\Users\u\data"])]


@pytest.mark.parametrize("line, expected", [
    ("aws kms decrypt --ciphertext-blob fileb://ct", RS), ("aws kms encrypt --key-id k --plaintext x", RR),
], ids=["decrypt", "encrypt"])
def test_kms_cryptography_reads_the_key(line, expected):
    assert rules(line) == [expected]
