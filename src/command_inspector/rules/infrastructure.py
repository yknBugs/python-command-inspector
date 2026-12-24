"""infrastructure.*: what infrastructure tools (aws, gcloud, gsutil, az,
terraform, tofu, pulumi, kubectl, helm, Slurm) do to cloud and cluster resources and to their own settings,
from ``InfraTarget`` effects (``commands/infrastructure.py``), as github.*
for gh. A read or a change is sensitive when the policy's infrastructure
lists match it, and so is a destroy (aws iam delete-role,
gcloud kms keys versions destroy: resource.sensitive-change). terraform
destroy stays resource.destroy: what the configuration holds is not known. Local checks (``terraform validate``, ``terraform fmt -check``)
record nothing."""
from __future__ import annotations

from collections.abc import Callable, Iterable

from ..core.targets import InfraTarget, TargetClassifier
from ..core.effects import Effect
from .execution import _Found
from .report import Finding

_TEXTS = {
    "resource.read": ("Reads cloud or cluster resources: {what}", "It reads the state of cloud or cluster resources or "
                      "infrastructure (a list, a description, a plan, a job queue or a dry run) and changes nothing."),
    "resource.sensitive-read": ("Reads sensitive cloud or cluster data: {what}", "It reads what grants access: a secret, a "
                                "key, credentials or a token a service hands out, or who may do what."),
    "resource.change": ("Changes cloud or cluster resources: {what}", "It creates or changes real resources in the cloud "
                        "account or cluster (a deployment, a release, a job): they may cost money or compute time, "
                        "and others see the change."),
    "resource.sensitive-change": ("Changes access to cloud or cluster resources: {what}", "It changes who or what may "
                                  "reach the account's resources: identities, permissions, policies, secrets, "
                                  "keys or network exposure."),
    "resource.destroy": ("Destroys cloud or cluster resources: {what}", "It deletes real resources (or cancels jobs) and, often, their data; "
                         "what it deletes may not be recoverable."),
    "config.read": ("Reads an infrastructure tool's setting: {what}", "It reads the tool's own settings."),
    "config.sensitive-read": ("Reads infrastructure credentials: {what}", "It shows a credential or token the "
                              "tool keeps."),
    "config.change": ("Changes an infrastructure tool's setting: {what}", "It changes how the tool works from "
                      "now on: which account, project or region later commands act on."),
    "config.sensitive-change": ("Changes infrastructure credentials: {what}", "It stores or changes the "
                                "credentials the tool, and every later command, acts with."),
}


def _rule(target: InfraTarget, classifier: TargetClassifier) -> str:
    policy = classifier.policy.infrastructure
    area, operation = target.kind.split(".")
    sensitive = policy.resource(target.match) if area == "resource" else policy.config(target.match)
    if not sensitive:
        return target.kind
    # Destroying what grants access (an IAM role, a key, a firewall rule) changes access.
    return f"{area}.sensitive-change" if operation == "destroy" else f"{area}.sensitive-{operation}"


def infrastructure_findings(effects: Iterable[Effect], classifier: TargetClassifier,
                            enabled: Callable[[str], bool]) -> list[Finding]:
    found = _Found(enabled)
    for effect in effects:
        target = effect.target
        if not isinstance(target, InfraTarget):
            continue
        kind = _rule(target, classifier)
        what = target.describe()
        title, detail = _TEXTS[kind]
        found.add("infrastructure." + kind, effect, effect.command or target.program, title.format(what=what),
                  detail, {"program": target.program, "operation": target.detail, "name": target.name,
                           "values": [what]})
    return found.findings()
