# Setup

## On your computer

You need Linux on x86-64 (WSL works), Python 3.13, Docker, `jq` and `make`.

```bash
make setup
make lint test
make scan image dast gate   # what the pipeline runs
```

`make setup` puts every tool inside this folder and checks each download against
[`scripts/tools.lock`](../scripts/tools.lock).

## On GitHub

The repository must be public, or in an organisation whose plan includes artifact
attestations for private repositories. If your repository isn't
`pramodmakwana/secure-ai-banking`, replace that name in `deploy/`, `scripts/terraform-plan.sh`
and `.github/CODEOWNERS`.

1. **Push `main`.** The Checks workflow should pass.
2. **Protect `main`:** Settings, Rules, Rulesets, New branch ruleset.
   - Require a pull request, one approval, and review from code owners.
   - Dismiss old approvals when new commits arrive.
   - Require the status check `gate`.
   - Block force pushes.
3. **Protect release tags:** a tag ruleset for `v*` that restricts who creates them and blocks
   updates and deletions.
4. **Make a person approve releases:** Settings, Environments, `production`, add required
   reviewers.
5. **Limit what workflows can do:** Settings, Actions, General. Set the default token to
   read-only and don't let Actions approve pull requests.
6. **Record it:** write where the evidence is in
   [`assessment/answers.yaml`](../assessment/answers.yaml), then run `make assess`.

### Working alone

GitHub doesn't let you approve your own pull request, and neither does the gate. Let the agent
open pull requests under its own GitHub App identity. Then you are the independent reviewer.

### The review agent

Add the secret `ANTHROPIC_API_KEY`, then run the "AI review" workflow with a pull request number.

## First release

```bash
git tag -s v1.0.0 -m "First release"
git push origin v1.0.0
```

The Release workflow builds, signs, verifies, waits for your approval, then publishes the
evidence. To check a release yourself:

```bash
GITHUB_REPOSITORY=pramodmakwana/secure-ai-banking \
  scripts/verify-release.sh ghcr.io/pramodmakwana/secure-ai-banking@sha256:... v1.0.0 result.json
```

## Kubernetes

Install [Kyverno](https://kyverno.io), then:

```bash
kubectl apply -f deploy/admission/
scripts/render.sh ghcr.io/pramodmakwana/secure-ai-banking@sha256:... | kubectl apply -f -
kubectl -n bank create secret generic bank-secrets \
  --from-literal=jwt-secret="$(openssl rand -hex 32)"
```

## AWS (optional, costs money)

Review the plan before you apply it. The evidence bucket uses Object Lock, so what you put
there stays for a year.

```bash
cd deploy/terraform
terraform init
terraform plan -var account_id=... -var github_repository=owner/name
```

After applying, set these repository variables from the outputs: `AWS_RELEASE_ROLE`,
`AWS_REGION`, `AWS_REGISTRY_URL` and `AWS_EVIDENCE_BUCKET`. The next release copies its image and
evidence to AWS. No access key is involved.
