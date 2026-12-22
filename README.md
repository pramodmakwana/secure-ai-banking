# Secure AI Banking

A delivery pipeline for teams whose code is partly written and reviewed by AI. A small
banking API is the thing being delivered. The pipeline around it is the point.

**The question it answers:** when an AI assistant can write a pull request in a minute, how
do you keep releasing quickly without shipping its mistakes, or letting a hijacked assistant
ship an attacker's code?

All customers, accounts and data are made up.

## See it work

```bash
make setup   # Linux x86-64, Python 3.13, Docker, jq
make demo    # about a minute
```

The demo puts one feature, "search my accounts", through the gate three times:

| Attempt | Result | Why |
|---|---|---|
| Careless AI-written version, approved by an AI reviewer | Blocked | SQL injection, no sign-in check, a leaked secret, an unknown package, a deleted test and a silenced scanner |
| Done properly, approved by an AI reviewer | Blocked | AI advice is not an approval |
| Done properly, approved by a person | Passes | |

## How it fits together

```mermaid
flowchart LR
    dev[Developer] --> pr[Pull request]
    coder[Coding agent] --> broker[MCP broker] --> pr
    pr --> scans[Scans and tests] --> gate{Release gate}
    reviewer[Review agent] -. advice .-> person[Person]
    person -- approval --> gate
    gate --> main[main] --> build[Build and sign]
    build --> verify{Verify and gate}
    verify --> approve[Person approves release] --> cluster{Cluster checks signature}
    cluster --> app[Banking API]
```

| Part | Where | What it does |
|---|---|---|
| Banking API | [`app/`](app/) | Accounts, transfers and an assistant that can propose a transfer but not make one |
| Release gate | [`shipgate/`](shipgate/), [`policy/release/`](policy/release/release.rego) | Merges scanner reports into one list. Policy decides, and says why |
| AI-change checks | [`shipgate/change.py`](shipgate/change.py) | Catches made-up packages, deleted tests, silenced scanners and edits to protected files |
| MCP broker | [`shipgate/mcp_broker.py`](shipgate/mcp_broker.py), [`security/mcp-policy.yaml`](security/mcp-policy.yaml) | Gives each agent only its own tools and paths, removes secrets, logs every call |
| Two agents | [`agents/`](agents/) | One writes code and can't review. One reviews and can't write. Neither can merge |
| Supply chain | [`build-and-sign.yml`](.github/workflows/build-and-sign.yml), [`verify-release.sh`](scripts/verify-release.sh) | SBOM, keyless signature and build provenance, all checked again before release |
| Deployment | [`deploy/`](deploy/) | Hardened Kubernetes manifests, signature check at admission, Terraform for AWS |
| Assessment | [`shipgate/assess.py`](shipgate/assess.py) | Scores any repository against a target state and lists the gaps in order |

## Ideas worth stealing

- **A change can't loosen the rules that judge it.** The scans and the gate run from the
  protected branch, with the change checked out beside them as data.
- **A missing report blocks.** A scanner that crashed is not a clean scan. The ZAP job also
  fails if ZAP never got past sign-in.
- **A finding must be something the developer can act on.** Duplicates are merged,
  vulnerabilities with no released fix become one line, and old findings can be set aside in
  a baseline. Secrets never can.
- **Exceptions end.** Each has an owner, a different approver, a ticket and at most 90 days.
- **The checks don't depend on an "AI" label.** The label only adds a required human review.

## Documents

- [Setup](docs/setup.md): GitHub settings, first release, optional AWS
- [Assessment method](docs/assessment.md): how to assess a team and set a target
- [Threat model](docs/threat-model.md): the pipeline, the agents, and what is still open
- [AI coding policy](docs/ai-coding-policy.md): what assistants may do
- [Developer playbook](docs/developer-playbook.md): what to do when the gate blocks you
- [Runbook](docs/runbook.md): operating the gate, incidents, handover
- [Decisions](docs/decisions.md): trade-offs, and what each choice costs

## What has been tested, and what hasn't

Tested in a Linux container: the Python, policy, Semgrep and Terraform tests, all scanners
including ZAP against the running container, the demo, the agents with a scripted model, and the
admission policy with a throwaway signing key.

Not tested yet:

- **The GitHub workflows.** They pass `actionlint` and the workflow policy but have not run.
- **Keyless signing and provenance.** They need GitHub's identity, so the first release tests them.
- **The agents with a live Claude model.** That needs an API key.
- **A real cluster and a real AWS account.** The manifests, policy and plan are checked offline.
