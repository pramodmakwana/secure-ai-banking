# Runbook

For the team that runs the gate after handover.

## Every week

- Look at last night's `Checks` run on `main`. A new vulnerability shows up there first.
- Download recent `decision` artifacts into one folder, one subfolder per run, then run
  `python -m shipgate.cli metrics FOLDER`.
- Review Dependabot pull requests. For an MCP server update, run `make agents-pins`, **read the tool
  descriptions**, then update the hashes.

| If you see | Then |
|---|---|
| False positives above 20% | Tune the noisiest rule this week |
| The same block again and again | Write an example or a template, not another reminder |
| Exceptions renewed twice | Raise it with the owner's manager. It is now a decision, not a delay |
| Scans failing to finish | Fix this first. People learn to ignore a gate that breaks |

## The gate blocks everything

1. Open several runs. If all name the same scan, its tool or download is broken.
2. Fix it forward in a pull request to `scripts/` or `security/`. Because the rules come from `main`,
   that pull request is itself judged by the broken version. An administrator may bypass
   the ruleset for this one change. GitHub records it.
3. Write down what happened and add a test.

**Don't** remove the report from `security/gate.yaml` to get moving. That switches the scan off quietly.

## Emergency fix to production

Use the normal path. It takes minutes and keeps the evidence. If the gate itself is down, two
people agree in writing, an administrator bypasses the ruleset, and the change goes through
the gate afterwards.

The cluster still refuses unsigned images. That is intended.

## Suspected leaked credential

1. Revoke it now. Investigate after.
2. Find where it was used: provider logs, workflow runs, agent logs.
3. Remove it from the code, and from history if the repository is public.
4. Ask why scanning didn't stop it, and add a rule.

## Suspected compromised action, tool or package

1. Search `.github/workflows/`, `scripts/tools.lock` and the lock files for the version.
2. List runs that used it. Treat every credential those jobs could reach as leaked.
3. Move to a known good commit or checksum.
4. Find affected releases from their SBOMs, rebuild them and deploy the new digest.

## Suspected hijacked agent

1. Stop it, and revoke its identity's access.
2. Check its log: `python -m shipgate.cli audit .shipgate/mcp-audit.jsonl`. Refused calls show what it was trying to do.
3. Close its open pull requests. Review what was merged since the first odd entry.
4. Find the text that caused it, and add it to the tests.

## Roll back

Deploy the previous release's digest. Its signature is still valid:

```bash
scripts/render.sh ghcr.io/pramodmakwana/secure-ai-banking@sha256:PREVIOUS | kubectl apply -f -
```

## Handover checklist

- [ ] The receiving team has merged a rule change and released once, without help
- [ ] They have practised one incident from this page
- [ ] Code owners and environment reviewers are their people, not ours
- [ ] They know the open risks in the [threat model](threat-model.md) and accept or plan each one
- [ ] Our access is removed

## Reusing this elsewhere

The gate, broker and policies hold nothing about a client. What is specific sits in `security/`.
Before you take a pattern from one client to another:

1. Check that the contract and the client allow it, in writing.
2. Take the pattern, not the content: no names, findings, hosts, thresholds or screenshots.
3. Have someone outside the engagement read it for anything that identifies the client.
4. Record where it came from and who approved it.
