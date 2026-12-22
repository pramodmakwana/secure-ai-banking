# Assessing a team's delivery

The aim is a target the client agrees with and can measure, not a list of tools.

## 1. Understand how they ship (first week)

| Ask | Because |
|---|---|
| Walk me through the last change that reached production. | The real path often differs from the documented one |
| How long did it take, and where did it wait? | New controls must not make the longest wait longer |
| Which branches release, and who can push to them? | This is what an attacker would aim for |
| What happens when a scan fails? | If people click past it, the scan protects nothing |
| Which AI tools do people use, including unofficial ones? What can those reach? | Unlisted tools are the ones nobody limits |
| Which credentials can the pipeline use, and how old are they? | Long-lived keys are the usual way in |
| What would make you switch this off? | Tells you the friction budget |

## 2. Measure

```bash
python -m shipgate.cli assess --root ../client-repo \
  --answers answers.yaml --target target.yaml > assessment.md
```

The command looks for evidence of 22 controls in the repository. `answers.yaml` holds what a
repository can't show, such as branch rules. Each control has a weight from 1 to 3 by how much
harm its absence allows.

It finds whether a control **exists**, not whether it works well. Check the important ones by hand:
plant a harmless fake secret and see whether anything stops it.

## 3. Agree a target

Set a percentage per area in `target.yaml`, then agree outcomes with an owner and a date.

| Outcome | How it is measured |
|---|---|
| No release without verified provenance | Release decisions in the evidence |
| Security adds less than 10 minutes to a pull request | Workflow run times |
| Fewer than 1 in 5 blocking findings is a false positive | `security/triage.yaml`, through `shipgate metrics` |
| No exception past its end date | `shipgate metrics` |

These numbers are starting points for the conversation, not industry standards.

## 4. Order the work

1. **Stop the worst quickly:** branch rules, secret scanning, pinned actions, job permissions.
2. **Make decisions visible:** run the gate without requiring it, and tune until people trust it.
3. **Block new problems only:** put old findings in the baseline and require the gate.
4. **Prove what you ship:** signing, provenance and the check at deployment.
5. **Limit the agents:** broker, separate identities, human approval.
