# Developer playbook

Open the failed `gate` check and read its summary. It lists what blocks you and where.

## What the message means, and what to do

| Message | Do this |
|---|---|
| `sql-built-from-string` | Use `?` and pass values separately |
| `endpoint-without-user` | Add `user: User`, and use it to limit what the query returns |
| `money-as-float` | Use whole cents in an `int` |
| `Possible secret` | **Treat it as leaked. Replace the secret first**, then remove it. Deleting the line isn't enough, because history keeps it |
| `has a known vulnerability` | Update the package and rebuild the lock file |
| `not on the approved list` | Check the package, then add it to `security/gate.yaml` in a separate pull request |
| `Import of a package nobody declared` | An assistant may have made it up. Check that it exists before you install it |
| `Scanner warning silenced in code` | Remove the comment. If the scanner is wrong, see below |
| `Tests removed or skipped` | Put them back, or explain why to your reviewer |
| `needs a person's approval` | Ask someone who didn't write the change. A new commit needs a new approval |
| `Scan ... did not complete` | Look at that job's log. Re-run it if it was a network failure |

To rebuild the lock files after changing a `.in` file:

```bash
uv pip compile --generate-hashes app/requirements.in -o app/requirements.txt
uv pip compile --generate-hashes --override requirements-overrides.txt \
  requirements-dev.in -o requirements-dev.txt
```

## The scanner is wrong

1. Tell the security team, with the fingerprint shown beside the finding.
2. They mark it `"false"` in `security/triage.yaml`.
3. **If the rule is often wrong, we fix the rule** and add an example to
   `security/semgrep/bank.py`, so it stays fixed.
4. If it's one odd case, ask for an exception.

## The finding is right, but I can't fix it now

Ask for an exception in `security/exceptions.yaml`. You need a reason, a ticket, an end date within
90 days, and an approver other than you. The gate warns 14 days before it ends. Leaked secrets
can't have an exception.

## Before you push

`make lint test scan` takes about two minutes and runs the same checks.
