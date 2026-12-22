# Decisions and what they cost

**One gate instead of a pass or fail per scanner.** Developers get one list, and one place
decides. The cost is code of our own to maintain, and a bug there affects every change. That is
why the decision is a short policy with its own tests.

**Policy in Rego, facts in Python.** Security can read and test the rules without reading Python,
and the same tool checks workflows, Kubernetes and Terraform. The cost is one more language.

**Block on new problems, not old ones.** A baseline lets a team with a thousand old findings switch
the gate on today. The cost is that old problems stay until someone plans the work. The baseline
is visible in every run so it isn't forgotten.

**Don't block on a vulnerability that has no fix.** Blocking gives the developer nothing to do and
teaches them to look for a way around. Critical ones still block, because then
someone should decide. The cost is shipping with known, listed weaknesses for a while.

**Same checks for all code, whoever wrote it.** AI detectors guess, and people forget labels. The cost is
that people also have to get new packages approved.

**An AI review never counts as an approval.** Two models can share a blind spot, and one planted
text can fool both. The cost is reviewer time, which becomes the bottleneck as AI writes more.
Small changes and good tests help more than a second AI.

**A broker in front of MCP, instead of trusting each server.** One place to limit, clean and log. The cost
is that a new tool needs a policy entry first, and that results lose everything except text.

**Keyless signing.** There is no key to steal, rotate or lose. The cost is depending on
Sigstore and GitHub's identity service, and that signatures appear in a public log. A client who can't
accept that would sign with a key in their own KMS.

**Our own tool installer instead of vendor actions.** Checksums stop a hijacked download, and
fewer third parties run in the pipeline. The cost is updating `tools.lock` by hand.

**Newer versions than Semgrep asks for.** Semgrep pins two packages with known vulnerabilities.
We override them, and its rule tests pass. The cost is running a combination its makers
don't support, so remove the override when they catch up.

**SQLite and one replica.** Enough to show safe transfers. It isn't how a bank would store money.
