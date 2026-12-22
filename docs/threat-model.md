# Threat model: pipeline and AI-assisted code

**What we protect:** the code that reaches customers, the credentials that can release it, and
customer data.

**Who we don't trust:** outside contributors, packages and actions from the internet, text
that an agent reads, and an agent's own output. A single insider is limited but not fully stopped.

```mermaid
flowchart TB
    subgraph outside[Not trusted]
        text[Issues, web pages, files] --> model[Model]
        packages[Packages and actions]
        fork[Pull requests]
    end
    subgraph agent[Agent workspace]
        model <--> broker[MCP broker] <--> tools[Repository tools]
    end
    subgraph ci[Pull request jobs: read-only token]
        scans[Scans] --> gate[Gate, run from main]
    end
    subgraph release[Release jobs: signing identity]
        build[Build and sign] --> verify[Verify]
    end
    tools --> fork --> scans
    packages --> scans
    gate -- person approves --> build
    verify -- person approves --> cluster[Cluster admission check]
```

## AI assistants and agents

IDs refer to the [OWASP MCP Top 10](https://owasp.org/www-project-mcp-top-10/).

| Threat | Control | Tested by |
|---|---|---|
| Planted text takes over the agent (MCP06) | Limits hold whatever the model wants: no tool to merge, no path to the pipeline or policy. Suspicious text is marked as data | `test_hijacked_coding_agent_is_contained` |
| A tool's description changes to mislead the model (MCP03, MCP04) | The hash of every reviewed tool is pinned. A changed tool disappears | `test_changed_tool_description_removes_the_tool` |
| Agent rights grow over time (MCP02, MCP07) | Tools, arguments and paths are listed per agent. The rest is refused | `test_paths_outside_the_limits` |
| Someone adds an MCP server beside the broker (MCP09) | The gate blocks `.mcp.json` entries that skip the broker | `test_scan` |
| Secrets or customer data reach the model (MCP01, MCP10) | Tool results are redacted. Tools get no tokens | `test_results_are_cleaned` |
| Nobody can tell what an agent did (MCP08) | Hash-chained log of every call, allowed or refused | `test_audit_log_shows_tampering` |
| The model invents a package and an attacker registers it | New direct packages must be on the approved list | `test_made_up_package_is_caught` |
| The agent makes tests pass by weakening them | Removed or skipped tests need a person. Silencing a scanner in code blocks | `test_weakened_tests_are_caught` |
| Two AIs approve each other | Only a person who isn't the author counts, on the exact commit | `test_weak_approvals_do_not_count` |
| A customer tricks the bank's assistant | The model only picks an intent. The account owner comes from the token, and transfers need a separate request | `test_hostile_model_output_is_contained` |

## Pipeline

| Threat | Control |
|---|---|
| A pull request edits the rules that judge it | Scans and gate run from the base branch. Rule files need an approval |
| A popular action is hijacked, as happened to [Trivy's in March 2026](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23) | Actions are pinned to commits, tools to checksums. Updates wait 7 days. Release credentials exist only in release jobs |
| Text in a title or branch name runs as a command | Policy bans `${{ }}` inside scripts |
| A stolen CI credential is reused | There are none to steal long-term. Jobs get short-lived tokens with listed rights |
| A runner sends data out | GitHub-hosted runners are thrown away after each job. Outgoing connections are recorded |
| Someone builds a release elsewhere | Signature and provenance must name this repository's build workflow and tag, at release and again in the cluster |
| A tag is moved after approval | Everything after the build uses the image digest |
| A failed scan looks like a clean one | A missing or broken report blocks |
| Evidence is edited later | The bundle has a manifest of hashes and is signed. The AWS bucket refuses deletion |

## Still open

Be ready to name these. Each has a next step.

1. **A pull request can edit its own workflow file.** GitHub runs the version in the pull request.
   Code owner review is the control today. In an organisation, a ruleset that requires a workflow
   from a separate repository closes it.
2. **`run_tests` runs code the agent wrote.** It gets no credentials, but it has the same user
   account and network as the broker, so it could change the log or the workspace. Run agents in
   a throwaway container with no network.
3. **Runner network monitoring only records.** After a few weeks of data, switch `egress-policy`
   to `block` with a list of allowed hosts.
4. **We claim SLSA Build Level 2, not 3.** The build workflow is separate, but lives in
   the same repository, so the same people can change both. Move it to a repository owned by the
   platform team.
5. **Pattern matching misses clever injection text.** That is why it only adds a warning, and
   the limits don't depend on it.
6. **The hash-chained log shows edits, not a complete rewrite.** Send entries to a separate system
   for that.
7. **The login has no rate limit or lockout.** Put one at the gateway before real use.
