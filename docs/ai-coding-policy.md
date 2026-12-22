# AI coding policy

For everyone who uses an AI assistant or agent on this code. One page on purpose.

## The rule behind the rules

You are responsible for what you merge, whoever or whatever wrote it. If you can't explain a
line, it isn't ready.

## Do

- **Say so.** Add `Assisted-by: <tool>` or a `Co-Authored-By` line to the commit. It isn't a
  mark against you. It asks for a human review and lets us measure how AI-written changes do.
- **Give the assistant this repository's rules.** They are in [`CLAUDE.md`](../CLAUDE.md).
- **Read tests first.** Ask whether they would fail if the code were wrong.
- **Look up every new package.** Check that it exists, who maintains it and how old it is.
  Then add it to the approved list in its own pull request.

## Don't

- Don't paste customer data, credentials or incident details into any assistant.
- Don't connect an assistant to a system except through the MCP broker.
- Don't let an agent use your own account. Agents have their own identity and rights.
- Don't count an AI review as the review.

## What agents may do

| | Coding agent | Review agent | Person |
|---|---|---|---|
| Read code | Yes, except secrets | Yes, except secrets | Yes |
| Change app code and docs | Yes | No | Yes |
| Change sign-in code, pipeline, policy or deployment | No | No | With approval |
| Open a pull request | Yes | No | Yes |
| Comment on a change | No | Yes | Yes |
| Approve, merge or release | No | No | Yes, not their own |

The limits are enforced by [`security/mcp-policy.yaml`](../security/mcp-policy.yaml), not by
asking the model.
