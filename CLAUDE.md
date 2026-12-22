# Working in this repository

A small banking API (`app/`), the release gate that judges it (`shipgate/`, `policy/`,
`security/`) and two pipeline agents (`agents/`). All data is made up.

## Commands

- `make setup` once, then `make test` for all tests and `make lint` for style.
- `make scan` runs the scanners and `make gate` shows what the pipeline would decide.

## Rules for AI assistants

- Add `Assisted-by: <tool>` or a `Co-Authored-By` line to commits you help write.
- Don't add a package. Say which one you need and why, so a person can check it.
- Don't silence a scanner in code and don't remove or skip a test. If a finding is wrong,
  say so in the pull request.
- Leave these to a person unless the task is about them: `.github/`, `policy/`, `security/`,
  `deploy/`, `app/bank/auth.py`.
- Never put real customer data or credentials in code, tests, prompts or issues.

## Code that handles money

- Amounts are whole cents in `int`. Never use floats.
- Every query uses `?` parameters and is limited to the signed-in owner.
- The assistant may propose a transfer. Only `POST /transfers` moves money.
