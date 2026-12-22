"""Examples that prove each Semgrep rule fires, and stays quiet, where it should.

Run with: semgrep scan --test security/semgrep
This file is never imported.
"""
# ruff: noqa


def queries(db, name):
    # ruleid: sql-built-from-string
    db.execute(f"SELECT * FROM accounts WHERE name = '{name}'")
    # ruleid: sql-built-from-string
    db.execute("SELECT * FROM accounts WHERE name = " + name)
    # ok: sql-built-from-string
    db.execute("SELECT * FROM accounts WHERE name = ?", (name,))


# ruleid: endpoint-without-user
@app.get("/accounts/search")
def search(name: str):
    return []


# ok: endpoint-without-user
@app.get("/accounts")
def accounts(limit: int, user: User):
    return []


# ok: endpoint-without-user
@app.get("/healthz")
def health():
    return {}


def money(body):
    # ruleid: money-as-float
    total = float(body.amount_cents)
    # ok: money-as-float
    return int(body.amount_cents), float(body.ratio)


def tokens(token, key):
    # ruleid: jwt-check-disabled
    jwt.decode(token, options={"verify_signature": False})
    # ok: jwt-check-disabled
    jwt.decode(token, key, algorithms=["HS256"])


def assistant(model, message):
    plan = model.classify(message)
    # ruleid: model-output-executed
    eval(plan)
    # ok: model-output-executed
    parse(plan)
