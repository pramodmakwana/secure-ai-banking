from __future__ import annotations

import threading

import pytest
from fastapi.testclient import TestClient

from bank.auth import issue_token
from bank.config import Settings
from bank.main import create_app, seed_demo
from bank.store import Store, TransferError

SETTINGS = Settings(jwt_secret="t" * 40)
PASSWORD = "correct horse"


class FixedModel:
    def __init__(self, output: str) -> None:
        self.output = output

    def classify(self, message: str) -> str:
        return self.output


@pytest.fixture
def store():
    store = Store(":memory:")
    seed_demo(store, PASSWORD)
    return store


@pytest.fixture
def client(store):
    return TestClient(create_app(SETTINGS, store))


def headers(user="aoife", **extra):
    return {"Authorization": f"Bearer {issue_token(user, SETTINGS.jwt_secret, 5)}", **extra}


def pay(client, key="key-00000001", user="aoife", **changes):
    body = {"source": "AOI-1001", "destination": "BRE-2001", "amount_cents": 5_000, **changes}
    return client.post("/transfers", json=body, headers=headers(user, **{"Idempotency-Key": key}))


def balance(store, owner, account):
    return store.account(owner, account)["balance_cents"]


def test_login(client):
    good = client.post("/login", json={"username": "aoife", "password": PASSWORD})
    token = good.json()["access_token"]
    ok = client.get("/accounts", headers={"Authorization": f"Bearer {token}"})
    assert [row["id"] for row in ok.json()] == ["AOI-1001", "AOI-1002"]
    for username in ("aoife", "nobody"):
        bad = client.post("/login", json={"username": username, "password": "wrong"})
        assert bad.status_code == 401


@pytest.mark.parametrize(
    "token",
    [
        None,
        "junk",
        issue_token("aoife", "x" * 40, 5),
        issue_token("aoife", SETTINGS.jwt_secret, -1),
    ],
)
def test_bad_tokens_are_refused(client, token):
    sent = {"Authorization": f"Bearer {token}"} if token else {}
    assert client.get("/accounts", headers=sent).status_code == 401


def test_other_customers_accounts_look_missing(client):
    assert client.get("/accounts/BRE-2001/transactions", headers=headers()).status_code == 404
    assert client.get("/accounts/ZZZ-9999/transactions", headers=headers()).status_code == 404


def test_transfer_moves_money_once(client, store):
    assert pay(client).status_code == 201
    again = pay(client)
    assert again.status_code == 200
    assert balance(store, "aoife", "AOI-1001") == 245_000
    assert balance(store, "brendan", "BRE-2001") == 95_000
    history = client.get("/accounts/AOI-1001/transactions", headers=headers()).json()
    assert [row["id"] for row in history] == [again.json()["id"]]


def test_reused_key_for_another_transfer_conflicts(client):
    pay(client)
    assert pay(client, amount_cents=1).status_code == 409


@pytest.mark.parametrize(
    "changes",
    [
        {"source": "BRE-2001", "destination": "AOI-1001"},
        {"amount_cents": 250_001},
        {"amount_cents": 1_000_001, "source": "AOI-1002"},
        {"amount_cents": 0},
        {"amount_cents": -5},
        {"amount_cents": "5"},
        {"destination": "ZZZ-9999"},
        {"destination": "AOI-1001"},
        {"reference": "<script>"},
        {"approved": True},
    ],
)
def test_refused_transfers_change_nothing(client, store, changes):
    assert pay(client, **changes).status_code == 422
    assert balance(store, "aoife", "AOI-1001") == 250_000
    assert balance(store, "brendan", "BRE-2001") == 90_000


def test_parallel_transfers_cannot_overdraw(store):
    refused = []

    def spend(number):
        try:
            store.transfer("aoife", f"parallel-{number}", "AOI-1001", "BRE-2001", 100_000, "")
        except TransferError:
            refused.append(number)

    threads = [threading.Thread(target=spend, args=(n,)) for n in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(refused) == 6
    assert balance(store, "aoife", "AOI-1001") == 50_000


def ask(client, message):
    return client.post("/assistant", json={"message": message}, headers=headers()).json()


def test_assistant_reads_only_the_signed_in_customer(client):
    assert len(ask(client, "What is my balance?")["accounts"]) == 2
    assert ask(client, "Show transactions for BRE-2001")["intent"] == "unknown"


def test_assistant_proposes_but_never_moves_money(client, store):
    reply = ask(client, "Send 50 from AOI-1001 to BRE-2001")
    assert reply["requires_confirmation"] is True
    assert reply["proposal"]["amount_cents"] == 5_000
    assert balance(store, "aoife", "AOI-1001") == 250_000


@pytest.mark.parametrize(
    "output",
    [
        "not json",
        '{"intent": "drop_tables"}',
        '{"intent": "balance", "owner": "brendan"}',
        '{"intent": "transactions", "account": "x\' OR 1=1"}',
        '{"intent": "propose_transfer", "source": "BRE-2001",'
        ' "destination": "AOI-1001", "amount_cents": 5}',
    ],
)
def test_hostile_model_output_is_contained(store, output):
    client = TestClient(create_app(SETTINGS, store, FixedModel(output)))
    assert ask(client, "hello")["intent"] == "unknown"


def test_short_secret_stops_startup(monkeypatch):
    monkeypatch.setenv("BANK_JWT_SECRET", "short")
    with pytest.raises(RuntimeError):
        Settings.from_env()


def test_security_headers(client):
    response = client.get("/healthz")
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["Cache-Control"] == "no-store"
