"""Customer assistant.

The model only chooses an intent. It never sees credentials, never picks whose
data is read, and never moves money: a transfer request comes back as a proposal
the customer must submit to POST /transfers themselves. Model output is treated
like any other untrusted input and validated before use.
"""

from __future__ import annotations

import re
from typing import Annotated, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError

from .store import Store

# The example is a demo account. It also gives the ZAP scan a value that gets past validation.
AccountId = Annotated[str, Field(pattern=r"^[A-Z]{3}-\d{4}$", examples=["AOI-1001"])]


class Balance(BaseModel):
    model_config = ConfigDict(extra="forbid")
    intent: Literal["balance"]


class Transactions(BaseModel):
    model_config = ConfigDict(extra="forbid")
    intent: Literal["transactions"]
    account: AccountId


class ProposeTransfer(BaseModel):
    model_config = ConfigDict(extra="forbid")
    intent: Literal["propose_transfer"]
    source: AccountId
    destination: AccountId
    amount_cents: Annotated[int, Field(gt=0, le=1_000_000)]


class Unknown(BaseModel):
    model_config = ConfigDict(extra="forbid")
    intent: Literal["unknown"]


Intent = Annotated[
    Balance | Transactions | ProposeTransfer | Unknown, Field(discriminator="intent")
]
_INTENT = TypeAdapter(Intent)


class IntentModel(Protocol):
    """Anything that turns a customer message into intent JSON."""

    def classify(self, message: str) -> str: ...


class RuleModel:
    """Offline default, so the app, tests and pipeline need no model account."""

    _transfer = re.compile(
        r"(?:send|transfer|pay)\s+(?:€|eur\s*)?(\d{1,5})(?:\.(\d{2}))?\s+(?:euro\s+)?"
        r"from\s+([A-Z]{3}-\d{4})\s+to\s+([A-Z]{3}-\d{4})",
        re.IGNORECASE,
    )
    _account = re.compile(r"[A-Z]{3}-\d{4}", re.IGNORECASE)

    def classify(self, message: str) -> str:
        if match := self._transfer.search(message):
            euros, cents, source, destination = match.groups()
            return ProposeTransfer.model_construct(
                intent="propose_transfer",
                source=source.upper(),
                destination=destination.upper(),
                amount_cents=int(euros) * 100 + int(cents or 0),
            ).model_dump_json()
        account = self._account.search(message)
        if account and re.search(r"transactions?|history|spent", message, re.IGNORECASE):
            return Transactions(
                intent="transactions", account=account.group().upper()
            ).model_dump_json()
        if re.search(r"balance|how much", message, re.IGNORECASE):
            return '{"intent": "balance"}'
        return '{"intent": "unknown"}'


def answer(model: IntentModel, store: Store, owner: str, message: str) -> dict:
    """Run one turn. `owner` comes from the access token, never from the model."""
    try:
        intent = _INTENT.validate_json(model.classify(message))
    except ValidationError:
        intent = Unknown(intent="unknown")

    if isinstance(intent, Balance):
        return {"intent": "balance", "accounts": store.accounts(owner)}
    if isinstance(intent, Transactions):
        if store.account(owner, intent.account):
            return {
                "intent": "transactions",
                "transactions": store.transactions(owner, intent.account),
            }
        return {"intent": "unknown", "message": "I can't find that account."}
    if isinstance(intent, ProposeTransfer):
        if store.account(owner, intent.source):
            return {
                "intent": "propose_transfer",
                "requires_confirmation": True,
                "proposal": intent.model_dump(exclude={"intent"}),
            }
        return {"intent": "unknown", "message": "I can't find that account."}
    return {
        "intent": "unknown",
        "message": "I can show balances and transactions, or prepare a transfer.",
    }
