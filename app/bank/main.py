from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Annotated

import jwt
from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field

from .assistant import AccountId, IntentModel, RuleModel, answer
from .auth import issue_token, read_token
from .config import Settings
from .store import IdempotencyConflict, Store, TransferError


class Login(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: Annotated[str, Field(min_length=1, max_length=64)]
    password: Annotated[str, Field(min_length=1, max_length=128)]


class Transfer(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source: AccountId
    destination: Annotated[AccountId, Field(examples=["BRE-2001"])]
    amount_cents: Annotated[int, Field(gt=0, strict=True, examples=[100])]
    reference: Annotated[
        str, Field(max_length=140, pattern=r"^[\w .,'/-]*$", examples=["Rent"])
    ] = ""


class Question(BaseModel):
    model_config = ConfigDict(extra="forbid")
    message: Annotated[str, Field(min_length=1, max_length=500)]


bearer = HTTPBearer(auto_error=False)


def current_user(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> str:
    try:
        if credentials is None:
            raise jwt.InvalidTokenError
        return read_token(credentials.credentials, request.app.state.settings.jwt_secret)
    except jwt.InvalidTokenError:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "Sign in required",
            headers={"WWW-Authenticate": "Bearer"},
        ) from None


User = Annotated[str, Depends(current_user)]


def seed_demo(store: Store, password: str) -> None:
    for user, account, balance in (("aoife", "AOI-1001", 250_000), ("brendan", "BRE-2001", 90_000)):
        store.add_user(user, password)
        store.add_account(account, user, "Current account", balance)
    store.add_account("AOI-1002", "aoife", "Savings", 1_000_000)


def create_app(
    settings: Settings, store: Store | None = None, model: IntentModel | None = None
) -> FastAPI:
    bank = store or Store(settings.database)
    intent_model = model or RuleModel()

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        yield
        bank.close()

    app = FastAPI(title="Secure AI Banking", lifespan=lifespan, docs_url=None, redoc_url=None)
    app.state.settings = settings

    @app.middleware("http")
    async def security_headers(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
        return response

    @app.get("/healthz")
    def health() -> dict:
        return {"status": "ok"}

    @app.post("/login")
    def login(body: Login) -> dict:
        if not bank.check_login(body.username, body.password):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Wrong user name or password")
        token = issue_token(body.username, settings.jwt_secret, settings.token_minutes)
        return {"access_token": token, "token_type": "bearer"}

    @app.get("/accounts")
    def accounts(user: User) -> list[dict]:
        return bank.accounts(user)

    @app.get("/accounts/{account_id}/transactions")
    def transactions(account_id: AccountId, user: User) -> list[dict]:
        # 404 for someone else's account too, so account numbers can't be probed.
        if not bank.account(user, account_id):
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Account not found")
        return bank.transactions(user, account_id)

    @app.post("/transfers", status_code=status.HTTP_201_CREATED)
    def transfer(
        body: Transfer,
        user: User,
        response: Response,
        idempotency_key: Annotated[str, Header(min_length=8, max_length=64)],
    ) -> dict:
        if body.amount_cents > settings.transfer_limit_cents:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Over the transfer limit")
        try:
            result, created = bank.transfer(user, idempotency_key, **body.model_dump())
        except IdempotencyConflict as error:
            raise HTTPException(status.HTTP_409_CONFLICT, str(error)) from None
        except TransferError as error:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(error)) from None
        if not created:
            response.status_code = status.HTTP_200_OK
        return result

    @app.post("/assistant")
    def assistant(body: Question, user: User) -> dict:
        return answer(intent_model, bank, user, body.message)

    return app
