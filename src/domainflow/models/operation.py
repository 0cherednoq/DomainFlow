"""Persistent plan and execution journal. All transitions produce new values."""

from datetime import datetime
from hashlib import sha256
from typing import Literal, Self
from uuid import uuid4

from pydantic import Field, model_validator

from .dns import (
    Access,
    Change,
    ChangeSet,
    Delegation,
    DomainFlowError,
    Failure,
    Outcome,
    Record,
    Registration,
    Snapshot,
    Value,
    Zone,
)
from .requests import Request

type Status = Literal[
    "planned",
    "running",
    "waiting",
    "action_required",
    "succeeded",
    "partial",
    "failed",
    "cancelled",
]
type Phase = Literal[
    "dns.ensure_zone",
    "dns.preserve",
    "dns.publish",
    "registrar.delegate",
    "delegation.wait",
    "dns.activate",
    "dns.wait_active",
    "site.verify",
    "old.cleanup",
    "old.verify",
    "domain.inspect",
]


def uid() -> str:
    return uuid4().hex


class Timing(Value):
    interval: float = Field(default=5, gt=0)
    step: float = Field(default=600, gt=0)
    operation: float = Field(default=3600, gt=0)
    retry: float = Field(default=60, gt=0)
    budget: float = Field(default=30, gt=0)


class Step(Value):
    id: str
    group: Phase
    role: str = "dns"
    name: str
    dependencies: tuple[str, ...] = ()
    status: Status | Literal["pending", "retrying", "blocked", "skipped"] = "pending"
    change: Change | None = None
    required: bool = True
    created_at: datetime
    started_at: datetime | None = None
    observed_at: datetime | None = None
    completed_at: datetime | None = None
    next_run_at: datetime | None = None
    deadline: datetime | None = None
    retry_deadline: datetime | None = None
    not_before: datetime | None = None
    active_ms: int = 0
    wait_ms: int = 0
    attempts: int = 0
    reason: str | None = None
    error: Failure | None = None
    expected_ns: tuple[str, ...] = ()
    actual_ns: tuple[str, ...] = ()
    passed: tuple[str, ...] = ()
    outcome: Outcome | None = None

    def definition(self) -> tuple[object, ...]:
        return (
            self.id,
            self.group,
            self.name,
            self.role,
            self.dependencies,
            self.change,
            self.required,
            self.expected_ns,
        )


class Plan(Value):
    id: str = Field(default_factory=uid)
    request: Request
    created_at: datetime
    domain: str
    provider: str
    account_id: str
    create_access: Access = Access.UNKNOWN
    zone: Zone | None = None
    target: Snapshot | None = None
    source: Snapshot | None = None
    old: Snapshot | None = None
    desired: tuple[Record, ...] = ()
    parent: Delegation | None = None
    registrar_provider: str | None = None
    registrar_account: str | None = None
    registration: Registration | None = None
    registrar_ns: tuple[str, ...] = ()
    preserve: ChangeSet | None = None
    publish: ChangeSet | None = None
    cleanup: ChangeSet | None = None
    cleanup_error: str | None = None
    steps: tuple[Step, ...] = ()
    warnings: tuple[str, ...] = ()
    blockers: tuple[str, ...] = ()
    confirmations: tuple[str, ...] = ()
    approved: tuple[str, ...] = ()

    def digest(self) -> str:
        payload = self.model_dump_json(exclude={"id", "approved"})
        return sha256(payload.encode()).hexdigest()

    def sealed(self) -> Self:
        return self.model_copy(update={"id": self.digest()})

    def check(self) -> None:
        if self.id != self.digest() or not set(self.approved) <= set(self.confirmations):
            raise ValueError("Plan data has changed")

    def confirm(self, *tokens: str) -> Self:
        if not set(tokens) <= set(self.confirmations):
            raise DomainFlowError("stale_plan")
        return self.model_copy(update={"approved": tuple(dict.fromkeys(self.approved + tokens))})


class Summary(Value):
    total: int
    completed: int
    skipped: int
    waiting: int
    failed: int
    active: tuple[str, ...]


class Operation(Value):
    version: Literal[1]
    id: str = Field(default_factory=uid)
    revision: int = 0
    plan: Plan
    steps: tuple[Step, ...]
    status: Status = "planned"
    reason: str | None = None
    intent: str | None = None
    outcome: Outcome | None = None
    created_at: datetime
    observed_at: datetime
    started_at: datetime | None = None
    completed_at: datetime | None = None
    next_run_at: datetime | None = None
    deadline: datetime
    timing: Timing
    current: Snapshot | None = None
    old: Snapshot | None = None
    observed: Snapshot | None = None

    @model_validator(mode="after")
    def graph(self) -> Self:
        return self.validate_state()

    def validate_state(self) -> Self:
        self.plan.check()
        if tuple(s.definition() for s in self.steps) != tuple(
            s.definition() for s in self.plan.steps
        ):
            raise ValueError("Unexpected execution graph")
        if self.intent and not any(s.id == self.intent for s in self.steps):
            raise ValueError("Unknown intent")
        return self

    def confirm(self, *tokens: str) -> Self:
        return self.model_copy(
            update={"plan": self.plan.confirm(*tokens), "revision": self.revision + 1}
        )

    @property
    def summary(self) -> Summary:
        return Summary(
            total=len(self.steps),
            completed=sum(s.status == "succeeded" for s in self.steps),
            skipped=sum(s.status == "skipped" for s in self.steps),
            waiting=sum(s.status in {"waiting", "retrying", "blocked"} for s in self.steps),
            failed=sum(s.status == "failed" for s in self.steps),
            active=tuple(s.id for s in self.steps if s.status == "running"),
        )

    @property
    def duration_ms(self) -> int:
        return int(
            ((self.completed_at or self.observed_at) - self.created_at).total_seconds() * 1000
        )


class SiteResult(Value):
    name: str
    required: bool
    ready: bool
    passed: tuple[str, ...]
    reason: str | None


class Result(Value):
    operation: Operation
    status: Status
    primary: Status
    cleanup: Status | None
    sites: tuple[SiteResult, ...]
    remaining: tuple[Record, ...]
    warnings: tuple[str, ...]
    reason: str | None


class Observation(Value):
    check: str
    source: str
    observed_at: datetime
    value: Zone | Registration | Delegation | Snapshot | bool | None = None
    reason: str | None = None


class Report(Value):
    domain: str
    observations: tuple[Observation, ...]
