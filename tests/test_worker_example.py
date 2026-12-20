"""Offline use of the application examples across a checkpoint boundary."""

import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import pytest
from examples.production.worker import begin, run_slice

from domainflow import DomainFlow, Operation, ReplaceRequest
from tests.test_flow import IP, NEW, OLD, Memory, Probe


@pytest.mark.asyncio
async def test_checkpoint_failure_stops_before_call_and_can_restore() -> None:
    dns = Memory()
    flow = DomainFlow(dns=dns, checks=Probe())
    plan = await flow.plan(ReplaceRequest(old=OLD, new=NEW, target=IP))
    saved: list[str] = []

    async def save(key: str, revision: int, payload: str) -> None:
        state = Operation.model_validate_json(payload)
        assert (key, revision) == (state.id, state.revision)
        if state.intent and not state.outcome:
            raise OSError("store unavailable")
        saved.append(payload)

    initial = await begin(flow, plan, save)
    assert saved == [initial.model_dump_json()]
    with pytest.raises(OSError, match="store unavailable"):
        await run_slice(flow, initial, save)
    assert dns.log == []
    restored = Operation.model_validate_json(saved[-1])

    async def persist(key: str, revision: int, payload: str) -> None:
        assert key == initial.id and revision > Operation.model_validate_json(saved[-1]).revision
        saved.append(payload)

    final = await run_slice(DomainFlow(dns=dns, checks=Probe()), restored, persist)
    assert final.status == "succeeded" and dns.log == ["write"]
    assert any(json.loads(payload)["intent"] for payload in saved)
    assert Operation.model_validate_json(saved[-1]) == final


@pytest.mark.asyncio
async def test_preview_entrypoint_never_applies_a_plan(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from examples.production import __main__ as cli

    dns = Memory()

    @asynccontextmanager
    async def fake_flow(_settings: object) -> AsyncIterator[DomainFlow]:
        yield DomainFlow(dns=dns, checks=Probe())

    monkeypatch.setattr(cli, "open_flow", fake_flow)
    monkeypatch.setattr(cli, "load_settings", object)
    status = await cli.preview(["--old", OLD, "--new", NEW, "--target", IP, "--host", "www"])
    assert status == 0 and dns.log == []
    summary = json.loads(capsys.readouterr().out)
    assert summary["sites"] == 1 and summary["changes"] == 1
    assert IP not in str(summary)


@pytest.mark.asyncio
async def test_finished_job_does_not_recommit_a_checkpoint() -> None:
    flow = DomainFlow(dns=Memory(), checks=Probe())
    op = (await flow.replace(old=OLD, new=NEW, target=IP)).operation

    async def unexpected_save(_key: str, _revision: int, _payload: str) -> None:
        pytest.fail("The store already contains this revision")

    assert await run_slice(flow, op, unexpected_save) == op


@pytest.mark.asyncio
async def test_invalid_settings_stop_before_client_start(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import os

    from examples.production import __main__ as cli

    for key in tuple(os.environ):
        if key.upper().startswith("DOMAINFLOW_"):
            monkeypatch.delenv(key)
    monkeypatch.setenv("DOMAINFLOW_CLOUDFLARE__API_TOKEN", "redact this input")
    assert await cli.preview(["--old", OLD, "--new", NEW]) == 2
    output = capsys.readouterr()
    assert not output.out and "redact this input" not in output.err


@pytest.mark.asyncio
async def test_preview_blocked_returns_status_without_zone_data(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from examples.production import __main__ as cli

    @asynccontextmanager
    async def unavailable(_settings: object) -> AsyncIterator[DomainFlow]:
        yield DomainFlow()

    monkeypatch.setattr(cli, "load_settings", object)
    monkeypatch.setattr(cli, "open_flow", unavailable)
    assert await cli.preview(["--old", OLD, "--new", NEW, "--target", IP]) == 1
    summary = json.loads(capsys.readouterr().out)
    assert summary["blockers"] == 1 and "target" not in summary


@pytest.mark.asyncio
async def test_cli_reports_missing_resolver_without_a_traceback(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from unittest.mock import patch

    from dns.resolver import NoResolverConfiguration
    from examples.production import __main__ as cli

    monkeypatch.setattr(cli, "load_settings", object)
    with patch.object(cli, "open_flow", side_effect=NoResolverConfiguration):
        assert await cli.preview(["--old", OLD, "--new", NEW, "--target", IP]) == 1
    assert capsys.readouterr().err == "Preview unavailable. Check DNS and network configuration.\n"
