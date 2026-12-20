"""Offline checks for an application's settings and dependency injection."""

import os
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import DEFAULT, patch
from urllib.parse import parse_qs

import httpx
import pytest
from examples.production import replace
from examples.production.bootstrap import open_flow
from examples.production.settings import ConfigurationError, Settings, load_settings
from pydantic import ValidationError

from domainflow import Delegation, DomainFlow, DomainFlowError, MigrateRequest, Record
from tests.test_adapters import NAME, NS, ZONE, hosts, nameservers, page, xml
from tests.test_flow import NS as TARGET_NS
from tests.test_flow import Memory, Probe, Time

CF_VALUE = "offline-cloudflare-token"
NC_VALUE = "offline-namecheap-key"


def set_env(monkeypatch: pytest.MonkeyPatch, **values: str) -> None:
    for key, value in values.items():
        monkeypatch.setenv(f"DOMAINFLOW_{key.upper()}", value)


@pytest.fixture
def clean_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> pytest.MonkeyPatch:
    monkeypatch.chdir(tmp_path)
    for key in tuple(os.environ):
        if key.upper().startswith("DOMAINFLOW_"):
            monkeypatch.delenv(key, raising=False)
    return monkeypatch


@pytest.fixture
def cloudflare_env(clean_env: pytest.MonkeyPatch) -> pytest.MonkeyPatch:
    set_env(
        clean_env,
        cloudflare__account_id="account",
        cloudflare__api_token=CF_VALUE,
        request_timeout="4.5",
        concurrency="3",
    )
    return clean_env


@pytest.fixture
def namecheap_env(cloudflare_env: pytest.MonkeyPatch) -> pytest.MonkeyPatch:
    set_env(
        cloudflare_env,
        namecheap__api_user="demo",
        namecheap__api_key=NC_VALUE,
        namecheap__client_ip="192.0.2.12",
        namecheap__sandbox="true",
    )
    return cloudflare_env


def test_settings_load_only_environment_by_default(
    clean_env: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    (tmp_path / ".env").write_text(
        "DOMAINFLOW_CLOUDFLARE__ACCOUNT_ID=dotenv-account\n"
        f"DOMAINFLOW_CLOUDFLARE__API_TOKEN={CF_VALUE}\n",
        encoding="utf-8",
    )
    with pytest.raises(ValidationError, match="cloudflare"):
        Settings()

    set_env(clean_env, cloudflare__account_id="account", cloudflare__api_token=CF_VALUE)
    settings = Settings()
    assert settings.cloudflare.account_id == "account"
    assert settings.cloudflare.api_token.get_secret_value() == CF_VALUE
    assert settings.namecheap is None


def test_settings_validate_nested_environment_and_mask_credentials(
    namecheap_env: pytest.MonkeyPatch,
) -> None:
    settings = Settings()
    assert settings.request_timeout == 4.5
    assert settings.concurrency == 3
    assert settings.namecheap is not None
    assert settings.namecheap.api_user == "demo"
    assert settings.namecheap.api_key.get_secret_value() == NC_VALUE
    assert str(settings.namecheap.client_ip) == "192.0.2.12"
    assert settings.namecheap.sandbox is True
    assert settings.namecheap.as_source is False
    serialized = repr(settings) + settings.model_dump_json()
    assert CF_VALUE not in serialized
    assert NC_VALUE not in serialized

    set_env(namecheap_env, namecheap__client_ip="2001:db8::1")
    with pytest.raises(ValidationError, match=r"namecheap\.client_ip") as error:
        Settings()
    assert NC_VALUE not in str(error.value)
    assert "2001:db8::1" not in str(error.value)


def test_partial_namecheap_settings_hide_credentials(cloudflare_env: pytest.MonkeyPatch) -> None:
    set_env(cloudflare_env, namecheap__api_key=NC_VALUE)
    with pytest.raises(ValidationError, match=r"namecheap\.sandbox") as error:
        Settings()
    assert NC_VALUE not in str(error.value)
    assert "namecheap.api_user" in str(error.value)
    assert "namecheap.client_ip" in str(error.value)


@pytest.fixture
def offline_clients(
    monkeypatch: pytest.MonkeyPatch,
) -> dict[httpx.AsyncClient, list[httpx.Request]]:
    real_client = httpx.AsyncClient
    clients: dict[httpx.AsyncClient, list[httpx.Request]] = {}

    def create_client(
        *,
        headers: dict[str, str] | None = None,
        timeout: float,
        trust_env: bool,
        follow_redirects: bool,
    ) -> httpx.AsyncClient:
        requests: list[httpx.Request] = []

        def respond(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            if request.url.host == "api.cloudflare.com":
                assert request.method == "GET"
                assert request.headers["Authorization"] == f"Bearer {CF_VALUE}"
                if request.url.path == "/client/v4/zones/z/dns_records":
                    return httpx.Response(200, content=page(total=0).content)
                assert request.url.path == "/client/v4/zones"
                assert request.url.params["account.id"] == "account"
                return httpx.Response(200, content=page(dict(ZONE, name_servers=TARGET_NS)).content)
            assert request.url.host == "api.sandbox.namecheap.com"
            assert request.method == "POST"
            assert request.url.path == "/xml.response" and not request.url.query
            assert "Authorization" not in request.headers
            fields = parse_qs(request.content.decode())
            assert fields["ApiUser"] == ["demo"]
            assert fields["ApiKey"] == [NC_VALUE]
            assert fields["ClientIp"] == ["192.0.2.12"]
            (command,) = fields["Command"]
            if command == "namecheap.domains.getList":
                payload = xml(
                    '<DomainGetListResult><Domain ID="127" Name="new.test" User="demo" '
                    'IsExpired="false" IsLocked="false" IsOurDNS="true"/></DomainGetListResult>'
                    "<Paging><TotalItems>1</TotalItems><CurrentPage>1</CurrentPage>"
                    "<PageSize>100</PageSize></Paging>"
                )
            elif command == "namecheap.domains.dns.getList":
                payload = nameservers()
            else:
                assert command == "namecheap.domains.dns.getHosts"
                payload = hosts()
            return httpx.Response(200, content=payload.content)

        assert trust_env is False
        assert follow_redirects is False
        assert timeout == 4.5
        client = real_client(
            transport=httpx.MockTransport(respond),
            headers=headers,
            trust_env=trust_env,
            follow_redirects=follow_redirects,
            timeout=timeout,
        )
        clients[client] = requests
        return client

    monkeypatch.setattr(httpx, "AsyncClient", create_client)
    return clients


@pytest.mark.asyncio
@pytest.mark.usefixtures("namecheap_env")
async def test_open_flow_reuses_separate_clients(
    offline_clients: dict[httpx.AsyncClient, list[httpx.Request]],
) -> None:
    checks = Probe()
    async with open_flow(load_settings(), checks=checks) as flow:
        for _ in range(2):
            assert [zone.name for zone in await flow.zones.list()] == [NAME]
            assert [item.domain for item in await flow.registration.list()] == [NAME]
        await flow.verification.https(NAME)
        assert checks.log == [f"https:{NAME}"]
        assert len(offline_clients) == 2
        assert all(not client.is_closed for client in offline_clients)
        assert sorted(
            [request.url.host for request in requests] for requests in offline_clients.values()
        ) == [["api.cloudflare.com"] * 2, ["api.sandbox.namecheap.com"] * 2]

    assert all(client.is_closed for client in offline_clients)


@pytest.mark.asyncio
@pytest.mark.usefixtures("offline_clients")
async def test_namecheap_is_migration_source_only_when_enabled(
    namecheap_env: pytest.MonkeyPatch,
) -> None:
    checks = Probe()
    checks.parent = Delegation(nameservers=NS, ds=False, registered=True)
    request = MigrateRequest(domain=NAME)
    async with open_flow(load_settings(), checks=checks) as flow:
        blocked = await flow.plan(request)
        assert blocked.blockers == ("source_required",)

    set_env(namecheap_env, namecheap__as_source="true")
    async with open_flow(load_settings(), checks=checks) as flow:
        plan = await flow.plan(request)
        assert plan.source is not None
        assert plan.source.zone.provider == "namecheap"
        assert plan.source.zone.account_id == "sandbox:demo"
        assert {record.type for record in plan.source.records} == {"MX", "TXT"}
        assert plan.registrar_provider == "namecheap"
        assert plan.zone is not None and plan.zone.provider == "cloudflare"


@pytest.mark.asyncio
@pytest.mark.usefixtures("cloudflare_env")
async def test_open_flow_without_namecheap_closes_client_when_caller_fails(
    offline_clients: dict[httpx.AsyncClient, list[httpx.Request]],
) -> None:
    with pytest.raises(RuntimeError, match="caller failed"):
        async with open_flow(load_settings(), checks=Probe()) as flow:
            assert [zone.name for zone in await flow.zones.list()] == [NAME]
            with pytest.raises(DomainFlowError, match="unsupported"):
                await flow.registration.list()
            (client,) = offline_clients
            assert not client.is_closed
            raise RuntimeError("caller failed")

    assert client.is_closed


@pytest.mark.asyncio
@pytest.mark.usefixtures("namecheap_env")
async def test_open_flow_closes_first_client_when_second_client_setup_fails(
    offline_clients: dict[httpx.AsyncClient, list[httpx.Request]],
) -> None:
    with (
        patch.object(
            httpx,
            "AsyncClient",
            wraps=httpx.AsyncClient,
            side_effect=[DEFAULT, RuntimeError("second client failed")],
        ),
        pytest.raises(RuntimeError, match="second client failed"),
    ):
        async with open_flow(load_settings(), checks=Probe()):
            pytest.fail("flow was yielded before both clients were ready")

    (client,) = offline_clients
    assert client.is_closed


def test_startup_error_has_no_raw_values_or_exception_chain(clean_env: pytest.MonkeyPatch) -> None:
    set_env(clean_env, cloudflare__api_token=CF_VALUE, namecheap__api_key=NC_VALUE)
    with pytest.raises(ConfigurationError) as captured:
        load_settings()
    error = captured.value
    assert error.__context__ is error.__cause__ is None
    assert CF_VALUE not in repr(error) and NC_VALUE not in repr(error)
    assert not isinstance(error, ValidationError)


def test_invalid_nested_json_is_not_exposed(clean_env: pytest.MonkeyPatch) -> None:
    set_env(clean_env, cloudflare="{" + CF_VALUE)
    with pytest.raises(ConfigurationError) as captured:
        load_settings()
    assert captured.value.__context__ is captured.value.__cause__ is None
    assert CF_VALUE not in repr(captured.value)


@pytest.mark.asyncio
@pytest.mark.usefixtures("cloudflare_env")
async def test_replace_example_publishes_once(capsys: pytest.CaptureFixture[str]) -> None:
    dns = Memory()
    flow = DomainFlow(dns=dns, checks=Probe(), clock=Time())
    with patch.object(replace, "open_flow", return_value=nullcontext(flow)) as opened:
        assert await replace.main() == 0
        opened.assert_called_once_with(load_settings())
        assert await replace.main() == 0
    assert capsys.readouterr().out == "succeeded\nsucceeded\n"
    assert dns.log == ["write"]
    (record,) = dns.snapshot.records
    assert (record.name, record.type, record.content) == ("new.test", "A", "203.0.113.10")


@pytest.mark.asyncio
@pytest.mark.usefixtures("cloudflare_env")
async def test_replace_example_leaves_conflict_for_review(
    capsys: pytest.CaptureFixture[str],
) -> None:
    dns = Memory(NAME, Record(name=NAME, type="A", content="192.0.2.1"))
    flow = DomainFlow(dns=dns, checks=Probe(), clock=Time())
    with patch.object(replace, "open_flow", return_value=nullcontext(flow)):
        assert await replace.main() == 1
    assert capsys.readouterr().out == "action_required\n"
    assert not dns.log
