from importlib.metadata import version

import pytest
from pydantic import ValidationError

from domainflow import HostMapping, __version__


def test_installed_metadata() -> None:
    assert __version__ == version("domainflow")


def test_mapping_round_trip() -> None:
    mapping = HostMapping(old="API.Old.test.", new="api.NEW.test")
    assert mapping.old == "api.old.test"
    assert mapping.new == "api.new.test"
    assert mapping.required
    assert HostMapping.model_validate_json(mapping.model_dump_json()) == mapping


@pytest.mark.parametrize(
    "host",
    [
        "",
        "@",
        "*.test",
        "-a.test",
        "a-.test",
        "localhost",
        ".a.test",
        "x..test",
        "a.test..",
        "https://a.test",
        "127.0.0.1",
        "пример.test",
        "a" * 64 + ".test",
        ("a." * 127) + "x",
    ],
)
def test_invalid_host(host: str) -> None:
    with pytest.raises(ValidationError):
        HostMapping(old=host, new="new.test")


def test_same_host_after_normalization() -> None:
    with pytest.raises(ValidationError, match="must differ"):
        HostMapping(old="OLD.test.", new="old.test")


def test_unknown_fields_cannot_leak_to_checkpoint() -> None:
    with pytest.raises(ValidationError, match="extra_forbidden"):
        HostMapping.model_validate({"old": "a.test", "new": "b.test", "api_key": "example"})
