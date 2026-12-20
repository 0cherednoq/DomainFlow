import pytest

from domainflow import HostMapping, Record, ReplaceRequest, Target


def test_selection_and_validation() -> None:
    req = ReplaceRequest(old="OLD.test.", new="new.test", hosts=("@", "api"), target="203.0.113.1")
    assert req.pairs == (
        HostMapping(old="old.test", new="new.test"),
        HostMapping(old="api.old.test", new="api.new.test"),
    )
    assert ReplaceRequest.model_validate_json(req.model_dump_json()) == req
    assert Target(content="::1").type == "AAAA"
    assert Target(content="Alias.test.", type="CNAME").content == "alias.test"
    assert req.destinations == ("new.test", "api.new.test")
    assert ReplaceRequest(old="old.test", new="new.test").destinations == ("new.test",)


def test_bad_mapping() -> None:
    pair = HostMapping(old="old.test", new="new.test")
    with pytest.raises(ValueError):
        ReplaceRequest(old="old.test", new="new.test", mappings=(pair, pair))
    with pytest.raises(ValueError):
        ReplaceRequest(old="old.test", new="new.test", hosts=("@",), mappings=(pair,))
    with pytest.raises(ValueError):
        ReplaceRequest(
            old="old.test",
            new="new.test",
            mappings=(HostMapping(old="evilold.test", new="new.test"),),
        )
    with pytest.raises(ValueError):
        ReplaceRequest(old="old.test", new="new.test", target="not an ip")
    with pytest.raises(ValueError):
        ReplaceRequest(
            old="old.test",
            new="new.test",
            target=(Record(name="evil.test", type="A", content="192.0.2.1"),),
        )
    with pytest.raises(ValueError):
        ReplaceRequest(old="old.test", new="old.test")
    with pytest.raises(ValueError):
        ReplaceRequest(old="old.test", new="new.test", hosts=("x.",))
