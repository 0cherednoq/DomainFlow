import pytest

from domainflow.models import Change, DomainFlowError, Record, Snapshot, Zone


def test_snapshot() -> None:
    zone = Zone(
        id="x",
        name="New.TEST.",
        provider="memory",
        account_id="a",
        nameservers=("NS.new.test.", "ns.new.test"),
        active=True,
    )
    txt = Record(name="_acme.NEW.test", type="txt", content=" Case Matters ")
    snap = Snapshot(zone=zone, records=(txt,), complete=True)
    assert zone.nameservers == ("ns.new.test",)
    assert txt.content == " Case Matters "
    assert txt.name == "_acme.new.test" and txt.type == "TXT"
    assert Snapshot.model_validate_json(snap.model_dump_json()) == snap
    with pytest.raises(ValueError):
        Snapshot(
            zone=zone, records=(txt.model_copy(update={"name": "notnew.test"}),), complete=True
        )
    with pytest.raises(ValueError):
        Change()
    with pytest.raises(ValueError):
        Record(name="example.org", type="A", content="::1")
    assert DomainFlowError("partial", outcome="partial").code == "partial"
