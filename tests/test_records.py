"""A06, A08, A09, A12 and A14. All DNS state is in memory."""

import pytest

from domainflow.models import (
    Access,
    Capabilities,
    Change,
    DomainFlowError,
    HostMapping,
    Record,
    Snapshot,
    Zone,
)
from domainflow.services.records import apply_local, cleanup_diff, copy_sites, diff, matches

ZONE = Zone(
    id="one",
    name="old.test",
    provider="fake",
    account_id="me",
    nameservers=("ns1.test", "ns2.test"),
    access=Access.ALLOWED,
    active=True,
)
CAPS = Capabilities(
    record_types=frozenset({"A", "AAAA", "CNAME", "MX", "TXT"}),
    proxy=True,
    min_ttl=60,
    max_ttl=3600,
    comments=True,
)
A = Record(name="old.test", type="A", content="203.0.113.20", ttl=300, id="root")
B = Record(name="old.test", type="A", content="203.0.113.21", ttl=300)
V6 = Record(name="old.test", type="AAAA", content="2001:db8::1")
WWW = Record(name="www.old.test", type="CNAME", content="old.test")
MAIL = Record(name="old.test", type="MX", priority=5, content="mail.old.test")
TXT = Record(name="_service.old.test", type="TXT", content="  case Sensitive. ")
NS = Record(name="old.test", type="NS", content="ns.example")


def zone(*records: Record) -> Snapshot:
    return Snapshot(zone=ZONE, records=records, complete=True)


def test_exact_site_mapping() -> None:
    external = Record(name="shop.old.test", type="CNAME", content="shop.example")
    src = zone(A, V6, B, WWW, MAIL, TXT, external)
    pairs = (
        HostMapping(old="old.test", new="new.test"),
        HostMapping(old="www.old.test", new="web.new.test"),
        HostMapping(old="shop.old.test", new="store.new.test"),
        HostMapping(old="optional.old.test", new="optional.new.test", required=False),
    )
    copied = copy_sites(src, pairs)
    assert {(r.name, r.type, r.content, r.ttl) for r in copied} == {
        ("new.test", "A", A.content, 300),
        ("new.test", "A", B.content, 300),
        ("new.test", "AAAA", V6.content, None),
        ("web.new.test", "CNAME", "new.test", None),
        ("store.new.test", "CNAME", "shop.example", None),
    }
    assert all(r.id is None for r in copied)
    assert copy_sites(src, (pairs[1],))[0].content == "old.test"
    proxy = A.model_copy(update={"proxied": True, "ttl": None, "comment": "mine"})
    dest = copy_sites(zone(proxy), pairs[:1])[0]
    assert dest.proxied and dest.comment is None


@pytest.mark.parametrize(
    ("snapshot", "name", "code"),
    [
        (zone(), "old.test", "missing_target"),
        (zone(A), "notold.test", "outside_zone"),
        (zone(A).model_copy(update={"complete": False}), "old.test", "incomplete_snapshot"),
        (zone(A).model_copy(update={"risks": ("inactive_record",)}), "old.test", "inactive_record"),
        (
            zone(A).model_copy(update={"zone": ZONE.model_copy(update={"active": False})}),
            "old.test",
            "inactive_zone",
        ),
        (zone(NS.model_copy(update={"name": "a.old.test"})), "x.a.old.test", "delegated_subzone"),
    ],
)
def test_reject_uncertain_sources(snapshot: Snapshot, name: str, code: str) -> None:
    with pytest.raises(DomainFlowError) as error:
        copy_sites(snapshot, (HostMapping(old=name, new="new.test"),))
    assert error.value.code == code


def test_preservation_ignores_system_records_and_compares_rrsets() -> None:
    desired = (NS, MAIL, TXT, V6, A, B)
    plan = diff(zone(B, A), desired, CAPS, preserve=True)
    assert not plan.blockers and not plan.confirmations
    assert {c.after for c in plan.changes} == {MAIL, TXT, V6}
    assert diff(
        zone(MAIL), (MAIL.model_copy(update={"priority": 10}),), CAPS, preserve=True
    ).blockers
    assert diff(zone(B, A), (A,), CAPS, preserve=True).blockers
    assert not diff(zone(B, A), (A, B), CAPS).changes


@pytest.mark.parametrize(
    ("snapshot", "record"),
    [
        (zone(), NS.model_copy(update={"name": "www.old.test"})),
        (zone(), Record(name="old.test", type="CAA", content='0 issue "example.org"')),
        (zone(), B.model_copy(update={"ttl": 30})),
        (zone().model_copy(update={"risks": ("forwarding",)}), A),
        (zone().model_copy(update={"complete": False}), A),
        (zone(), A.model_copy(update={"name": "other.test"})),
    ],
)
def test_preservation_is_lossless_or_blocked(snapshot: Snapshot, record: Record) -> None:
    assert diff(snapshot, (record,), CAPS, preserve=True).blockers


def test_site_replacement_requires_bound_approval() -> None:
    snapshot = zone(A, V6, MAIL)
    plan = diff(snapshot, (B,), CAPS)
    assert not plan.blockers
    assert len(plan.confirmations) == 1
    assert plan.confirmations[0].startswith("replace:old.test:")
    assert Change(before=A, after=B.model_copy(update={"id": "root"})) in plan.changes
    assert Change(before=V6) in plan.changes
    assert diff(snapshot, (V6,), CAPS).confirmations != plan.confirmations
    other = snapshot.model_copy(update={"zone": ZONE.model_copy(update={"account_id": "other"})})
    assert diff(other, (B,), CAPS).confirmations != plan.confirmations
    assert not diff(snapshot, (B,), CAPS, owned=snapshot).confirmations
    assert diff(snapshot, (B,), CAPS, owned=other).confirmations
    assert diff(snapshot, (B,), CAPS, owned=zone(A)).confirmations


def test_cleanup_protects_dependencies_and_unselected_data() -> None:
    mail_host = B.model_copy(update={"name": MAIL.content})
    snapshot = zone(WWW, A, MAIL, TXT, NS, mail_host)
    blocked = cleanup_diff(snapshot, ("old.test", MAIL.content))
    assert blocked.blockers and not blocked.changes
    eligible = cleanup_diff(snapshot, ("old.test", WWW.name))
    assert not eligible.blockers and len(eligible.confirmations) == 2
    assert {c.before for c in eligible.changes} == {WWW, A}
    assert eligible.changes[0].before == WWW
    assert not cleanup_diff(snapshot, (TXT.name,)).changes
    assert cleanup_diff(snapshot, ("notold.test",)).blockers
    assert diff(snapshot, (B,), CAPS).blockers


def test_conflicts_and_wildcard() -> None:
    wildcard = B.model_copy(update={"name": "*.old.test"})
    assert diff(zone(wildcard), (WWW,), CAPS).confirmations
    cleanup = cleanup_diff(zone(wildcard, WWW), (WWW.name,))
    assert cleanup.warnings and cleanup.confirmations
    apex = WWW.model_copy(update={"name": "old.test", "content": "somewhere.test"})
    assert diff(zone(), (apex,), CAPS).blockers
    assert not diff(zone(), (apex,), CAPS.model_copy(update={"apex_cname": True})).blockers
    assert diff(zone(WWW), (B.model_copy(update={"name": WWW.name}),), CAPS).blockers
    assert diff(zone(), (A, B.model_copy(update={"ttl": 600})), CAPS).blockers
    assert diff(zone(), (A, V6.model_copy(update={"proxied": True})), CAPS).blockers
    assert diff(zone(), (WWW, B.model_copy(update={"name": WWW.name})), CAPS).blockers
    assert diff(zone(NS.model_copy(update={"name": WWW.name})), (WWW,), CAPS).blockers


def test_unsupported_settings_are_reviewable() -> None:
    caps = CAPS.model_copy(update={"proxy": False, "comments": False, "default_ttl": 1800})
    requested = B.model_copy(update={"comment": "private", "proxied": True, "ttl": 5})
    plan = diff(zone(), (requested,), caps)
    assert plan.warnings and plan.confirmations
    assert plan.changes[0].after == B.model_copy(update={"ttl": 1800})
    assert diff(zone(), (requested,), caps, preserve=True).blockers


def test_matches_accepts_new_ids_and_ignores_order_but_preserves_old_ids() -> None:
    actual = zone(B.model_copy(update={"id": "new"}), A)
    expected = apply_local(zone(A), Change(after=B))
    assert matches(actual, expected)
    assert not matches(actual, zone(A))
    assert not matches(actual, zone(B, A.model_copy(update={"id": "foreign"})))
    assert not matches(actual.model_copy(update={"complete": False}), expected)
    assert apply_local(actual, Change(before=A)).records == actual.records[:1]
    with pytest.raises(DomainFlowError):
        apply_local(actual, Change(before=V6))


def test_reject_ambiguous_and_circular_cnames() -> None:
    pairs = (
        HostMapping(old=A.name, new="a.new.test"),
        HostMapping(old=A.name, new="b.new.test"),
        HostMapping(old=WWW.name, new="www.new.test"),
    )
    with pytest.raises(DomainFlowError, match="ambiguous_target"):
        copy_sites(zone(A, WWW), pairs)
    cycle = WWW.model_copy(update={"content": WWW.name})
    assert diff(zone(), (cycle,), CAPS).blockers


def test_shared_srv_and_protected_records() -> None:
    srv = Record(name="_sip._tcp.old.test", type="SRV", content="0 0 443 OLD.TEST.")
    assert cleanup_diff(zone(srv, A), (A.name,)).blockers
    assert cleanup_diff(zone(), ("*.old.test",)).blockers
    other_txt = TXT.model_copy(update={"content": "another"})
    assert diff(zone(TXT, other_txt), (TXT,), CAPS).blockers
    with pytest.raises(DomainFlowError, match="outside_zone"):
        apply_local(zone(), Change(after=A.model_copy(update={"name": "elsewhere.test"})))
    unknown = zone().model_copy(update={"zone": ZONE.model_copy(update={"access": Access.UNKNOWN})})
    assert "access_unknown" in diff(unknown, (B,), CAPS).warnings


def test_keep_distinct_records_and_avoid_order_dependent_approvals() -> None:
    result = diff(zone(A, B), (B,), CAPS)
    assert result.changes == (Change(before=A),)
    assert result.confirmations == diff(zone(B, A), (B,), CAPS).confirmations
    assert diff(zone(A, B), (A, A, B), CAPS).changes == ()


def test_preserve_blocks_extra_route_and_invalid_priority() -> None:
    assert diff(zone(V6), (A,), CAPS, preserve=True).blockers
    assert diff(zone(), (MAIL.model_copy(update={"priority": None}),), CAPS, preserve=True).blockers


def test_ownership_does_not_survive_identifier_churn() -> None:
    old = zone(B).model_copy(update={"revision": "before"})
    now = zone(B).model_copy(update={"revision": "after"})
    assert cleanup_diff(now, (B.name,), owned=old).confirmations
    assert diff(now, (A,), CAPS, owned=old).confirmations


def test_explicit_target_skips_delegated_source_but_remaps_its_alias() -> None:
    sub = NS.model_copy(update={"name": "sub.old.test"})
    alias = WWW.model_copy(update={"content": sub.name})
    pairs = (
        HostMapping(old=sub.name, new="app.new.test"),
        HostMapping(old=alias.name, new="www.new.test"),
    )
    (copied,) = copy_sites(zone(sub, alias), pairs, provided={"app.new.test"})
    assert copied.name == "www.new.test" and copied.content == "app.new.test"


def test_setting_updates_keep_ids_with_their_routes() -> None:
    current = zone(A, B.model_copy(update={"id": "first"}))
    replacement = A.model_copy(update={"content": "203.0.113.22"})
    requested = tuple(r.model_copy(update={"ttl": 600}) for r in (B, replacement))
    plan = diff(current, requested, CAPS)
    assert len(plan.changes) == 2
    for change in plan.changes:
        assert change.before and change.after
        expected = replacement if change.before == A else change.before
        assert change.after == expected.model_copy(update={"ttl": 600})


def test_do_not_duplicate_an_address_with_different_metadata() -> None:
    other = A.model_copy(update={"id": None, "comment": "also mine"})
    assert diff(zone(), (A, other), CAPS).blockers
    assert cleanup_diff(zone(B, B), (B.name,)).blockers


def test_ambiguous_identifiers_do_not_prove_ownership() -> None:
    duplicate_id = B.model_copy(update={"id": A.id, "name": "other.old.test"})
    snapshot = zone(A, duplicate_id)
    assert diff(snapshot, (B,), CAPS).blockers
    assert cleanup_diff(snapshot, (A.name,)).blockers
    with pytest.raises(DomainFlowError, match="ambiguous_record"):
        copy_sites(snapshot, (HostMapping(old=A.name, new="new.test"),))
    incomplete = zone(A).model_copy(update={"complete": False})
    assert cleanup_diff(zone(A), (A.name,), owned=incomplete).confirmations
    assert diff(zone(A), (B,), CAPS, owned=incomplete).confirmations


def test_no_silent_changes_to_an_address_referenced_by_mail() -> None:
    mail = MAIL.model_copy(update={"content": A.name})
    assert diff(zone(mail), (A,), CAPS).blockers
    # An exact import also imports the dependent service's original route.
    assert not diff(zone(mail), (mail, A), CAPS, preserve=True).blockers
    text = TXT.model_copy(update={"name": A.name})
    assert not diff(zone(mail, A), (A, text), CAPS).blockers


def test_mail_must_not_inherit_an_unrelated_target_address_on_import() -> None:
    server = A.model_copy(update={"name": MAIL.content})
    wildcard = A.model_copy(update={"name": "*.old.test"})
    for target in (server, wildcard):
        assert diff(zone(target), (MAIL,), CAPS, preserve=True).blockers
    assert diff(zone(MAIL), (server,), CAPS, preserve=True).blockers
    assert not diff(zone(server), (MAIL, server), CAPS, preserve=True).blockers
    external = MAIL.model_copy(update={"content": "mail.example.org"})
    assert not diff(zone(wildcard), (external,), CAPS, preserve=True).blockers


def test_delegated_subzone_is_not_a_site_candidate_for_cleanup() -> None:
    sub = NS.model_copy(update={"name": "child.old.test"})
    glue = A.model_copy(update={"name": "ns.child.old.test"})
    assert cleanup_diff(zone(glue, sub), (glue.name,)).blockers
