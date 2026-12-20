"""Build once, check both archives and install the actual wheel outside the checkout."""

import argparse
import re
import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

TAG = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(rc[1-9][0-9]*)?")
SMOKE = """
import asyncio
from importlib.metadata import version
from importlib.resources import files

import domainflow
from domainflow import Access, Capabilities, Delegation, DomainFlow, Operation, Snapshot, Zone

assert domainflow.__version__ == version("domainflow")
assert files(domainflow).joinpath("py.typed").is_file()
host = domainflow.HostMapping(old="API.Old.test.", new="api.new.test")
assert host.old == "api.old.test"
assert domainflow.HostMapping.model_validate_json(host.model_dump_json()) == host

nameservers = ("a.ns.test", "b.ns.test")


class MemoryDNS:
    provider = "memory"
    account_id = "smoke"
    create_access = Access.DENIED
    capabilities = Capabilities(record_types=frozenset({"A"}))

    def __init__(self):
        zone = Zone(
            id="new.test",
            name="new.test",
            provider=self.provider,
            account_id=self.account_id,
            nameservers=nameservers,
            active=True,
            access=Access.ALLOWED,
        )
        self.snapshot = Snapshot(zone=zone, records=(), complete=True)

    async def list_zones(self):
        return (self.snapshot.zone,)

    async def read_zone(self, zone):
        assert zone == self.snapshot.zone
        return self.snapshot

    async def apply_change(self, snapshot, change):
        assert snapshot == self.snapshot and change.before is None and change.after is not None
        self.snapshot = Snapshot(zone=snapshot.zone, records=(change.after,), complete=True)


class Probe:
    async def delegation(self, domain):
        assert domain == "new.test"
        return Delegation(nameservers=nameservers, ds=False, registered=True)

    async def dns(self, name, expected, queried_nameservers):
        return queried_nameservers == nameservers and all(
            record.name == name for record in expected
        )

    async def custom(self, name):
        return name == "new.test"


async def main():
    dns = MemoryDNS()
    flow = DomainFlow(dns=dns, checks=Probe())
    request = domainflow.ConnectRequest(new="new.test", target="203.0.113.10", verify_custom=True)
    plan = await flow.plan(request)
    assert not plan.blockers and not dns.snapshot.records
    original = await flow.start(plan)
    restored = Operation.model_validate_json(original.model_dump_json())
    assert restored == original
    result = await flow.run(restored)
    assert result.status == "succeeded" and result.sites[0].ready
    assert result.sites[0].passed == ("dns", "custom")
    assert dns.snapshot.records[0].content == "203.0.113.10"


asyncio.run(main())
"""


def check_tag(tag: str, wheel: Path, sdist: Path) -> None:
    if not TAG.fullmatch(tag):
        raise ValueError(f"Expected vMAJOR.MINOR.PATCH or vMAJOR.MINOR.PATCHrcN, got {tag}")
    stem = f"domainflow-{tag[1:]}"
    if wheel.name != f"{stem}-py3-none-any.whl" or sdist.name != f"{stem}.tar.gz":
        raise ValueError(f"Tag {tag} does not match {wheel.name} and {sdist.name}")


def check(output: Path, tag: str | None, workdir: Path) -> None:
    uv = shutil.which("uv")
    if not uv:
        raise SystemExit("Install uv first")
    if output.exists() and any(output.iterdir()):
        raise SystemExit(f"Choose an empty directory for distribution artifacts: {output}")
    subprocess.run([uv, "build", "--no-sources", "--out-dir", output], check=True)
    (wheel,) = output.glob("*.whl")
    (sdist,) = output.glob("*.tar.gz")
    if tag is not None:
        check_tag(tag, wheel, sdist)
    subprocess.run([sys.executable, "-m", "twine", "check", "--strict", wheel, sdist], check=True)
    subprocess.run([uv, "run", "--locked", "check-wheel-contents", wheel], check=True)
    subprocess.run(
        [uv, "run", "--no-project", "--isolated", "--with", wheel, "python", "-I", "-c", SMOKE],
        cwd=workdir,
        check=True,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--tag")
    args = parser.parse_args()
    with TemporaryDirectory() as name:
        workdir = Path(name)
        output = args.out.resolve() if args.out else workdir / "dist"
        check(output, args.tag, workdir)


if __name__ == "__main__":
    main()
