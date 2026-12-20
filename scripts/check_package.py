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
from importlib.metadata import version
from importlib.resources import files
import domainflow
assert domainflow.__version__ == version("domainflow")
assert files(domainflow).joinpath("py.typed").is_file()
host = domainflow.HostMapping(old="API.Old.test.", new="api.new.test")
assert host.old == "api.old.test"
assert domainflow.HostMapping.model_validate_json(host.model_dump_json()) == host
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
