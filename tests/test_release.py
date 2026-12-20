from pathlib import Path

import pytest
from scripts.check_package import check_tag


@pytest.mark.parametrize("version", ["1.0.0", "0.1.0rc2"])
def test_tag_matches_both_archives(version: str) -> None:
    check_tag(
        f"v{version}",
        Path(f"domainflow-{version}-py3-none-any.whl"),
        Path(f"domainflow-{version}.tar.gz"),
    )


@pytest.mark.parametrize("tag", ["1.0.0", "v1.0", "v01.0.0", "v1.0.0rc0", "v1.0.0-dev"])
def test_bad_tag(tag: str) -> None:
    with pytest.raises(ValueError, match="Expected"):
        check_tag(tag, Path("x.whl"), Path("x.tar.gz"))


def test_mismatched_archive() -> None:
    with pytest.raises(ValueError, match="does not match"):
        check_tag("v1.0.0", Path("domainflow-1.0.0-py3-none-any.whl"), Path("other.tar.gz"))
