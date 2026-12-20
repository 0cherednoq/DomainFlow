import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from scripts.check_boundaries import violations


@pytest.mark.parametrize(
    ("location", "code"),
    [
        ("models/ex.py", "import httpx"),
        ("ports/ex.py", "from deploy_go import credentials"),
        ("services/ex.py", "def read():\n    return open('state.json')"),
        ("services/ex.py", "if TYPE_CHECKING:\n    from redis import Redis"),
        ("workflows/ex.py", "import sqlite3"),
        ("providers/ex.py", "import deploy_go"),
        ("client.py", "from .providers import Cloudflare"),
        ("__init__.py", "from domainflow.providers import Cloudflare"),
    ],
)
def test_reject_dependency_leaks(location: str, code: str) -> None:
    assert violations(Path(location), code)


def test_adapter_can_use_transport() -> None:
    assert not violations(Path("providers/namecheap/client.py"), "import httpx")


def test_import_linter_rejects_real_layer_violations(tmp_path: Path) -> None:
    """Run the real contracts against a disposable broken package."""
    root = Path(__file__).resolve().parents[1]
    shutil.copyfile(root / "pyproject.toml", tmp_path / "pyproject.toml")
    package = tmp_path / "domainflow"
    for source in (root / "src" / "domainflow").rglob("*.py"):
        target = package / source.relative_to(root / "src" / "domainflow")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.touch()
    for file, statement in {
        "workflows/leak.py": "from domainflow.providers import cloudflare",
        "providers/namecheap/leak.py": "from domainflow.providers import cloudflare",
        "models/leak.py": "from domainflow import client",
        "unclassified.py": "",
    }.items():
        (package / file).write_text(statement, encoding="utf-8")

    executable = shutil.which("lint-imports", path=str(Path(sys.executable).parent))
    assert executable is not None
    result = subprocess.run(
        [executable, "--no-logo", "--no-cache"],
        cwd=tmp_path,
        capture_output=True,
        encoding="utf-8",
        env={**os.environ, "PYTHONPATH": str(tmp_path), "PYTHONIOENCODING": "utf-8"},
        timeout=15,
        check=False,
    )
    assert result.returncode == 1, result.stdout + result.stderr
    for name in ("workflows.leak", "providers.namecheap.leak", "models.leak", "unclassified"):
        assert f"domainflow.{name}" in result.stdout, result.stdout + result.stderr
