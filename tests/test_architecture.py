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
