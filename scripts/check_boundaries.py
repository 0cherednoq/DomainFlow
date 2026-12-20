"""Complement Import Linter with restrictions on external dependencies and direct I/O."""

import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "src" / "domainflow"
CORE_IMPORTS = frozenset(
    {
        "__future__",
        "abc",
        "collections",
        "dataclasses",
        "datetime",
        "decimal",
        "enum",
        "functools",
        "hashlib",
        "ipaddress",
        "itertools",
        "json",
        "math",
        "operator",
        "pydantic",
        "re",
        "typing",
        "uuid",
        "domainflow",
    }
)
FORBIDDEN_CALLS = frozenset({"open", "exec", "eval", "__import__", "import_module"})


def violations(path: Path, source: str) -> list[str]:
    """Inspect nested and type-only imports too. Path is relative to the package."""
    adapter = path.parts[0] == "providers"
    allowed = set(CORE_IMPORTS)
    if path.parts[0] == "workflows":
        allowed.add("asyncio")
    if path.name == "__init__.py" and len(path.parts) == 1:
        allowed.add("importlib.metadata")
    problems = []
    for node in ast.walk(ast.parse(source)):
        prefix = f"{path}:{getattr(node, 'lineno', 0)}"
        for module in imported_modules(node):
            root = module.split(".")[0]
            if root == "deploy_go" or (
                not adapter and root not in allowed and module not in allowed
            ):
                problems.append(f"{prefix} dependency outside layer: {module}")
            if module == "domainflow" or (
                len(path.parts) == 1 and module.startswith("domainflow.providers")
            ):
                problems.append(f"{prefix} use a concrete internal module: {module}")
        if isinstance(node, ast.Call) and not adapter:
            name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
            if name in FORBIDDEN_CALLS:
                problems.append(f"{prefix} forbidden core call: {name}")
    return problems


def imported_modules(node: ast.AST) -> list[str]:
    if isinstance(node, ast.Import):
        return [alias.name for alias in node.names]
    if isinstance(node, ast.ImportFrom):
        if node.level == 1 and node.module:
            return [f"domainflow.{node.module}"]
        if not node.level and node.module:
            return [node.module]
    return []


def main() -> int:
    errors = [
        error
        for path in sorted(ROOT.rglob("*.py"))
        for error in violations(path.relative_to(ROOT), path.read_text(encoding="utf-8"))
    ]
    if errors:
        sys.stderr.write("\n".join(errors) + "\n")
    return int(bool(errors))


if __name__ == "__main__":
    sys.exit(main())
