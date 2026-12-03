"""Architecture guard: each package may import only the layers it is allowed to.

Rules mirror docs/architecture.md. Lazy (function-level) imports count too.
"""
import ast
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src" / "mcp_gateway"
PKG = "mcp_gateway"

# package -> packages it may import (itself is always allowed)
ALLOWED = {
    "infra": set(),
    "servers": {"infra"},
    "catalog": {"servers", "infra"},
    "connections": {"servers", "catalog", "infra"},
    "runs": {"servers", "catalog", "connections", "infra"},
    "admin": {"servers", "connections", "catalog", "infra"},
    "access": {"runs", "admin", "servers", "connections", "catalog", "infra"},
    # composition root: may wire anything
    "cli": None,
}


def package_of(path: Path) -> str:
    rel = path.relative_to(SRC).parts
    if len(rel) == 1:
        return "cli" if rel[0] == "cli.py" else "root"
    return rel[0]


def imported_packages(path: Path):
    tree = ast.parse(path.read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith(PKG):
            parts = node.module.split(".")
            if len(parts) > 1:
                yield parts[1], node.lineno
            else:  # from mcp_gateway import x
                for alias in node.names:
                    yield alias.name, node.lineno
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith(PKG + "."):
                    yield alias.name.split(".")[1], node.lineno


SOURCES = sorted(p for p in SRC.rglob("*.py") if p.name != "__init__.py" or p.parent != SRC)


@pytest.mark.parametrize("path", SOURCES, ids=lambda p: str(p.relative_to(SRC)))
def test_imports_respect_layers(path):
    owner = package_of(path)
    allowed = ALLOWED.get(owner)
    if allowed is None and owner in ALLOWED:
        return  # cli: composition root
    assert owner in ALLOWED, f"{path.name}: package '{owner}' has no layer rule; add it to ALLOWED"
    violations = []
    for target, line in imported_packages(path):
        if target == owner or target == "__init__":
            continue
        if target not in allowed:
            violations.append(f"line {line}: {owner} -> {target}")
    assert not violations, "\n".join(violations)


def test_every_package_has_a_layer_rule():
    packages = {package_of(p) for p in SOURCES}
    missing = packages - set(ALLOWED)
    assert not missing, f"packages without layer rule: {sorted(missing)}"
