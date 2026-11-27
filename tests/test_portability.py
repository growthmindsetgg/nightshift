"""Portability guards: the judges may run Python 3.11 on Linux."""
import ast
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def sources():
    for base in ("src", "nightshift", "tests"):
        d = ROOT / base
        if d.is_dir():
            yield from d.rglob("*.py")


class Portability(unittest.TestCase):
    def test_syntax_parses_as_python_3_11(self):
        for p in sources():
            src = p.read_text(encoding="utf-8")
            try:
                ast.parse(src, filename=str(p), feature_version=(3, 11))
            except SyntaxError as e:
                self.fail(f"{p.relative_to(ROOT)} uses syntax newer than 3.11: {e}")

    def test_no_python_by_name(self):
        """Never spawn `python` by name (Windows Store stub / missing on Linux)."""
        for p in sources():
            if p.name.startswith("test_"):
                continue
            for i, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
                s = line.strip()
                if s.startswith("#"):
                    continue
                self.assertNotRegex(s, r"""\[\s*["']python3?["']""", f"{p.name}:{i} spawns python by name")

    def test_stdlib_only_imports(self):
        stdlib = set(sys.stdlib_module_names) | {"nightshift", "tests", "__future__"}
        for p in sources():
            tree = ast.parse(p.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    names = [a.name.split(".")[0] for a in node.names]
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    names = [node.module.split(".")[0]]
                else:
                    continue
                for n in names:
                    self.assertIn(n, stdlib, f"{p.name} imports non-stdlib module {n}")


if __name__ == "__main__":
    unittest.main()
