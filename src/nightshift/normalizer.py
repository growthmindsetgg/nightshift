"""Provably harmless fixes.

Nightshift only pushes changes produced here, and only when Python's own
parser proves the program is unchanged:

* trailing whitespace removed, CRLF -> LF, final newline added
* leading tabs -> 4 spaces
* unused *standard-library* imports removed (importing a stdlib module has no
  observable side effect for these; third-party imports are never touched)

`equivalent(old, new)` is the proof: both sources are parsed, provably unused
stdlib imports are dropped from both trees, and the AST dumps (without line
numbers) must be identical. A whitespace change inside a string literal, for
example, changes the AST and the fix is refused.
"""
from __future__ import annotations

import ast
import sys
from dataclasses import dataclass, field

STDLIB = set(getattr(sys, "stdlib_module_names", ())) or {
    "os", "sys", "re", "json", "time", "math", "typing", "collections", "itertools",
    "functools", "pathlib", "subprocess", "hashlib", "hmac", "string", "random",
}
MAX_CHANGED_LINES = 200


def _used_names(tree: ast.AST) -> set[str]:
    used: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            used.add(node.id)
        elif isinstance(node, ast.Attribute):
            base = node
            while isinstance(base, ast.Attribute):
                base = base.value
            if isinstance(base, ast.Name):
                used.add(base.id)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            # names exported via __all__ or referenced in strings: be conservative
            used.update(part for part in node.value.replace(",", " ").split() if part.isidentifier())
    return used


def _bound_name(alias: ast.alias) -> str:
    return alias.asname or alias.name.split(".")[0]


def unused_stdlib_imports(tree: ast.Module) -> list[ast.stmt]:
    """Top-level `import x` / `from x import y` statements whose every bound
    name is unused and whose module is in the standard library."""
    used = _used_names(tree)
    out = []
    for stmt in tree.body:
        if isinstance(stmt, ast.Import):
            mods = [a.name.split(".")[0] for a in stmt.names]
        elif isinstance(stmt, ast.ImportFrom) and stmt.level == 0 and stmt.module:
            if stmt.module == "__future__":
                continue
            mods = [stmt.module.split(".")[0]]
            if any(a.name == "*" for a in stmt.names):
                continue
        else:
            continue
        if all(m in STDLIB for m in mods) and all(_bound_name(a) not in used for a in stmt.names):
            out.append(stmt)
    return out


def _canonical_dump(src: str) -> str:
    tree = ast.parse(src)
    drop = {id(s) for s in unused_stdlib_imports(tree)}
    tree.body = [s for s in tree.body if id(s) not in drop]
    return ast.dump(tree, include_attributes=False)


def equivalent(old: str, new: str) -> tuple[bool, str]:
    try:
        a = _canonical_dump(old)
    except SyntaxError as e:
        return False, f"original does not parse: {e.msg} (line {e.lineno})"
    try:
        b = _canonical_dump(new)
    except SyntaxError as e:
        return False, f"fixed file does not parse: {e.msg} (line {e.lineno})"
    if a != b:
        return False, "AST differs"
    return True, "AST-equivalent"


def normalize_python(src: str) -> str:
    text = src.replace("\r\n", "\n").replace("\r", "\n")
    lines = []
    for line in text.split("\n"):
        stripped = line.rstrip(" \t\f\v")
        indent_len = len(stripped) - len(stripped.lstrip(" \t"))
        indent = stripped[:indent_len].replace("\t", "    ")
        lines.append(indent + stripped[indent_len:])
    text = "\n".join(lines).rstrip("\n") + "\n" if text.strip() else text
    # unused stdlib imports (single-line statements only)
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return text
    drop_lines = set()
    for stmt in unused_stdlib_imports(tree):
        if stmt.end_lineno == stmt.lineno:
            drop_lines.add(stmt.lineno)
    if drop_lines:
        kept = [l for i, l in enumerate(text.split("\n"), start=1) if i not in drop_lines]
        text = "\n".join(kept)
    return text


@dataclass
class FileFix:
    path: str
    old: str
    new: str
    proof: str
    changed_lines: int


@dataclass
class FixPlan:
    fixes: list[FileFix] = field(default_factory=list)
    refused: list[tuple[str, str]] = field(default_factory=list)

    @property
    def changed_lines(self) -> int:
        return sum(f.changed_lines for f in self.fixes)


def changed_line_count(old: str, new: str) -> int:
    import difflib
    return sum(1 for l in difflib.unified_diff(old.split("\n"), new.split("\n"), lineterm="", n=0)
               if (l.startswith("+") or l.startswith("-")) and not l.startswith(("+++", "---")))


def plan_fixes(files: dict[str, str]) -> FixPlan:
    """files: path -> current content of files changed by the PR."""
    plan = FixPlan()
    for path, old in sorted(files.items()):
        if not path.endswith(".py"):
            continue
        new = normalize_python(old)
        if new == old:
            continue
        ok, proof = equivalent(old, new)
        if not ok:
            plan.refused.append((path, proof))
            continue
        plan.fixes.append(FileFix(path, old, new, proof, changed_line_count(old, new)))
    return plan
