"""Portability guards: the judges may run Python 3.11 on Linux."""
import ast
import builtins
import io
import sys
import tokenize
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def sources():
    for base in ("src", "nightshift", "tests"):
        d = ROOT / base
        if d.is_dir():
            yield from d.rglob("*.py")


def _quote(token: str) -> str:
    """Opening quote of a string token: one of ' \" ''' \"\"\" (prefix letters dropped).
    Before 3.12 an inner string may not start with the enclosing f-string's quote
    (inside f\"\"\"...\"\"\" a plain \" is fine, inside f\"...\" it is not)."""
    body = token.lstrip("rRbBuUfFtT")
    return body[:3] if body[:3] in ('"""', "'''") else body[:1]


def pep701_fstrings(src: str) -> list:
    """(line, why) for f-string forms that parse only on Python 3.12+ (PEP 701).

    ``ast.parse(feature_version=(3, 11))`` does not reject them (LESSON L36).
    Before 3.12 the expression part of a replacement field (everything between
    ``{`` and the format spec, including nested strings and nested f-strings)
    may not contain an enclosing f-string's quote, a backslash or a ``#``, and
    a single-quoted f-string may not span lines. Needs the 3.12+ tokenizer
    (FSTRING_START tokens); on 3.11 such code fails to parse anyway.
    """
    out = []
    if not hasattr(tokenize, "FSTRING_START"):
        return out
    quotes, depth, start_row = [], [], []

    def flag(tok, text, outer_levels):
        if not any(depth[i] > 0 for i in outer_levels):
            return
        if "\\" in text:
            out.append((tok.start[0], "backslash inside an f-string expression"))
        if "#" in text:
            out.append((tok.start[0], "'#' inside an f-string expression"))

    for tok in tokenize.generate_tokens(io.StringIO(src).readline):
        if tok.type == tokenize.FSTRING_START:
            q = _quote(tok.string)
            if any(depth[i] > 0 and q.startswith(quotes[i]) for i in range(len(quotes))):
                out.append((tok.start[0], "same quote reused inside an f-string"))
            quotes.append(q)
            depth.append(0)
            start_row.append(tok.start[0])
            continue
        if tok.type == tokenize.FSTRING_END:
            if len(quotes[-1]) == 1 and tok.end[0] != start_row[-1]:
                out.append((start_row[-1], "single-quoted f-string spans lines"))
            quotes.pop()
            depth.pop()
            start_row.pop()
            continue
        if not quotes:
            continue
        inner = len(quotes) - 1
        if tok.type == tokenize.FSTRING_MIDDLE:
            # literal text or format spec of the innermost f-string: allowed
            # there, but it is expression text of every enclosing level
            flag(tok, tok.string, range(inner))
            continue
        if tok.type == tokenize.OP and tok.string == "{":
            depth[-1] += 1
        elif tok.type == tokenize.OP and tok.string == "}":
            depth[-1] -= 1
        if tok.type == tokenize.STRING:
            q = _quote(tok.string)
            if any(depth[i] > 0 and q.startswith(quotes[i]) for i in range(len(quotes))):
                out.append((tok.start[0], "same quote reused inside an f-string"))
        flag(tok, tok.string, range(inner + 1))
    return out


def eager_annotation_names(src: str) -> set:
    """Names used in annotations of a module WITHOUT ``from __future__ import
    annotations`` that are neither builtins nor bound at module level. Python
    3.14 evaluates annotations lazily, so a forward reference there works on
    the build machine but raises NameError at import time on 3.11 (LESSON L36)."""
    tree = ast.parse(src)
    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.module == "__future__" \
                and any(a.name == "annotations" for a in node.names):
            return set()

    def binds(stmt):
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            return {(a.asname or a.name).split(".")[0] for a in stmt.names}
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return {stmt.name}
        out = set()
        for n in ast.walk(stmt):  # assignments, for/with targets, nested imports
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
                out.add(n.id)
            elif isinstance(n, (ast.Import, ast.ImportFrom)):
                out |= {(a.asname or a.name).split(".")[0] for a in n.names}
        return out

    def signature(fn):
        a = fn.args
        anns = [x.annotation for x in a.posonlyargs + a.args + a.kwonlyargs + [a.vararg, a.kwarg]
                if x is not None and x.annotation is not None]
        return anns + ([fn.returns] if fn.returns is not None else [])

    def names(ann):
        if isinstance(ann, ast.Constant):  # "Quoted" annotations stay strings on 3.11 too
            return set()
        return {n.id for n in ast.walk(ann) if isinstance(n, ast.Name)}

    all_bound = set(dir(builtins))
    for stmt in tree.body:
        all_bound |= binds(stmt)
    missing, so_far = set(), set(dir(builtins))
    for stmt in tree.body:
        # evaluated NOW (definition time): signatures of top-level functions,
        # and of methods / class-level annotations while the class body runs
        # (the class's own name is not bound yet)
        now = []
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            now = signature(stmt)
        elif isinstance(stmt, ast.ClassDef):
            for item in stmt.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    now += signature(item)
                elif isinstance(item, ast.AnnAssign):
                    now.append(item.annotation)
        elif isinstance(stmt, ast.AnnAssign):
            now = [stmt.annotation]
        local = set()
        if isinstance(stmt, ast.ClassDef):
            for item in stmt.body:
                local |= binds(item)
        for ann in now:
            missing |= names(ann) - so_far - local
        # evaluated LATER (when an enclosing function runs): nested signatures
        top = set(map(id, now))
        for n in ast.walk(stmt):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n is not stmt:
                for ann in signature(n):
                    if id(ann) not in top:
                        missing |= names(ann) - all_bound - binds(n.args) - _body_binds(stmt)
        so_far |= binds(stmt)
    return missing


def _body_binds(stmt) -> set:
    """Every name bound anywhere inside ``stmt`` (locals of enclosing functions)."""
    out = set()
    for n in ast.walk(stmt):
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
            out.add(n.id)
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            out.add(n.name)
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            out |= {(a.asname or a.name).split(".")[0] for a in n.names}
        elif isinstance(n, ast.arg):
            out.add(n.arg)
    return out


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

    def test_no_pep701_fstrings(self):
        for p in sources():
            hits = pep701_fstrings(p.read_text(encoding="utf-8"))
            self.assertEqual(hits, [], f"{p.relative_to(ROOT)} needs Python 3.12+: {hits}")

    def test_annotations_evaluate_on_3_11(self):
        for p in sources():
            missing = eager_annotation_names(p.read_text(encoding="utf-8"))
            self.assertEqual(missing, set(), f"{p.relative_to(ROOT)}: forward references {missing}")

    def test_force_rmtree_3_11_branch(self):
        """The 3.11 branch (``onerror=``) never runs on the build machine:
        exercise it on a tree with read-only files, as git leaves them."""
        import os
        import stat
        import tempfile
        import warnings
        from types import SimpleNamespace
        from unittest import mock
        from nightshift import fsutil
        d = Path(tempfile.mkdtemp(prefix="ns-rm311-"))
        (d / "sub").mkdir()
        f = d / "sub" / "obj"
        f.write_text("x")
        os.chmod(f, stat.S_IREAD)
        with mock.patch.object(fsutil, "sys", SimpleNamespace(version_info=(3, 11, 9))), \
                warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)  # onerror is deprecated on 3.12+
            self.assertTrue(fsutil.force_rmtree(d))
        self.assertFalse(d.exists())


if __name__ == "__main__":
    unittest.main()
