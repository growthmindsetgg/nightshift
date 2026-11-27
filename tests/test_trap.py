import tempfile
import unittest
import zipfile
from pathlib import Path

from nightshift import trap


class TrapUnitTests(unittest.TestCase):
    def test_classify(self):
        self.assertEqual(trap.classify(Path("a.eml"), b"x"), "email")
        self.assertEqual(trap.classify(Path("a.txt"), b"From: a@b\nSubject: hi\n\nbody"), "email")
        self.assertEqual(trap.classify(Path("a.htm"), b"<p>x</p>"), "web")
        self.assertEqual(trap.classify(Path("a.txt"), b"<!DOCTYPE html><html>"), "web")
        self.assertEqual(trap.classify(Path("call.txt"), b"[00:01] Speaker 1: hello"), "transcript")
        self.assertEqual(trap.classify(Path("a.bin"), bytes(range(256))), "document")

    def test_zip_extraction_is_safe(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            z = d / "pack.zip"
            with zipfile.ZipFile(z, "w") as zf:
                zf.writestr("emails/one.eml", "From: x\nSubject: y\n\nhi")
                zf.writestr("../escape.txt", "nope")
                zf.writestr("/abs.txt", "nope")
                zf.writestr("C:/win.txt", "nope")
            out = trap.collect([str(z)], d / "scratch")
            names = sorted(p.relative_to(d / "scratch").as_posix() for p in out)
            self.assertEqual(names, ["pack/abs.txt", "pack/emails/one.eml"])
            self.assertFalse((d / "escape.txt").exists())

    def test_collect_dir_skips_dotfiles(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / ".hidden").write_text("x")
            (Path(d) / "a.txt").write_text("x")
            self.assertEqual([p.name for p in trap.collect([d])], ["a.txt"])


if __name__ == "__main__":
    unittest.main()
