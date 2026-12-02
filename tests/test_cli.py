"""Tests for safeprompt_cli.py (standard library only).  Run:  python -m unittest discover tests"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CLI = ROOT / "safeprompt_cli.py"
SAMPLE = (ROOT / "examples" / "sample_prompt.txt").read_text(encoding="utf-8")
REPLY = (ROOT / "examples" / "sample_ai_reply.txt").read_text(encoding="utf-8")

SECRETS = ["Асанов Айбек", "21503198800123", "ID2468013", "15.03.1988", "Токтогула", "555 123 456", "0312 66-77-88",
           "aibek.asanov@example.kg", "9417 0000 1234 5672", "1180000012345678", "01 KG 777 ABK", "Ала-Тоо Трейд",
           "01503201910234", "Садырова", "Нурлан уулу", "0700 98 76 54", "Айбеком", "Айбекке", "John Miller",
           "Northbridge", "john.miller@", "415 555 0198", "Toktogul st. 125", "Aibek Asanov", "10.24.8.15",
           "S3cure!Pass", "sk-proj-Xa9Fk2", "Bishkek#2024"]


def run(*args, stdin=None, cwd=None):
    return subprocess.run([sys.executable, str(CLI), *args, "--no-ner"] if args[0] != "restore" else [sys.executable, str(CLI), *args],
                          input=stdin, capture_output=True, cwd=cwd)


class CliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        (self.dir / "prompt.txt").write_text(SAMPLE, encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_redact_removes_every_secret(self):
        r = run("redact", "prompt.txt", "-q", cwd=self.dir)
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        out = (self.dir / "prompt.redacted.txt").read_text(encoding="utf-8")
        for s in SECRETS:
            self.assertNotIn(s, out, f"leaked: {s}")
        self.assertIn("[PERSON_1]", out)
        self.assertIn("ФИО: [PERSON_1]", out)
        # inflected mentions share the same placeholder
        self.assertIn("свяжется с [PERSON_1]", out)
        self.assertIn("[PERSON_1] эртең", out)

    def test_restore_round_trip(self):
        run("redact", "prompt.txt", "-q", cwd=self.dir)
        (self.dir / "reply.txt").write_text(REPLY, encoding="utf-8")
        r = run("restore", "reply.txt", "-q", cwd=self.dir)
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        out = (self.dir / "reply.restored.txt").read_text(encoding="utf-8")
        self.assertNotRegex(out, r"\[[A-Z_]+_\d+\]")
        self.assertIn("Асанов Айбек Талантбекович, ПИН 21503198800123", out)
        self.assertIn("— Садырова Жылдыз Маратовна,", out)        # bracket-less PERSON_2 restored too
        self.assertIn("Dear John Miller,", out)

    def test_fake_mode_and_restore_with_suffix(self):
        run("redact", "prompt.txt", "--mode", "fake", "-q", cwd=self.dir)
        out = (self.dir / "prompt.redacted.txt").read_text(encoding="utf-8")
        for s in SECRETS:
            self.assertNotIn(s, out, f"leaked: {s}")
        self.assertNotRegex(out, r"\[[A-Z_]+_\d+\]")
        mp = json.loads((self.dir / "safeprompt-map.json").read_text(encoding="utf-8"))
        aibek = next(e for e in mp["entities"] if e["placeholder"] == "[PERSON_1]")
        fake_first = next(f for f, o in aibek["tokMap"] if o == "Айбек")
        r = run("restore", "-", "-q", stdin=f"{fake_first}ке айт, {aibek['fake']} кол коёт.".encode(), cwd=self.dir)
        self.assertEqual(r.stdout.decode(), "Айбекке айт, Асанов Айбек Талантбекович кол коёт.")

    def test_map_reuse_keeps_numbering(self):
        run("redact", "prompt.txt", "-q", cwd=self.dir)
        r = run("redact", "-", "-q", stdin="Новое сообщение от Жылдыз Садыровой и от Мээрим Абдыкеримовой.".encode(), cwd=self.dir)
        self.assertEqual(r.stdout.decode(), "Новое сообщение от [PERSON_2] и от [PERSON_6].")

    def test_no_map(self):
        r = run("redact", "-", "--no-map", "-q", stdin=b"call +996 700 12 34 56", cwd=self.dir)
        self.assertEqual(r.stdout.decode(), "call [PHONE_1]")
        self.assertFalse((self.dir / "safeprompt-map.json").exists())

    def test_map_is_private(self):
        run("redact", "prompt.txt", "-q", cwd=self.dir)
        if os.name == "posix":
            self.assertEqual((self.dir / "safeprompt-map.json").stat().st_mode & 0o777, 0o600)

    def test_scan_exit_codes_and_json(self):
        self.assertEqual(run("scan", "-", "-q", stdin=b"nothing to see here").returncode, 0)
        r = run("scan", "--json", "prompt.txt", cwd=self.dir)
        self.assertEqual(r.returncode, 1)
        findings = json.loads(r.stdout)[0]["findings"]
        self.assertIn({"type": "PIN", "text": "21503198800123"}, [{"type": f["type"], "text": f["text"]} for f in findings])

    def test_lists_and_categories(self):
        text = "Встреча с Acme Widgets и Айбеком Асановым по IP 10.0.0.1".encode()
        r = run("redact", "-", "--no-map", "-q", "--term", "ORG: Acme Widgets", "--allow", "Асанов", "--disable", "IP", stdin=text)
        self.assertEqual(r.stdout.decode(), "Встреча с [ORG_1] и [PERSON_1] по IP 10.0.0.1")

    def test_windows_1251_input(self):
        (self.dir / "cp.txt").write_bytes("Звоните Нурлану: 0555 12 34 56".encode("cp1251"))
        r = run("redact", "cp.txt", "--no-map", cwd=self.dir)
        self.assertIn(b"Windows-1251", r.stderr)
        self.assertEqual((self.dir / "cp.redacted.txt").read_text(encoding="utf-8"), "Звоните [PERSON_1]: [PHONE_1]")

    def test_refuses_to_overwrite_input(self):
        r = run("redact", "prompt.txt", "-o", "prompt.txt", cwd=self.dir)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual((self.dir / "prompt.txt").read_text(encoding="utf-8"), SAMPLE)

    def test_binary_rejected(self):
        (self.dir / "x.docx").write_bytes(b"PK\x03\x04\x00\x00binary")
        self.assertEqual(run("redact", "x.docx", cwd=self.dir).returncode, 2)


if __name__ == "__main__":
    unittest.main()
