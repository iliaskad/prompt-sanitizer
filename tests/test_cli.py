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
        self.assertIn("\nAibek Asanov will be on site", out)    # same person as [PERSON_1], Latin spelling on an English line

    def test_fake_mode_and_restore_with_suffix(self):
        run("redact", "prompt.txt", "--mode", "fake", "-q", cwd=self.dir)
        out = (self.dir / "prompt.redacted.txt").read_text(encoding="utf-8")
        for s in SECRETS:
            self.assertNotIn(s, out, f"leaked: {s}")
        self.assertNotRegex(out, r"\[[A-Z_]+_\d+\]")
        mp = json.loads((self.dir / "safeprompt-map.json").read_text(encoding="utf-8"))
        aibek = next(e for e in mp["entities"] if e["placeholder"] == "[PERSON_1]")["variants"]["cyr"]
        fake_first = next(f for f, o in aibek["tokMap"] if o == "Айбек")
        r = run("restore", "-", "-q", stdin=f"{fake_first}ке айт, {aibek['fake']} кол коёт.".encode(), cwd=self.dir)
        self.assertEqual(r.stdout.decode(), "Айбекке айт, Асанов Айбек Талантбекович кол коёт.")

    def test_map_reuse_keeps_numbering(self):
        run("redact", "prompt.txt", "-q", cwd=self.dir)
        r = run("redact", "-", "-q", stdin="Новое сообщение от Жылдыз Садыровой и от Мээрим Абдыкеримовой.".encode(), cwd=self.dir)
        self.assertEqual(r.stdout.decode(), "Новое сообщение от [PERSON_2] и от [PERSON_5].")

    def test_cyrillic_and_latin_spellings_share_a_tag(self):
        text = ("Директор — Асанов Айбек, бухгалтер Жылдыз Садырова. Евгений Ким тоже.\n"
                "Aibek Asanov and Zhyldyz Sadyrova will sign; Aybek too. Yevgeny Kim agrees. Sadyrova's report.\n")
        r = run("redact", "-", "-q", stdin=text.encode(), cwd=self.dir)
        self.assertEqual(r.stdout.decode(),
                         "Директор — [PERSON_1], бухгалтер [PERSON_2]. [PERSON_3] тоже.\n"
                         "[PERSON_1] and [PERSON_2] will sign; [PERSON_1] too. [PERSON_3] agrees. [PERSON_2]'s report.\n")
        # each line gets the spelling of its own script back
        r = run("restore", "-", "-q", stdin="Спасибо, [PERSON_1]!\nThanks, [PERSON_1] and PERSON_2.".encode(), cwd=self.dir)
        self.assertEqual(r.stdout.decode(), "Спасибо, Асанов Айбек!\nThanks, Aibek Asanov and Zhyldyz Sadyrova.")

    def test_fake_mode_keeps_script(self):
        r = run("redact", "-", "--mode", "fake", "--no-map", "-q", stdin="Асанов Айбек = Aibek Asanov".encode())
        cyr, lat = r.stdout.decode().split(" = ")
        self.assertRegex(cyr, r"^[А-Яа-яЁё]+ [А-Яа-яЁё]+$")
        self.assertRegex(lat, r"^[A-Za-z]+ [A-Za-z]+$")

    def test_different_people_stay_apart(self):
        r = run("redact", "-", "--no-map", "-q", stdin="Айбек Асанов и Nurbek Asanov, Бакыт Садыров и Бакытбек Садыров.".encode())
        self.assertEqual(r.stdout.decode(), "[PERSON_1] и [PERSON_2], [PERSON_3] и [PERSON_4].")

    def test_reads_map_from_first_version(self):
        old = {"entities": [{"placeholder": "[PERSON_1]", "fake": "Касымов Тимур", "original": "Асанов Айбек", "type": "PERSON",
                             "n": 1, "key": "PERSON|асанов айбек", "aliases": ["PERSON|асанов айбек"],
                             "tokens": ["асанов", "айбек"], "tokMap": [["Касымов", "Асанов"], ["Тимур", "Айбек"]]}]}
        (self.dir / "old.json").write_text(json.dumps(old, ensure_ascii=False), encoding="utf-8")
        r = run("restore", "-", "--map", "old.json", "-q", stdin="[PERSON_1], Тимурке".encode(), cwd=self.dir)
        self.assertEqual(r.stdout.decode(), "Асанов Айбек, Айбекке")

    def test_domains_keep_generic_parts(self):
        text = ("Site acme-trade.kg, API https://api.acme-trade.kg/v1, Jira acme.atlassian.net, mail aibek@acme-trade.kg.\n"
                "Public: google.com, docs.google.com, yandex.ru, mail.ru, salyk.gov.kg. Code: this.store, logger.info(x), README.md.")
        r = run("redact", "-", "--no-map", "-q", stdin=text.encode())
        self.assertEqual(r.stdout.decode(),
                         "Site [DOMAIN_1], API https://api.[DOMAIN_1]/v1, Jira [DOMAIN_2].atlassian.net, mail [EMAIL_1].\n"
                         "Public: google.com, docs.google.com, yandex.ru, mail.ru, salyk.gov.kg. Code: this.store, logger.info(x), README.md.")
        r = run("redact", "-", "--no-map", "-q", "--mode", "fake", stdin=b"api.acme-trade.kg and acme.atlassian.net")
        self.assertEqual(r.stdout.decode(), "api.site1.example and site2.atlassian.net")
        r = run("redact", "-", "--no-map", "-q", "--allow", "acme-trade.kg", stdin=b"see www.acme-trade.kg")
        self.assertEqual(r.stdout.decode(), "see www.acme-trade.kg")

    def test_accounts_in_links_and_uncertain_domains(self):
        text = ("github.com/acme-corp/api, t.me/aibek_a, linkedin.com/in/aibek-asanov, youtube.com/watch?v=x1, site.kg/users/aibek.\n"
                "https://acme.in/login, http://acme-db01:5432, acme.mail.ru, en.wikipedia.org, main.cc, user.name")
        r = run("redact", "-", "--no-map", "-q", stdin=text.encode())
        self.assertEqual(r.stdout.decode(),
                         "github.com/[ACCOUNT_1]/api, t.me/[ACCOUNT_2], linkedin.com/in/[ACCOUNT_3], youtube.com/watch?v=x1, "
                         "[DOMAIN_1]/users/[ACCOUNT_4].\n"
                         "https://[DOMAIN_2]/login, http://[DOMAIN_3]:5432, [DOMAIN_4].mail.ru, en.wikipedia.org, main.cc, user.name")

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
