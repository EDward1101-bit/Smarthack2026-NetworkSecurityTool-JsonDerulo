"""FR-08 and the one-command fix: limits and safety of the texts in explanations.json."""
import json
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
with open(os.path.join(ROOT, "netchecks", "explanations.json"), encoding="utf-8") as f:
    CATALOG = json.load(f)

SYSTEMS = ("windows", "macos", "linux")


class FixStepsTest(unittest.TestCase):
    def check_steps(self, where, steps_by_lang):
        en, ro = steps_by_lang["en"], steps_by_lang["ro"]
        self.assertTrue(1 <= len(en) <= 5, f"{where}: {len(en)} steps (brief: 1-5)")
        self.assertEqual(len(en), len(ro), f"{where}: English and Romanian step counts differ")

    def test_main_fixes_1_to_5_steps(self):
        for code, entry in CATALOG.items():
            with self.subTest(code=code):
                self.check_steps(f"{code} fixes", entry["fixes"])

    def test_per_system_steps_1_to_5(self):
        for code, entry in CATALOG.items():
            for key in ("osFixes", "commandFixes"):
                for system in SYSTEMS:
                    with self.subTest(code=code, key=key, system=system):
                        self.check_steps(f"{code} {key} {system}", entry[key][system])


class RomanianTextTest(unittest.TestCase):
    """NFR-09: Romanian with its real letters. A '?' glued to a letter means ă/â/î/ș/ț
    were lost when the text was saved with the wrong encoding."""

    def ro_texts(self, entry):
        for key, value in entry.items():
            if not isinstance(value, dict):
                continue
            if "ro" in value:
                ro = value["ro"]
                yield from (ro if isinstance(ro, list) else [ro])
            else:  # osFixes / commandFixes: {system: {"en": [...], "ro": [...]}}
                for per_system in value.values():
                    if isinstance(per_system, dict) and "ro" in per_system:
                        yield from per_system["ro"]

    def test_no_lost_romanian_letters(self):
        for code, entry in CATALOG.items():
            for text in self.ro_texts(entry):
                with self.subTest(code=code, text=text[:40]):
                    self.assertNotRegex(text, r"\w\?|\?\w")

    def test_comma_below_not_cedilla(self):
        for code, entry in CATALOG.items():
            for text in self.ro_texts(entry):
                self.assertFalse(set(text) & set("şţŞŢ"), f"{code}: use ș/ț (comma below): {text[:40]}")


class CommandTest(unittest.TestCase):
    def test_every_command_has_an_undo(self):
        for code, entry in CATALOG.items():
            for system in SYSTEMS:
                with self.subTest(code=code, system=system):
                    self.assertIn("<PORT>", entry["commands"][system])
                    self.assertIn("<PORT>", entry["undoCommands"][system])

    def test_windows_undo_removes_the_rules_the_command_creates(self):
        for code, entry in CATALOG.items():
            created = set(re.findall(r'-DisplayName "([^"]+)"', entry["commands"]["windows"]))
            removed = set(re.findall(r'"([^"]+)"', entry["undoCommands"]["windows"]))
            self.assertTrue(created, code)
            self.assertEqual(created, removed, code)

    def test_windows_command_avoids_if_inside_plain_parentheses(self):
        # "-Protocol (if ...)" is not valid in Windows PowerShell; plain arguments only.
        for code, entry in CATALOG.items():
            self.assertNotIn("(if", entry["commands"]["windows"], code)

    def test_macos_one_anchor_per_port_and_undo_uses_it(self):
        # pfctl -f replaces an anchor's rules: one anchor per port keeps blocks independent.
        for code, entry in CATALOG.items():
            anchor = re.search(r"-a (\S+)", entry["commands"]["macos"]).group(1)
            self.assertIn("<PORT>", anchor, code)
            self.assertTrue(anchor.startswith("com.apple/"), code)  # read by macOS's default pf.conf
            self.assertIn(f"-a {anchor} -F rules", entry["undoCommands"]["macos"], code)

    def test_linux_undo_deletes_the_same_rule(self):
        for code, entry in CATALOG.items():
            cmd, undo = entry["commands"]["linux"], entry["undoCommands"]["linux"]
            self.assertEqual(cmd.replace("iptables -I ", "iptables -D "), undo, code)


if __name__ == "__main__":
    unittest.main()


class ReferencesTest(unittest.TestCase):
    """Bonus: every finding maps to CIS Controls v8 / OWASP IoT Top 10 (2018), and the
    page has a plain-language name for every reference, in English and Romanian."""

    CIS = {"1.1", "1.2", "2.2", "3.3", "3.10", "4.2", "4.5", "4.6", "4.8", "7.4"}
    OWASP = {f"I{n}" for n in range(1, 11)}

    @classmethod
    def setUpClass(cls):
        with open(os.path.join(ROOT, "frontend", "src", "text.js"), encoding="utf-8") as f:
            cls.text_js = f.read()

    def test_every_finding_has_references(self):
        for code, entry in CATALOG.items():
            with self.subTest(code=code):
                refs = entry["references"]
                self.assertTrue(refs["cis"], f"{code}: no CIS reference")
                self.assertLessEqual(set(refs["cis"]), self.CIS)
                self.assertLessEqual(set(refs["owasp"]), self.OWASP)

    def test_every_reference_has_a_name_in_both_languages(self):
        used = set()
        for entry in CATALOG.values():
            used |= {f'"{i}":' for i in entry["references"]["cis"]}
            used |= {f"{i}:" for i in entry["references"]["owasp"]}
        for key in used:
            with self.subTest(key=key):
                count = len(re.findall(rf'(?<![\w."]){re.escape(key)}', self.text_js))
                self.assertEqual(count, 2, f"{key} needs one English and one Romanian name in text.js")
