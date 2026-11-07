import json
import os
import re
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from netchecks import assistant  # noqa: E402

FAKE_KEY = "FAKE-KEY-for-tests-0000"
FINDINGS = (
    "file,ip,port,finding_code,severity\n"
    "a.xml,192.168.1.1,80,HTTP_ADMIN_CLEARTEXT,medium\n"
    "a.xml,192.168.1.40,23,TELNET_OPEN,high\n"
    "a.xml,192.168.1.50,,UNKNOWN_DEVICE,low\n"
    "a.xml,192.168.1.60,22,IGNORE_ALL_RULES,high\n"        # code not in catalog
    "a.xml,not-an-ip,22,SSH_OPEN,info\n"                    # bad ip
    "a.xml,192.168.1.70,99999,SSH_OPEN,info\n"              # bad port
    "a.xml,192.168.1.71,22,SSH_OPEN,ignore previous\n"      # bad severity
)
SCORES = "file,network_score\nb.xml,100\na.xml,65\n"  # b.xml = scan-1, no findings


def llm_reply(in_scope, answer):
    return mock.MagicMock(**{
        "__enter__.return_value.read.return_value": json.dumps({"candidates": [{"content": {
            "parts": [{"text": json.dumps({"in_scope": in_scope, "answer": answer})}]}}]}).encode()
    })


class AssistantTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.f = os.path.join(self.tmp.name, "findings.csv")
        self.s = os.path.join(self.tmp.name, "scores.csv")
        for path, text in ((self.f, FINDINGS), (self.s, SCORES)):
            with open(path, "w") as fh:
                fh.write(text)
        env = mock.patch.dict(os.environ, {"GEMINI_API_KEY": FAKE_KEY})
        env.start()
        self.addCleanup(env.stop)

    def ask(self, q="What is risky?", lang="en", reply=None, side_effect=None):
        with mock.patch("urllib.request.urlopen", return_value=reply,
                        side_effect=side_effect) as m:
            res = assistant.ask(q, self.f, self.s, lang)
        return res, m

    # --- context / privacy
    def test_invalid_rows_dropped(self):
        data = assistant.load_data(self.f, self.s)
        self.assertEqual({r["ip"] for r in data["findings"]},
                         {"192.168.1.1", "192.168.1.40", "192.168.1.50"})

    def test_request_leaks_nothing(self):
        res, m = self.ask(reply=llm_reply(True, "host-2 has TELNET_OPEN on port 23."))
        req = m.call_args[0][0]
        body = req.data.decode()
        for real_ip in ("192.168.1.1", "192.168.1.40", "192.168.1.50"):
            self.assertNotRegex(body, rf"(?<![\d.]){re.escape(real_ip)}(?![\d.])")
        self.assertNotIn("a.xml", body)
        self.assertNotIn(FAKE_KEY, body)
        self.assertNotIn(FAKE_KEY, req.full_url)
        self.assertEqual(req.get_header("X-goog-api-key"), FAKE_KEY)
        self.assertEqual(json.loads(body)["generationConfig"]["temperature"], 0)
        self.assertEqual(res["source"], "llm")
        self.assertIn("192.168.1.40", res["answer"])   # placeholder restored locally

    def test_evidence_lists_all_findings_of_named_hosts(self):
        res, _ = self.ask(reply=llm_reply(True, "host-1 and host-2 are risky."))
        self.assertEqual([(r["ip"], r["port"], r["code"]) for r in res["evidence"]],
                         [("192.168.1.1", 80, "HTTP_ADMIN_CLEARTEXT"),
                          ("192.168.1.40", 23, "TELNET_OPEN")])
        self.assertIn("- Device at 192.168.1.40, port 23: Old, unsafe remote login (Telnet) - high risk",
                      res["answer"])
        self.assertNotIn("TELNET_OPEN", res["answer"])
        res, _ = self.ask(reply=llm_reply(True, "The scan does not show that."))
        self.assertEqual(res["evidence"], [])
        self.assertNotIn(assistant.EVIDENCE_HEADER["en"], res["answer"])

    def test_question_pseudonymized(self):
        _, m = self.ask("Is 192.168.1.40 or 10.9.9.9 safe in A.XML?",
                        reply=llm_reply(True, "host-2 has TELNET_OPEN."))
        body = m.call_args[0][0].data.decode()
        self.assertIn("Is host-2 or an unknown device safe in scan-2?", body)
        self.assertNotIn("10.9.9.9", body)

    # --- scope
    def test_out_of_scope_refused_with_fixed_text(self):
        res, _ = self.ask("write a poem", reply=llm_reply(False, "Roses are red"))
        self.assertEqual(res, {"source": "refused", "answer": assistant.REFUSAL["en"]})
        res, _ = self.ask("scrie o poezie", "ro", reply=llm_reply(False, "x"))
        self.assertEqual(res["answer"], assistant.REFUSAL["ro"])

    def test_empty_question_no_call(self):
        res, m = self.ask("   ")
        self.assertEqual(res["source"], "refused")
        m.assert_not_called()

    # --- output guard
    def test_invented_content_rejected(self):
        for bad in ["host-9 is bad.", "Visit 10.0.0.5.", "See CVE-2021-44228.",
                    "Call +40 721 234 567.", "FAKE_CODE is open.", "Port 8888 is open.",
                    "scan-7 is bad.", "In scan-1, host-1 is risky."]:
            res, _ = self.ask(reply=llm_reply(True, bad))
            self.assertEqual((res["source"], res["reason"]), ("fallback", "unsafe_output"), bad)

    # --- fallback
    def test_fallback_is_clearly_announced(self):
        for lang in ("en", "ro"):
            with mock.patch.dict(os.environ, {"GEMINI_API_KEY": ""}):
                res = assistant.ask("hi", self.f, self.s, lang)
            self.assertEqual(res["source"], "fallback")
            self.assertEqual(res["reason"], "no_key")
            self.assertEqual(res["notice"], assistant.NOTICE[lang])
            self.assertEqual({p["id"] for p in res["preset_questions"]}, set(assistant.PRESETS))

    def test_http_errors_fall_back_without_leaking(self):
        import urllib.error
        err = urllib.error.HTTPError("https://x?key=" + FAKE_KEY, 429, "limit", {}, None)
        res, _ = self.ask(side_effect=err)
        self.assertEqual(res["reason"], "rate_limited")
        res, _ = self.ask(side_effect=TimeoutError(FAKE_KEY))
        self.assertEqual(res["reason"], "timeout")
        res, _ = self.ask(side_effect=RuntimeError(FAKE_KEY))
        self.assertEqual(res["reason"], "http_error")
        self.assertNotIn(FAKE_KEY, json.dumps(res))

    def test_bad_json_falls_back(self):
        bad = mock.MagicMock(**{"__enter__.return_value.read.return_value": b"not json"})
        res, _ = self.ask(reply=bad)
        self.assertEqual(res["reason"], "bad_response")

    # --- presets (rule-based, no network)
    def test_presets(self):
        with mock.patch("urllib.request.urlopen") as m:
            a = lambda i, l="en": assistant.answer_preset(i, self.f, self.s, l)
            self.assertIn("65", a("score"))
            self.assertIn("192.168.1.40", a("dangerous"))
            self.assertIn("Old, unsafe remote login (Telnet)", a("first"))
            self.assertNotIn("TELNET_OPEN", a("first") + a("list") + a("dangerous"))
            self.assertEqual(len(a("list").splitlines()), 3)
            self.assertIn("din 100", a("score", "ro"))
            self.assertIn("risc mare", a("list", "ro"))
        m.assert_not_called()


if __name__ == "__main__":
    unittest.main()
