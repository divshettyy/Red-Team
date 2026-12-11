"""Imported assessment records must remain literal text in an HTML export."""
from html import escape
from html.parser import HTMLParser
import unittest

from mod_report import _generate_hakuza_html_report


class Document(HTMLParser):
    def __init__(self):
        super().__init__()
        self.elements = []

    def handle_starttag(self, tag, attrs):
        self.elements.append((tag, dict(attrs)))


class ReportOutputTests(unittest.TestCase):
    def test_untrusted_fields_and_narrative_remain_text(self):
        label = '<sample-note>R&D "draft"</sample-note>'
        finding = dict.fromkeys(("title", "description", "short_id", "status", "impact",
                                 "remediation", "refs", "evidence", "url"), label)
        report = _generate_hakuza_html_report(
            f"## 1. {label}\n\n{label}", {"name": label, "client": label},
            [finding], {"low": 1}, 1,
        )
        document = Document()
        document.feed(report)
        self.assertFalse(any(tag == "sample-note" for tag, attrs in document.elements))
        self.assertIn("<p>" + escape(label) + "</p>", report)
        self.assertTrue(any(attrs.get("title") == label for tag, attrs in document.elements))
        scripts = [attrs for tag, attrs in document.elements if tag == "script"]
        self.assertEqual(len(scripts), 1)
        nonce = scripts[0]["nonce"]
        self.assertRegex(nonce, r"^[A-Za-z0-9_-]+$")
        policy, = [attrs["content"] for tag, attrs in document.elements
                   if tag == "meta" and attrs.get("http-equiv") == "Content-Security-Policy"]
        self.assertIn(f"script-src 'nonce-{nonce}'", policy)
        self.assertFalse(any("onclick" in attrs for _, attrs in document.elements))


if __name__ == "__main__":
    unittest.main()
