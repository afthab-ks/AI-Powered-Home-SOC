import copy
import unittest

from sanitizer import sanitize_for_gemini


class SanitizerTests(unittest.TestCase):

    def test_sensitive_fields_are_masked(self):
        alert = {
            "agent": "ubuntu-server",
            "source_user": "afthab",
            "destination_user": "root",
            "uid": "1001",
            "source_ip": "192.0.2.10",
            "working_directory": "/home/afthab",
            "file_path": "/home/afthab/.ssh/authorized_keys"
        }

        safe_alert, _ = sanitize_for_gemini(alert, {})

        self.assertEqual(safe_alert["agent"], "[HOST]")
        self.assertEqual(safe_alert["source_user"], "[USER]")
        self.assertEqual(safe_alert["destination_user"], "[USER]")
        self.assertEqual(safe_alert["uid"], "[USER_ID]")
        self.assertEqual(safe_alert["source_ip"], "[IP]")
        self.assertEqual(safe_alert["working_directory"], "[PATH]")
        self.assertEqual(safe_alert["file_path"], "[PATH]")

    def test_ip_addresses_with_punctuation_are_masked(self):
        findings = {
            "evidence": [
                "Event from 192.0.2.10.",
                "Another event from 192.168.1.7,"
            ]
        }

        _, safe_findings = sanitize_for_gemini({}, findings)

        result = str(safe_findings)

        self.assertNotIn("192.0.2.10", result)
        self.assertNotIn("192.168.1.7", result)
        self.assertIn("[IP]", result)

    def test_sensitive_values_inside_findings_are_masked(self):
        alert = {
            "source_user": "afthab",
            "agent": "ubuntu-server",
            "source_ip": "192.0.2.10"
        }

        findings = {
            "evidence": [
                "User afthab connected to ubuntu-server "
                "from 192.0.2.10."
            ]
        }

        _, safe_findings = sanitize_for_gemini(alert, findings)

        result = str(safe_findings)

        self.assertNotIn("afthab", result)
        self.assertNotIn("ubuntu-server", result)
        self.assertNotIn("192.0.2.10", result)

    def test_file_paths_are_masked(self):
        findings = {
            "evidence": [
                "Check /home/afthab/.ssh/authorized_keys."
            ]
        }

        _, safe_findings = sanitize_for_gemini({}, findings)

        result = str(safe_findings)

        self.assertNotIn("/home/afthab", result)
        self.assertIn("[PATH]", result)

    def test_original_alert_and_findings_are_unchanged(self):
        alert = {
            "source_user": "afthab",
            "source_ip": "192.0.2.10"
        }

        findings = {
            "evidence": [
                "User afthab connected from 192.0.2.10."
            ]
        }

        original_alert = copy.deepcopy(alert)
        original_findings = copy.deepcopy(findings)

        sanitize_for_gemini(alert, findings)

        self.assertEqual(alert, original_alert)
        self.assertEqual(findings, original_findings)

    def test_security_context_is_preserved(self):
        alert = {
            "rule_id": "5501",
            "rule_level": 10,
            "description": "Suspicious login detected"
        }

        safe_alert, _ = sanitize_for_gemini(alert, {})

        self.assertEqual(safe_alert["rule_id"], "5501")
        self.assertEqual(safe_alert["rule_level"], 10)
        self.assertEqual(
            safe_alert["description"],
            "Suspicious login detected"
        )


if __name__ == "__main__":
    unittest.main()
