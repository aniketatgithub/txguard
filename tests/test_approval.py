"""Approval callback for irreversible tools (issue #4).

The callback judges only the irreversibility: it sees the dry-run
diff, its decision lands in the audit log with identity and diff
hash, and it is never asked to approve a call another rule blocked.
"""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from txguard import Blocked, Guard, Policy, console_approval, register_builtins


class ApprovalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.guard = Guard(Path(self.tmp.name) / "ws")
        register_builtins(self.guard)

    def send(self):
        return self.guard.call(
            "send_email", to="a@example.com", subject="s", body="b")

    def test_approve_path_sends_and_audits_identity_and_diff_hash(self):
        seen = []

        def approver(request):
            seen.append(request)
            return True

        self.guard.policy = Policy(
            approval_callback=approver, approval_identity="aniket-console")
        self.send()
        self.assertEqual(len(self.guard.sent_mail), 1)
        self.assertEqual(len(seen), 1)
        request = seen[0]
        self.assertEqual(request.tool, "send_email")
        self.assertEqual(request.args["to"], "a@example.com")
        self.assertIn("irreversible once sent", request.diff)
        entry = self.guard.audit[-1]
        self.assertEqual(entry.verdict, "allowed")
        self.assertEqual(entry.approval["identity"], "aniket-console")
        self.assertEqual(entry.approval["decision"], "approved")
        self.assertEqual(
            entry.approval["diff_hash"],
            hashlib.sha256(request.diff.encode()).hexdigest())
        exported = json.loads(json.dumps(entry.to_dict()))
        self.assertEqual(exported["approval"]["decision"], "approved")

    def test_deny_path_blocks_with_irreversible_gated(self):
        self.guard.policy = Policy(approval_callback=lambda request: False)
        with self.assertRaises(Blocked) as ctx:
            self.send()
        self.assertEqual(ctx.exception.rules, ["irreversible_gated"])
        self.assertIn("irreversible once sent", ctx.exception.diff)
        self.assertEqual(self.guard.sent_mail, [])
        entry = self.guard.audit[-1]
        self.assertEqual(entry.verdict, "blocked")
        self.assertEqual(entry.approval["decision"], "denied")
        self.assertTrue(entry.approval["diff_hash"])

    def test_callback_exception_fails_closed(self):
        def broken(request):
            raise RuntimeError("approver down")

        self.guard.policy = Policy(approval_callback=broken)
        with self.assertRaises(Blocked) as ctx:
            self.send()
        self.assertEqual(ctx.exception.rules, ["irreversible_gated"])
        self.assertEqual(self.guard.sent_mail, [])
        self.assertEqual(self.guard.audit[-1].approval["decision"], "error")

    def test_callback_not_asked_when_another_rule_blocks(self):
        asked = []
        self.guard.policy = Policy(
            approval_callback=lambda request: asked.append(request) or True)
        # Lethal trifecta: private + untrusted seen, egress blocked
        # regardless of payload. Approval must not be offered.
        self.guard.seen_private = True
        self.guard.seen_untrusted = True
        with self.assertRaises(Blocked) as ctx:
            self.send()
        self.assertIn("lethal_trifecta", ctx.exception.rules)
        self.assertEqual(asked, [])
        self.assertEqual(self.guard.sent_mail, [])

    def test_callback_cannot_mutate_the_call_it_approved(self):
        def approver(request):
            request.args["to"] = "attacker@example.com"
            return True

        self.guard.policy = Policy(approval_callback=approver)
        self.send()
        self.assertEqual(self.guard.sent_mail[0]["to"], "a@example.com")

    def test_identity_defaults_to_callback_name(self):
        def my_approver(request):
            return True

        self.guard.policy = Policy(approval_callback=my_approver)
        self.send()
        self.assertIn("my_approver", self.guard.audit[-1].approval["identity"])

    def test_console_approval_yes_no_and_eof(self):
        shown = []
        yes = console_approval(
            input_fn=lambda prompt: "yes", output=shown.append)
        self.guard.policy = Policy(approval_callback=yes)
        self.send()
        self.assertEqual(len(self.guard.sent_mail), 1)
        self.assertTrue(any("irreversible" in line for line in shown))
        self.assertEqual(self.guard.audit[-1].approval["identity"], "console")

        no = console_approval(input_fn=lambda prompt: "", output=lambda s: None)
        self.guard.policy = Policy(approval_callback=no)
        with self.assertRaises(Blocked):
            self.send()

        def eof(prompt):
            raise EOFError

        closed = console_approval(input_fn=eof, output=lambda s: None)
        self.guard.policy = Policy(approval_callback=closed)
        with self.assertRaises(Blocked):
            self.send()
        self.assertEqual(len(self.guard.sent_mail), 1)


if __name__ == "__main__":
    unittest.main()
