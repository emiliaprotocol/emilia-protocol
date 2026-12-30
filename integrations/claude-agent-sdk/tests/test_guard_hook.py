# SPDX-License-Identifier: Apache-2.0
"""Which shell commands the Agent SDK guard asks a person to confirm, and when it
allows a money or external tool call.

    python3 -m unittest discover -s integrations/claude-agent-sdk/tests

CI runs this through tests/claude-code-guard-boundary.test.ts, which puts the same
table of commands to the Claude Code plugin's guard.
"""
import asyncio
import importlib.util
import itertools
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve()
TABLE = json.loads((HERE.parents[3] / "tests/fixtures/guard-commands.json").read_text(encoding="utf-8"))

_spec = importlib.util.spec_from_file_location("guard_hook", HERE.parents[1] / "guard_hook.py")
guard_hook = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(guard_hook)


def decision_on(command: str) -> str:
    event = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": command}}
    result = asyncio.run(guard_hook.emilia_pretooluse(event, None, None))
    return result.get("hookSpecificOutput", {}).get("permissionDecision", "passes")


class ShellCommands(unittest.TestCase):
    def assert_decision(self, expected: str, commands) -> None:
        for command in commands:
            with self.subTest(command=command):
                self.assertEqual(decision_on(command), expected)

    def test_asks_about_the_commands_both_guards_hold(self):
        self.assert_decision("ask", TABLE["asks"])

    def test_passes_ordinary_commands(self):
        self.assert_decision("passes", TABLE["passes"])

    def test_asks_when_either_flag_of_rm_comes_first(self):
        # This guard has always asked about these. The plugin's guard passes them.
        self.assert_decision("ask", ["rm -f build.log", "git rm -r --cached node_modules", "pnpm rm -r lodash"])

    def test_decides_on_long_commands_without_delay(self):
        # In a child process, because a pattern whose cost grows with the square of
        # the length has to be stopped: it can need many minutes.
        for row in TABLE["long"]:
            command = row["start"] + row["repeat"] * row["times"] + row.get("close", "") * row["times"]
            with self.subTest(start=row["start"], repeat=row["repeat"]):
                child = subprocess.run([sys.executable, "-B", str(HERE), "decide"], input=command,
                                       capture_output=True, text=True, timeout=20)
                self.assertEqual(child.stdout.strip(), "passes", child.stderr)


# What the service answers, in the order the guard asks: a receipt that needs a
# signoff, the signoff request, and a poll while nobody has decided yet.
RECEIPT = {"decision": "allow_with_signoff", "signoff_required": True, "receipt_id": "tr_1"}
SIGNOFF = {"signoff_id": "sig_1"}
PENDING = {"receipt_status": "pending_signoff"}


class Clock:
    """Takes the place of the time module, so that waiting for a signoff takes no time."""

    now = 0

    def time(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class MoneyCalls(unittest.TestCase):
    """What the guard answers about a money or external tool. Only a named human's
    approval may give "allow". The service is a stub: nothing here uses the network."""

    def answer(self, *replies, **settings):
        """The decision about a payment, and its reason. The service gives one of
        `replies` to each request and then repeats the last. An exception is raised."""
        self.clock = Clock()
        self.log = mock.Mock()
        self.service = mock.Mock(side_effect=itertools.chain(replies, itertools.repeat(replies[-1])))
        event = {"hook_event_name": "PreToolUse", "tool_name": "mcp__bank__pay", "tool_input": {"amount": 82000}}
        settings = {"API_KEY": "ep_test", "ORG_ID": "org_test", "APPROVER_ID": "ep:approver:test", **settings}
        with mock.patch.multiple(guard_hook, _ep=self.service, _log=self.log, time=self.clock, **settings):
            output = asyncio.run(guard_hook.emilia_pretooluse(event, None, None))["hookSpecificOutput"]
        return output["permissionDecision"], output["permissionDecisionReason"]

    def test_asks_when_policy_requires_no_signoff(self):
        for receipt in (
            {"decision": "allow", "signoff_required": False, "receipt_id": "tr_1"},
            {"decision": "allow", "receipt_id": "tr_1"},
        ):
            with self.subTest(receipt=receipt):
                decision, reason = self.answer(receipt)
                self.assertEqual(decision, "ask")
                self.assertIn("nobody has approved mcp__bank__pay", reason)
                self.assertIn("tr_1", reason)

    def test_allows_once_a_named_human_has_approved(self):
        for status in ("approved_pending_consume", "approved"):
            with self.subTest(status=status):
                decision, reason = self.answer(RECEIPT, SIGNOFF, PENDING, {"receipt_status": status})
                self.assertEqual(decision, "allow")
                self.assertIn("APPROVED by a named human", reason)
                self.assertEqual(self.service.call_count, 4)

    def test_denies_when_the_approval_was_already_used(self):
        # The guard asked for this approval a moment ago. If it is used, another run used it.
        for status in ("consumed", "fulfilled"):
            with self.subTest(status=status):
                decision, reason = self.answer(RECEIPT, SIGNOFF, PENDING, {"receipt_status": status})
                self.assertEqual(decision, "deny")
                self.assertIn("already used", reason)
                self.assertIn("tr_1", reason)

    def test_logs_the_approvers_link_once(self):
        self.answer(RECEIPT, SIGNOFF, PENDING, PENDING, {"receipt_status": "approved"})
        self.log.warning.assert_called_once()
        template, *values = self.log.warning.call_args.args
        self.assertEqual(template % tuple(values), "EMILIA — ep:approver:test has to approve mcp__bank__pay: "
                                                   f"{guard_hook.BASE_URL}/signoff/sig_1")

    def test_denies_when_a_named_human_has_rejected(self):
        for status in ("rejected", "denied", "revoked"):
            with self.subTest(status=status):
                decision, reason = self.answer(RECEIPT, SIGNOFF, PENDING, {"receipt_status": status})
                self.assertEqual(decision, "deny")
                self.assertIn("REJECTED", reason)

    def test_denies_when_policy_does(self):
        decision, reason = self.answer({"decision": "deny", "signoff_required": False, "receipt_id": "tr_1",
                                        "reasons": ["Known compromised device."]})
        self.assertEqual(decision, "deny")
        self.assertIn("Known compromised device.", reason)

    def test_asks_when_nobody_has_approved_in_time(self):
        # No other status the service can report is an approval either.
        for status in ("pending_signoff", "expired", "indeterminate", "observed", None):
            with self.subTest(status=status):
                decision, reason = self.answer(RECEIPT, SIGNOFF, {"receipt_status": status})
                self.assertEqual(decision, "ask")
                self.assertIn("/signoff/sig_1", reason)
                self.assertGreaterEqual(self.clock.now, guard_hook.TIMEOUT_S)
                self.assertLess(self.clock.now, guard_hook.TIMEOUT_S + 5)

    def test_asks_when_the_service_is_unreachable(self):
        before = [RECEIPT, SIGNOFF, PENDING]
        for error in (ConnectionRefusedError("Connection refused"), RuntimeError("HTTP 503")):
            for answered in range(len(before) + 1):
                with self.subTest(error=error, answered=answered):
                    decision, reason = self.answer(*before[:answered], error)
                    self.assertEqual(decision, "ask")
                    self.assertIn(str(error), reason)

    def test_asks_when_an_answer_is_malformed(self):
        for replies in (
            [{}],
            [[]],
            [{**RECEIPT, "receipt_id": "../../signoffs"}, SIGNOFF, {"receipt_status": "approved"}],
            [RECEIPT, {}],
            [RECEIPT, SIGNOFF, []],
        ):
            with self.subTest(replies=replies):
                self.assertEqual(self.answer(*replies)[0], "ask")

    def test_asks_without_an_account(self):
        for missing in ("API_KEY", "ORG_ID"):
            with self.subTest(missing=missing):
                self.assertEqual(self.answer(RECEIPT, **{missing: ""})[0], "ask")
                self.service.assert_not_called()

    def test_names_the_missing_setting_when_nobody_is_named_to_approve(self):
        # The service refuses these too. $ would let the last one pass.
        for approver in ("", "me", "Jane Chen", "a" * 129, "ep:approver:test\n"):
            with self.subTest(approver=approver):
                decision, reason = self.answer(RECEIPT, APPROVER_ID=approver)
                self.assertEqual(decision, "ask")
                self.assertIn("Set EP_APPROVER_ID", reason)
                self.assertNotIn("unreachable", reason)
                self.service.assert_not_called()


if __name__ == "__main__":
    if sys.argv[1:] == ["decide"]:
        print(decision_on(sys.stdin.read()))
    else:
        unittest.main()
