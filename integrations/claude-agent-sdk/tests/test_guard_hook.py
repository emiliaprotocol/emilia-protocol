# SPDX-License-Identifier: Apache-2.0
"""Which shell commands the Agent SDK guard asks a person to confirm.

    python3 -m unittest discover -s integrations/claude-agent-sdk/tests

CI runs this through tests/claude-code-guard-boundary.test.ts, which puts the same
table of commands to the Claude Code plugin's guard.
"""
import asyncio
import importlib.util
import json
import subprocess
import sys
import unittest
from pathlib import Path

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
            command = row["start"] + row["repeat"] * row["times"]
            with self.subTest(start=row["start"], repeat=row["repeat"]):
                child = subprocess.run([sys.executable, "-B", str(HERE), "decide"], input=command,
                                       capture_output=True, text=True, timeout=20)
                self.assertEqual(child.stdout.strip(), "passes", child.stderr)


if __name__ == "__main__":
    if sys.argv[1:] == ["decide"]:
        print(decision_on(sys.stdin.read()))
    else:
        unittest.main()
