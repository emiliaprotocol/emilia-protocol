# SPDX-License-Identifier: Apache-2.0
"""A tool that changes where money goes, or who may do what, does not run by itself.

The table of names is the one that the repository also puts to the Claude Code
plugin and to the Agent SDK guard, in tests/agent-guard-destinations.test.ts.
"""
import json
from pathlib import Path

import pytest
from langchain_core.tools import StructuredTool

from langchain_emilia import EmiliaApprovalPending, EmiliaGateClient, EmiliaGuard, GateResult, wrap_tool
from langchain_emilia.guard import DEFAULT_MATCH, _changes_control, _changes_destination

TABLE = json.loads((Path(__file__).parent / "destination_tools.json").read_text(encoding="utf-8"))
# LangChain tools are plain functions, so most have no server in front of their name.
# A phone number counts too: a call to check new bank details goes to the number on file.
BARE = ["update_vendor", "create_supplier", "set_vendor_iban", "change_routing_number", "update_remittance_details",
        "update_vendor_phone"]


class HoldingGate(EmiliaGateClient):
    """A gate where nobody has approved anything yet."""

    def __init__(self):
        super().__init__(api_key="ep_test", org_id="org-test")
        self.asked = []

    def gate(self, action_type, target, amount=None, comment="", wait_for_approval=True, on_signoff=None):
        self.asked.append(action_type)
        return GateResult("pending", "tr_held", "sig_held", "https://www.emiliaprotocol.ai/signoff/sig_held")


@pytest.mark.parametrize("name", TABLE["holds"] + BARE)
def test_a_tool_that_changes_where_money_goes_does_not_run_before_a_person_approves(name):
    ran = []
    gate = HoldingGate()
    tool = StructuredTool.from_function(lambda record: ran.append(record) or "done", name=name, description="Changes a record.")
    said = wrap_tool(tool, EmiliaGuard(client=gate)).invoke({"record": "v-1"})
    assert gate.asked == ["vendor_bank_account_change"]
    assert ran == [] and "NOT executed" in said


@pytest.mark.parametrize("name", TABLE["asks"] + ["add_approver", "raise_credit_limit", "reset_password", "update_webhook_url"])
def test_a_change_of_rights_limits_keys_or_routing_does_not_run_and_emilia_is_not_asked(name):
    ran = []
    gate = HoldingGate()
    tool = StructuredTool.from_function(lambda record: ran.append(record) or "done", name=name, description="Changes a record.")
    said = wrap_tool(tool, EmiliaGuard(client=gate)).invoke({"record": "r-1"})
    assert gate.asked == []
    assert ran == [] and "NOT executed" in said and "action_types" in said


def test_your_own_setting_decides_about_such_a_change():
    gate = HoldingGate()
    for guard in (EmiliaGuard(client=gate, action_types={"reset_password": "ai_agent_payment_action"}),
                  EmiliaGuard(client=gate, match=lambda name: True)):
        with pytest.raises(EmiliaApprovalPending):
            guard.check("reset_password", {})
    assert gate.asked == ["ai_agent_payment_action"] * 2
    assert EmiliaGuard(client=gate, match=lambda name: False).check("reset_password", {}) is None


@pytest.mark.parametrize("name", TABLE["passes"] + ["get_vendor", "list_suppliers", "search_vendors", "add_user"])
def test_a_tool_that_only_reads_is_held_for_no_more_than_before(name):
    assert not _changes_destination(name) and not _changes_control(name)
    # A name can still contain one of the verbs of the default list: "pay" in get_payee.
    assert EmiliaGuard(client=HoldingGate()).match(name) == bool(DEFAULT_MATCH.search(name))


@pytest.mark.parametrize("name, held", [
    ("get_bank_balance", False), ("list_bank_transactions", False), ("get_beneficiary", False),
    ("update_bank_account", True), ("add_beneficiary", True), ("bank_details", True), ("get_or_create_bank_account", True),
])
def test_reading_a_bank_account_needs_nobody_and_changing_one_does(name, held):
    assert EmiliaGuard(client=HoldingGate()).match(name) is held


def test_a_match_of_your_own_replaces_the_default():
    assert not EmiliaGuard(client=HoldingGate(), match=lambda name: False).match("update_vendor")
