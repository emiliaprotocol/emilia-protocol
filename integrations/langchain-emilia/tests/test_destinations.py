# SPDX-License-Identifier: Apache-2.0
"""A tool that changes where money goes, or who may do what, does not run by itself.
One that only reads does.

The table of names is the one that the repository also puts to the Claude Code
plugin and to the Agent SDK guard, in tests/agent-guard-destinations.test.ts.
"""
import json
from pathlib import Path

import pytest
from langchain_core.tools import StructuredTool

from langchain_emilia import DEFAULT_MATCH, EmiliaApprovalPending, EmiliaGateClient, EmiliaGuard, GateResult, wrap_tool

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


@pytest.mark.parametrize("name", TABLE["acts"] + ["send_email", "create_order", "list_delete", "get_and_send_email", "validate_invoice"])
def test_a_tool_that_acts_does_not_run_before_a_person_approves(name):
    ran = []
    gate = HoldingGate()
    tool = StructuredTool.from_function(lambda record: ran.append(record) or "done", name=name, description="Does something.")
    said = wrap_tool(tool, EmiliaGuard(client=gate)).invoke({"record": "a-1"})
    assert gate.asked == ["ai_agent_payment_action"]
    assert ran == [] and "NOT executed" in said


@pytest.mark.parametrize("name", TABLE["asks"] + ["add_approver", "raise_credit_limit", "reset_password", "update_webhook_url",
                                                  "sign_contract", "create_subscription", "set_salary"])
def test_a_commitment_or_a_change_of_rights_limits_keys_or_routing_does_not_run_and_emilia_is_not_asked(name):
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


@pytest.mark.parametrize("name", TABLE["passes"] + ["get_vendor", "list_suppliers", "search_vendors", "add_user", "get_payee",
                                                    "get_invoice", "messages_search", "postgres_list_tables"])
def test_a_tool_that_only_reads_runs_and_emilia_is_not_asked(name):
    ran = []
    gate = HoldingGate()
    tool = StructuredTool.from_function(lambda record: ran.append(record) or "done", name=name, description="Reads a record.")
    assert wrap_tool(tool, EmiliaGuard(client=gate)).invoke({"record": "r-1"}) == "done"
    assert ran == ["r-1"] and gate.asked == []


def test_reading_waits_for_a_person_if_you_say_so():
    gate = HoldingGate()
    for guard in (EmiliaGuard(client=gate, action_types={"get_invoice": "ai_agent_payment_action"}),
                  EmiliaGuard(client=gate, match=lambda name: bool(DEFAULT_MATCH.search(name)))):
        with pytest.raises(EmiliaApprovalPending):
            guard.check("get_invoice", {})
    assert gate.asked == ["ai_agent_payment_action"] * 2


@pytest.mark.parametrize("name, held", [
    ("get_bank_balance", False), ("list_bank_transactions", False), ("get_beneficiary", False),
    ("update_bank_account", True), ("add_beneficiary", True), ("bank_details", True), ("get_or_create_bank_account", True),
])
def test_reading_a_bank_account_needs_nobody_and_changing_one_does(name, held):
    assert EmiliaGuard(client=HoldingGate()).match(name) is held


def test_a_match_of_your_own_replaces_the_default():
    assert not EmiliaGuard(client=HoldingGate(), match=lambda name: False).match("update_vendor")


@pytest.mark.parametrize("name", ["provision_server", "mcp__aws__provision_database"])
def test_the_word_provision_alone_holds_no_tool_until_it_is_named(name):
    """What the README says. Of the three guards only the Claude Code plugin asks about it."""
    readme = (Path(__file__).parents[1] / "README.md").read_text(encoding="utf-8")
    assert "The word `provision` alone holds no tool" in readme
    ran = []
    gate = HoldingGate()
    tool = StructuredTool.from_function(lambda record: ran.append(record) or "done", name=name, description="Starts a server.")
    assert wrap_tool(tool, EmiliaGuard(client=gate)).invoke({"record": "s-1"}) == "done"
    assert ran == ["s-1"] and gate.asked == []
    said = wrap_tool(tool, EmiliaGuard(client=gate, action_types={name: "ai_agent_payment_action"})).invoke({"record": "s-2"})
    assert ran == ["s-1"] and gate.asked == ["ai_agent_payment_action"] and "NOT executed" in said
