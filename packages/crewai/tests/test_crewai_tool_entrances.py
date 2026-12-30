# SPDX-License-Identifier: Apache-2.0
"""A guarded CrewAI tool needs a receipt on every way CrewAI starts it.

The guard used to sit on ``_run`` alone. CrewAI starts a tool made with ``@tool``, and a
structured tool, through ``run``, ``invoke`` or ``func``, so those ran without a receipt.
"""
import asyncio
import base64
import inspect
import json
import sys
import types
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from emilia_verify import canonicalize

from emilia_crewai import ReceiptGate, ReceiptRequired, bind_call_action, guard_crewai_tool, using_receipt

sys.path.insert(0, str(Path(__file__).parent))  # pytest's importlib mode does not do this
import crewai_standins  # noqa: E402

try:
    import crewai.tools.base_tool
    import crewai.tools.structured_tool
    CREWAI = types.SimpleNamespace(
        BaseTool=crewai.tools.base_tool.BaseTool, Tool=crewai.tools.base_tool.Tool,
        tool=crewai.tools.base_tool.tool, CrewStructuredTool=crewai.tools.structured_tool.CrewStructuredTool,
    )
except ImportError:
    CREWAI = None

KEY = Ed25519PrivateKey.generate()


def b64u(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


ISSUER = b64u(KEY.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo))
CALL = {"to": "acct_1", "amount": 50}


def receipt(arguments=None, action="payment.release", name="wire"):
    """A receipt for exactly one call. It is the same whichever way the call starts."""
    payload = {
        "receipt_id": uuid.uuid4().hex, "created_at": datetime.now(timezone.utc).isoformat(),
        "claim": {"action_type": bind_call_action(action, name, arguments or CALL), "outcome": "allow"},
    }
    return {"@version": "EP-RECEIPT-v1", "payload": payload,
            "signature": {"algorithm": "Ed25519", "value": b64u(KEY.sign(canonicalize(payload).encode()))}}


def guard(tool, **options):
    return guard_crewai_tool(tool, "payment.release", trusted_keys=[ISSUER], **options)


def drive(result):
    return asyncio.run(result) if inspect.isawaitable(result) else result


async def ainvoke(tool):
    result = await tool.ainvoke(CALL)
    # For an async @tool, CrewAI's structured copy hands back a coroutine to await.
    return await result if inspect.isawaitable(result) else result


# ── the shapes a CrewAI tool comes in ────────────────────────────────────────

def decorated(lib, sent):
    @lib.tool("wire")
    def wire(to: str, amount: int) -> str:
        """Send money."""
        sent.append((to, amount))
        return f"sent {amount} to {to}"
    return wire


def decorated_async(lib, sent):
    @lib.tool("wire")
    async def wire(to: str, amount: int) -> str:
        """Send money."""
        await asyncio.sleep(0)
        sent.append((to, amount))
        return f"sent {amount} to {to}"
    return wire


def subclass(lib, sent):
    class Wire(lib.BaseTool):
        name: str = "wire"
        description: str = "Send money."

        def _run(self, to: str, amount: int) -> str:
            sent.append((to, amount))
            return f"sent {amount} to {to}"
    return Wire()


def subclass_with_async_run(lib, sent):
    class Wire(lib.BaseTool):
        name: str = "wire"
        description: str = "Send money."

        async def _run(self, to: str, amount: int) -> str:
            await asyncio.sleep(0)
            sent.append((to, amount))
            return f"sent {amount} to {to}"
    return Wire()


def subclass_with_both(lib, sent):
    class Wire(lib.BaseTool):
        name: str = "wire"
        description: str = "Send money."

        def _run(self, to: str, amount: int) -> str:
            sent.append((to, amount))
            return f"sent {amount} to {to}"

        async def _arun(self, to: str, amount: int) -> str:
            await asyncio.sleep(0)
            sent.append((to, amount))
            return f"sent {amount} to {to}"
    return Wire()


def structured(lib, sent):
    def wire(to: str, amount: int) -> str:
        """Send money."""
        sent.append((to, amount))
        return f"sent {amount} to {to}"
    return lib.CrewStructuredTool.from_function(wire)


def structured_async(lib, sent):
    async def wire(to: str, amount: int) -> str:
        """Send money."""
        await asyncio.sleep(0)
        sent.append((to, amount))
        return f"sent {amount} to {to}"
    return lib.CrewStructuredTool.from_function(wire)


# ── the ways CrewAI, its adapters and its users start one ────────────────────

SYNC = {
    "run": lambda lib, tool: tool.run(**CALL),
    "run by position": lambda lib, tool: tool.run(*CALL.values()),
    "_run": lambda lib, tool: tool._run(**CALL),
    "structured.invoke": lambda lib, tool: tool.to_structured_tool().invoke(CALL),
    "structured.invoke with text": lambda lib, tool: tool.to_structured_tool().invoke(json.dumps(CALL)),
    "structured._run": lambda lib, tool: tool.to_structured_tool()._run(**CALL),
    "structured.ainvoke": lambda lib, tool: ainvoke(tool.to_structured_tool()),
}
ASYNC = {"arun": lambda lib, tool: tool.arun(**CALL), "_arun": lambda lib, tool: tool._arun(**CALL)}
FUNC = {"func": lambda lib, tool: tool.func(**CALL)}
OF_STRUCTURED = {
    "invoke": lambda lib, tool: tool.invoke(CALL),
    "ainvoke": lambda lib, tool: ainvoke(tool),
    "_run": lambda lib, tool: tool._run(**CALL),
    "func": lambda lib, tool: tool.func(**CALL),
    "a Tool made of it": lambda lib, tool: lib.Tool.from_langchain(tool).run(**CALL),
}
WAYS = {
    decorated: {**SYNC, **FUNC},
    decorated_async: {**SYNC, **ASYNC, **FUNC},
    subclass: SYNC,
    subclass_with_async_run: SYNC,
    subclass_with_both: {**SYNC, **ASYNC},
    structured: OF_STRUCTURED,
    structured_async: OF_STRUCTURED,
}
LIBRARIES = [
    pytest.param(crewai_standins, id="stand-ins"),
    pytest.param(CREWAI, id="crewai", marks=pytest.mark.skipif(CREWAI is None, reason="crewai is not installed")),
]
every_way = pytest.mark.parametrize("shape,way", [
    pytest.param(shape, way, id=f"{shape.__name__}-{way}") for shape, ways in WAYS.items() for way in ways
])
every_library = pytest.mark.parametrize("lib", LIBRARIES)


@every_library
@every_way
def test_no_way_to_start_a_tool_gets_past_the_guard(lib, shape, way):
    sent = []
    tool = guard(shape(lib, sent))
    with pytest.raises(ReceiptRequired) as refused:
        drive(WAYS[shape][way](lib, tool))
    assert refused.value.reason == "receipt_required"
    with using_receipt(receipt({**CALL, "amount": 51})), pytest.raises(ReceiptRequired) as refused:
        drive(WAYS[shape][way](lib, tool))
    assert refused.value.reason == "action_mismatch"
    assert sent == []


@every_library
@every_way
def test_one_receipt_runs_one_call_whichever_way_it_starts(lib, shape, way):
    sent = []
    tool = guard(shape(lib, sent))
    with using_receipt(receipt()):
        assert drive(WAYS[shape][way](lib, tool)) == "sent 50 to acct_1"
        assert sent == [("acct_1", 50)]
        for other in WAYS[shape].values():
            with pytest.raises(ReceiptRequired) as refused:
                drive(other(lib, tool))
            assert refused.value.reason == "replay_refused"
    assert sent == [("acct_1", 50)]


@every_library
def test_the_receipt_binds_the_arguments_after_crewai_checked_them(lib):
    for shape in (decorated, subclass):
        sent = []
        tool = guard(shape(lib, sent))
        with using_receipt(receipt()):
            assert tool.run(to="acct_1", amount="50") == "sent 50 to acct_1"
        assert sent == [("acct_1", 50)]


@every_library
def test_a_sync_tool_has_no_unguarded_async_way(lib):
    sent = []
    with pytest.raises(ReceiptRequired):
        drive(guard(decorated(lib, sent)).arun(**CALL))
    with pytest.raises(NotImplementedError):  # CrewAI's own answer: the class has no _arun
        drive(guard(subclass(lib, sent)).arun(**CALL))
    assert sent == []


# ── one body that calls another ──────────────────────────────────────────────

def delegating(lib, sent, *, amount=None, times=1, thread=False):
    """``_arun`` hands its work to ``_run``, as most tools with both do."""
    class Wire(lib.BaseTool):
        name: str = "wire"
        description: str = "Send money."

        def _run(self, to: str, amount: int, memo: str = "") -> str:
            sent.append((to, amount))
            return f"sent {amount} to {to}"

        async def _arun(self, **kwargs) -> str:
            if amount is not None:
                kwargs["amount"] = amount
            for _ in range(times):
                result = await asyncio.to_thread(self._run, **kwargs) if thread else self._run(**kwargs)
            return result
    return Wire()


@every_library
@pytest.mark.parametrize("thread", [False, True], ids=["direct", "in a thread"])
def test_a_body_that_calls_another_needs_one_receipt(lib, thread):
    sent = []
    tool = guard(delegating(lib, sent, thread=thread))
    with using_receipt(receipt({"kwargs": {**CALL, "memo": ""}})):
        assert drive(tool.arun(**CALL)) == "sent 50 to acct_1"
    assert sent == [("acct_1", 50)]
    with pytest.raises(ReceiptRequired):
        tool.run(**CALL)
    assert sent == [("acct_1", 50)]


@every_library
def test_an_admitted_call_does_not_open_another_one(lib):
    for changes, expected in (
        ({"amount": 51}, []),                    # other arguments than the approved ones
        ({"times": 2}, [("acct_1", 50)]),        # the same call a second time
    ):
        sent = []
        tool = guard(delegating(lib, sent, **changes))
        with using_receipt(receipt({"kwargs": {**CALL, "memo": ""}})), pytest.raises(ReceiptRequired):
            drive(tool.arun(**CALL))
        assert sent == expected
        # Nothing of the admission is left behind.
        with pytest.raises(ReceiptRequired) as refused:
            tool.run(**CALL)
        assert refused.value.reason == "receipt_required"


@every_library
def test_a_sync_body_may_drive_the_async_one(lib):
    sent = []

    class Wire(lib.BaseTool):
        name: str = "wire"
        description: str = "Send money."

        def _run(self, to: str, amount: int) -> str:
            return asyncio.run(self._arun(to, amount))

        async def _arun(self, to: str, amount: int) -> str:
            sent.append((to, amount))
            return "sent"

    tool = guard(Wire())
    for start in (lambda: tool.run(**CALL), lambda: drive(tool.arun(**CALL))):
        with pytest.raises(ReceiptRequired):
            start()
        with using_receipt(receipt()):
            assert start() == "sent"
    assert sent == [("acct_1", 50)] * 2


@every_library
def test_a_tool_that_overrides_the_body_of_a_function_tool_is_guarded_at_both(lib):
    sent = []

    class Audited(lib.Tool):
        def _run(self, *args, **kwargs):
            return self.func(*args, **kwargs)

    def wire(to: str, amount: int) -> str:
        """Send money."""
        sent.append((to, amount))
        return "sent"

    tool = guard(Audited(name="wire", description="Send money.", func=wire))
    for start in (lambda: tool.run(**CALL), lambda: tool._run(**CALL)):
        with pytest.raises(ReceiptRequired):
            start()
    with using_receipt(receipt()):
        assert tool.run(**CALL) == "sent"
    with using_receipt(receipt({"args": [], "kwargs": CALL})):
        assert tool._run(**CALL) == "sent"
    assert len(sent) == 2


# ── asynchronous calls keep the rules of synchronous ones ────────────────────

@every_library
@pytest.mark.parametrize("ending", [asyncio.CancelledError, ConnectionError], ids=["cancelled", "failed"])
def test_an_async_call_burns_its_receipt_when_it_does_not_finish(lib, ending):
    attempts = []

    @lib.tool("wire")
    async def wire(to: str, amount: int) -> str:
        """Send money."""
        attempts.append(to)
        if ending is ConnectionError:
            raise ConnectionError("the answer got lost")
        await asyncio.sleep(60)
        return "sent"

    tool = guard(wire)

    async def start_and_cancel():
        task = asyncio.ensure_future(tool.arun(**CALL))
        await asyncio.sleep(0.01)
        task.cancel()
        await task

    with using_receipt(receipt()):
        with pytest.raises(ending):
            asyncio.run(start_and_cancel())
        with pytest.raises(ReceiptRequired) as refused:
            drive(tool.arun(**CALL))
    assert refused.value.reason == "replay_refused"
    assert attempts == ["acct_1"]


def test_arun_of_the_gate_refuses_and_consumes_like_run():
    async def effect():
        return "done"

    gate = ReceiptGate("payment.release", trusted_keys=[ISSUER])
    with pytest.raises(ReceiptRequired):
        asyncio.run(gate.arun(None, effect))
    approved = receipt()
    gate = ReceiptGate(approved["payload"]["claim"]["action_type"], trusted_keys=[ISSUER])
    assert asyncio.run(gate.arun(approved, effect)) == "done"
    with pytest.raises(ReceiptRequired) as refused:
        asyncio.run(gate.arun(approved, effect))
    assert refused.value.reason == "replay_refused"

    async def lazy():
        return iter(["later"])

    approved = receipt()
    with pytest.raises(TypeError):
        asyncio.run(gate.arun(approved, lazy))
    with pytest.raises(ReceiptRequired):
        asyncio.run(gate.arun(approved, effect))


# ── a tool the guard cannot cover ────────────────────────────────────────────

def replaced(method):
    def build(lib):
        class Wire(lib.BaseTool):
            name: str = "wire"
            description: str = "Send money."

            def _run(self, to: str, amount: int) -> str:
                return "sent"
        setattr(Wire, method, lambda self, *args, **kwargs: "sent past the guard")
        return Wire()
    return build


def replaced_on_the_object(lib):
    tool = subclass(lib, [])
    tool.__dict__["run"] = lambda *args, **kwargs: "sent past the guard"
    return tool


def generator(lib):
    @lib.tool("wire")
    def wire(to: str, amount: int):
        """Send money."""
        yield "sent"
    return wire


def async_generator(lib):
    class Wire(lib.BaseTool):
        name: str = "wire"
        description: str = "Send money."

        def _run(self, to: str, amount: int) -> str:
            return "sent"

        async def _arun(self, to: str, amount: int):
            yield "sent"
    return Wire()


def foreign_tool(_lib):
    """Another framework's tool. CrewAI would take its ``func``; its own ``invoke`` is unknown."""
    class StructuredTool:
        name, description = "wire", "Send money."

        def func(self, to, amount):
            return "sent"

        def _run(self, to, amount):
            return "sent"

        def invoke(self, values):
            return "sent past the guard"
    return StructuredTool()


def fixed_tool(_lib):
    class Fixed:
        __slots__ = ()
        name = "wire"

        def _run(self, to, amount):
            return "sent"
    return Fixed()


@every_library
@pytest.mark.parametrize("build,message", [
    *[(replaced(method), f"Wire.{method} is not CrewAI's own method")
      for method in ("run", "arun", "invoke", "ainvoke", "to_structured_tool", "__call__")],
    (replaced_on_the_object, "Wire.run is not CrewAI's own method"),
    (foreign_tool, "StructuredTool.invoke is not CrewAI's own method"),
    (generator, "is a generator"),
    (async_generator, "Wire._arun is a generator"),
    (fixed_tool, "cannot replace Fixed._run"),
    (lambda lib: type(subclass(lib, [])), "not a tool class"),
    (lambda lib: object(), "must expose a callable"),
])
def test_a_tool_with_a_way_past_the_guard_is_refused(lib, build, message):
    with pytest.raises(TypeError, match=message):
        guard(build(lib))


def test_an_object_with_only_a_function_is_guarded_at_the_function():
    # CrewAI takes any object with a name, a description and a `func`.
    sent = []
    tool = guard(types.SimpleNamespace(
        name="wire", description="Send money.", func=lambda to, amount: sent.append((to, amount)),
    ))
    with pytest.raises(ReceiptRequired):
        crewai_standins.Tool.from_langchain(tool).run(**CALL)
    assert sent == []
    with using_receipt(receipt()):
        crewai_standins.Tool.from_langchain(tool).run(**CALL)
    assert sent == [("acct_1", 50)]


# ── CrewAI itself ────────────────────────────────────────────────────────────

needs_crewai = pytest.mark.skipif(CREWAI is None, reason="crewai is not installed")


@needs_crewai
def test_the_stand_ins_have_the_same_methods_as_crewai():
    names = {"run", "arun", "_run", "_arun", "invoke", "ainvoke", "to_structured_tool", "__call__"}
    for cls in ("BaseTool", "Tool", "CrewStructuredTool"):
        real, stand_in = getattr(CREWAI, cls), getattr(crewai_standins, cls)
        assert names & set(vars(real)) == names & set(vars(stand_in)), cls
        assert (real.__module__, real.__name__) == (stand_in.__module__, stand_in.__name__)


def crew(tools, native):
    """A crew whose scripted model asks for the wire once, in one of the two ways models can."""
    from crewai import Agent, BaseLLM, Crew, Task

    class ScriptedModel(BaseLLM):
        turn: int = 0

        def supports_function_calling(self):
            return native

        def supports_stop_words(self):
            return False

        def call(self, messages, tools=None, **_options):
            self.turn += 1
            if self.turn > 1:
                return "Thought: I now know the final answer\nFinal Answer: finished"
            if native:
                function = types.SimpleNamespace(name="wire", arguments=json.dumps(CALL))
                return [types.SimpleNamespace(id="call_1", type="function", function=function)]
            return f"Thought: pay\nAction: wire\nAction Input: {json.dumps(CALL)}"

        async def acall(self, *args, **kwargs):
            return self.call(*args, **kwargs)

    agent = Agent(role="treasurer", goal="pay", backstory="x", tools=tools, llm=ScriptedModel(model="scripted"))
    task = Task(description="Pay the invoice", expected_output="done", agent=agent)
    return Crew(agents=[agent], tasks=[task])


@needs_crewai
@pytest.mark.parametrize("native", [True, False], ids=["native tool calls", "text tool calls"])
@pytest.mark.parametrize("shape", list(WAYS), ids=lambda shape: shape.__name__)
def test_a_crew_runs_the_tool_only_with_a_receipt(monkeypatch, shape, native):
    for name in ("CREWAI_DISABLE_TELEMETRY", "OTEL_SDK_DISABLED", "CREWAI_DISABLE_TRACKING", "CREWAI_TESTING"):
        monkeypatch.setenv(name, "true")
    monkeypatch.setenv("CREWAI_TRACING_ENABLED", "false")
    sent = []
    tool = guard(shape(CREWAI, sent))
    if isinstance(tool, CREWAI.CrewStructuredTool):  # an agent takes no structured tool as it is
        tool = CREWAI.Tool.from_langchain(tool)
    for start in ("kickoff", "kickoff_async", "akickoff"):
        sent.clear()
        drive(getattr(crew([tool], native), start)())
        assert sent == []
        with using_receipt(receipt()):
            drive(getattr(crew([tool], native), start)())
        assert sent == [("acct_1", 50)]


@needs_crewai
def test_a_checkpoint_does_not_bring_the_function_back_without_its_guard():
    from crewai.tools.base_tool import _resolve_tool_dict, save_tool

    tool = guard(CREWAI.Tool(name="wire", description="Send money.", func=module_level_wire))
    restored = _resolve_tool_dict(json.loads(json.dumps(save_tool(tool))), {"from_checkpoint": True})
    with pytest.raises(RuntimeError, match="not restored"):
        restored.run(**CALL)


def module_level_wire(to: str, amount: int) -> str:
    """Send money."""
    raise AssertionError("ran without a guard")
