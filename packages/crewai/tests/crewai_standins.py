# SPDX-License-Identifier: Apache-2.0
"""Stand-ins for CrewAI's tool classes. CrewAI is not a dependency of this package.

They start a tool the way crewai 1.15.56 does: the same methods, calling the same
attributes in the same order. test_crewai_tool_entrances.py runs against CrewAI itself
as well when it is installed, which keeps these stand-ins honest.
"""
import asyncio
import inspect
import json


def _schema_of(function):
    """What CrewAI learns from a signature when it builds a tool."""
    return [p for p in inspect.signature(function).parameters.values()
            if p.name != "self" and p.kind not in (p.VAR_POSITIONAL, p.VAR_KEYWORD)]


def _validate(schema, values):
    """CrewAI checks the arguments against the schema, converts them and fills in defaults."""
    if not schema:
        return dict(values)
    checked = {}
    for parameter in schema:
        if parameter.name in values:
            value = values[parameter.name]
            checked[parameter.name] = int(value) if parameter.annotation is int else value
        elif parameter.default is not parameter.empty:
            checked[parameter.name] = parameter.default
        else:
            raise ValueError(f"arguments validation failed: {parameter.name} is missing")
    return checked


class _Model:
    """Like a pydantic model, it takes only declared fields and names with an underscore."""

    fields = ("name", "description")

    def __init__(self, **values):
        for name in values:
            if name not in self.fields:
                raise ValueError(f"unknown field {name}")
        self.__dict__.update(values)

    def __setattr__(self, name, value):
        if not name.startswith("_") and name not in self.fields:
            raise ValueError(f'"{type(self).__name__}" object has no field "{name}"')
        self.__dict__[name] = value


class BaseTool(_Model):
    def __init__(self, **values):
        super().__init__(**values)
        self._schema = _schema_of(type(self)._run)

    def run(self, *args, **kwargs):
        if not args:
            kwargs = _validate(self._schema, kwargs)
        result = self._run(*args, **kwargs)
        if asyncio.iscoroutine(result):
            result = asyncio.run(result)
        return result

    async def arun(self, *args, **kwargs):
        if not args:
            kwargs = _validate(self._schema, kwargs)
        return await self._arun(*args, **kwargs)

    async def _arun(self, *args, **kwargs):
        raise NotImplementedError("Override _arun for async support")

    def _run(self, *args, **kwargs):
        raise NotImplementedError("abstract")

    def to_structured_tool(self):
        structured = CrewStructuredTool(name=self.name, description=self.description, func=self._run)
        structured._schema = self._schema
        structured._original_tool = self
        return structured


class Tool(BaseTool):
    fields = ("name", "description", "func")

    def __init__(self, **values):
        super().__init__(**values)
        self._schema = _schema_of(self.func)

    def run(self, *args, **kwargs):
        if not args:
            kwargs = _validate(self._schema, kwargs)
        result = self.func(*args, **kwargs)
        if asyncio.iscoroutine(result):
            result = asyncio.run(result)
        return result

    def _run(self, *args, **kwargs):
        return self.func(*args, **kwargs)

    async def arun(self, *args, **kwargs):
        if not args:
            kwargs = _validate(self._schema, kwargs)
        return await self._arun(*args, **kwargs)

    async def _arun(self, *args, **kwargs):
        result = self.func(*args, **kwargs)
        if asyncio.iscoroutine(result) or asyncio.isfuture(result):
            return await result
        raise NotImplementedError("does not have an async function")

    @classmethod
    def from_langchain(cls, tool):
        return cls(name=tool.name, description=tool.description, func=tool.func)


class CrewStructuredTool(_Model):
    fields = ("name", "description", "func")
    _original_tool = None

    def __init__(self, **values):
        super().__init__(**values)
        self._schema = _schema_of(self.func)

    @classmethod
    def from_function(cls, func, name=None):
        return cls(name=name or func.__name__, description=func.__doc__, func=func)

    def _parse_args(self, raw_args):
        return _validate(self._schema, json.loads(raw_args) if isinstance(raw_args, str) else raw_args)

    async def ainvoke(self, input, config=None, **kwargs):
        parsed_args = self._parse_args(input)
        if inspect.iscoroutinefunction(self.func):
            return await self.func(**parsed_args, **kwargs)
        return await asyncio.to_thread(self.func, **parsed_args, **kwargs)

    def _run(self, *args, **kwargs):
        return self.invoke({**dict(zip((p.name for p in self._schema), args)), **kwargs})

    def invoke(self, input, config=None, **kwargs):
        parsed_args = self._parse_args(input)
        if inspect.iscoroutinefunction(self.func):
            return asyncio.run(self.func(**parsed_args, **kwargs))
        result = self.func(**parsed_args, **kwargs)
        if asyncio.iscoroutine(result):
            return asyncio.run(result)
        return result


def tool(name):
    return lambda function: Tool(name=name, description=function.__doc__, func=function)


# The guard recognizes CrewAI's own methods by the class that defines them.
BaseTool.__module__ = Tool.__module__ = "crewai.tools.base_tool"
CrewStructuredTool.__module__ = "crewai.tools.structured_tool"
