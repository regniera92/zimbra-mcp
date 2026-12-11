"""Tests for the threaded tool registrar."""

import inspect
import threading
from unittest.mock import MagicMock

import pytest

from mcp.server.fastmcp.utilities.func_metadata import func_metadata

from zimbra_mcp.toolshim import ThreadedToolRegistrar, run_in_thread


def sample_tool(query: str, limit: int = 50) -> dict:
    """Search emails."""
    return {"query": query, "limit": limit}


class TestRunInThread:
    def test_signature_is_preserved(self):
        wrapper = run_in_thread(sample_tool)
        original_meta = func_metadata(sample_tool)
        wrapped_meta = func_metadata(wrapper)
        assert list(wrapped_meta.arg_model.model_fields) == list(original_meta.arg_model.model_fields)
        assert wrapper.__name__ == "sample_tool"
        assert wrapper.__doc__ == "Search emails."

    def test_runs_in_a_worker_thread(self):
        main_thread = threading.get_ident()
        seen = {}

        def tool():
            seen["ident"] = threading.get_ident()
            return "done"

        wrapper = run_in_thread(tool)

        async def call():
            return await wrapper()

        import anyio

        result = anyio.run(call)
        assert result == "done"
        assert seen["ident"] != main_thread

    def test_exceptions_propagate(self):
        def tool():
            raise ValueError("boom")

        wrapper = run_in_thread(tool)

        async def call():
            with pytest.raises(ValueError, match="boom"):
                await wrapper()

        import anyio

        anyio.run(call)


class TestThreadedToolRegistrar:
    def test_tool_decorator_wraps_with_run_in_thread(self):
        mcp = MagicMock()
        captured = {}

        def fake_tool(*args, **kwargs):
            def decorator(fn):
                captured["fn"] = fn
                return fn

            return decorator

        mcp.tool.side_effect = fake_tool
        registrar = ThreadedToolRegistrar(mcp)

        @registrar.tool()
        def my_tool(x: str) -> str:
            return x

        mcp.tool.assert_called_once_with()
        registered = captured["fn"]
        assert inspect.iscoroutinefunction(registered)
        assert registered.__name__ == "my_tool"

    def test_other_attributes_pass_through(self):
        mcp = MagicMock()
        registrar = ThreadedToolRegistrar(mcp)
        assert registrar.custom_route is mcp.custom_route
