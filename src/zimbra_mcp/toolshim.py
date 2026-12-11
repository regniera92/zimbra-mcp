"""Run synchronous tool functions in a worker thread in multi-user mode.

FastMCP calls synchronous tools directly on the event loop; one slow Zimbra
call would then block every connected user and the OAuth endpoints. The
registrar below wraps each tool so its body runs in a thread while the tool
schema seen by clients stays unchanged (functools.wraps keeps the original
signature and annotations for schema generation).
"""

import functools
from typing import Any, Callable

import anyio


def run_in_thread(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Return an async wrapper running fn in a worker thread, keeping its signature."""

    @functools.wraps(fn)
    async def wrapper(**kwargs: Any) -> Any:
        return await anyio.to_thread.run_sync(functools.partial(fn, **kwargs))

    return wrapper


class ThreadedToolRegistrar:
    """MCP stand-in registering every tool through run_in_thread."""

    def __init__(self, mcp: Any):
        self._mcp = mcp

    def tool(self, *args: Any, **kwargs: Any) -> Callable[[Callable[..., Any]], Any]:
        def decorator(fn: Callable[..., Any]) -> Any:
            return self._mcp.tool(*args, **kwargs)(run_in_thread(fn))

        return decorator

    def __getattr__(self, name: str) -> Any:
        return getattr(self._mcp, name)
