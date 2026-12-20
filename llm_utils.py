"""Shared LLM utilities with busy polling and abort support."""

import os
import time
import asyncio
import logging


LLM_BUSY_PATH = "/tmp/aur-audit/llm-busy"
LLM_BUSY_THRESHOLD_SECONDS = 60


async def llm_busy_poller(llm_busy_path: str, abort_event: asyncio.Event, busy_threshold: int = LLM_BUSY_THRESHOLD_SECONDS):
    """Background task that polls llm_busy_path. Sets abort_event if file exists and is < threshold seconds old."""
    while not abort_event.is_set():
        try:
            if os.path.exists(llm_busy_path) and time.time() - os.path.getmtime(llm_busy_path) < busy_threshold:
                logging.info("LLM busy signal detected, aborting...")
                abort_event.set()
                return
        except OSError:
            pass
        await asyncio.sleep(1)


async def wait_for_llm_available(llm_busy_path: str = LLM_BUSY_PATH, busy_threshold: int = LLM_BUSY_THRESHOLD_SECONDS):
    """Wait until LLM is not busy (file missing or older than threshold seconds)."""
    while True:
        try:
            if os.path.exists(llm_busy_path) and time.time() - os.path.getmtime(llm_busy_path) < busy_threshold:
                await asyncio.sleep(5)
                continue
            return
        except OSError:
            return


async def llm_stream_with_abort(stream, poller_task, abort_event, tool_calls=None):
    """Reads stream with abort support. Returns (chunks, aborted). If tool_calls (a list) is given, streamed tool calls are accumulated into it."""
    chunks = []
    calls = {}
    try:
        async for chunk in stream:
            if abort_event.is_set():
                await stream.close()
                return chunks, True
            if not chunk.choices:
                continue
            delta = chunk.choices[0].delta
            if delta.content:
                chunks.append(delta.content)
            if tool_calls is not None:
                for tc in delta.tool_calls or []:
                    c = calls.setdefault(tc.index, {"id": "", "name": "", "arguments": ""})
                    c["id"] = tc.id or c["id"]
                    if tc.function:
                        c["name"] += tc.function.name or ""
                        c["arguments"] += tc.function.arguments or ""
    finally:
        poller_task.cancel()
        try:
            await poller_task
        except asyncio.CancelledError:
            pass
    if tool_calls is not None:
        tool_calls.extend(calls[i] for i in sorted(calls))
    return chunks, False


async def llm_request_with_retry(create_fn, log_prefix: str, llm_busy_path: str = LLM_BUSY_PATH, tool_calls=None):
    """Wraps LLM request with retry-on-abort logic. Returns chunks or None."""
    while True:
        await wait_for_llm_available(llm_busy_path)
        abort_event = asyncio.Event()
        poller_task = asyncio.create_task(llm_busy_poller(llm_busy_path, abort_event))
        try:
            stream = await create_fn()
            chunks, aborted = await llm_stream_with_abort(stream, poller_task, abort_event, tool_calls)
            if aborted:
                logging.info(f"{log_prefix}: aborted, retrying after LLM becomes free...")
                continue
            return chunks
        except Exception as e:
            logging.error(f"{log_prefix} error: {e}")
            return None
