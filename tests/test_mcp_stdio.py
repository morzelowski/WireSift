"""Verify MCP scopes, protocol validation and passive tool results."""

import json
import sqlite3
import unittest
from unittest.mock import Mock

from wiresift.mcp_stdio import HistoryServer, PROTOCOL_VERSION, Request


class HistoryServerTest(unittest.TestCase):
    def setUp(self):
        self.reader = Mock()
        self.reader.search.return_value = {
            "rows": [{"id": 8, "method": "GET", "status": 200, "duration_ns": 1,
                      "request_bytes": 0, "response_bytes": 20}],
            "next_before_id": None,
        }
        self.approve = Mock(return_value=self.reader)
        self.dismiss_approval = Mock()
        self.server = HistoryServer(self.approve, self.dismiss_approval)
        self.addCleanup(self.server.close)

    def frame(self, method, params=None, *, version=PROTOCOL_VERSION):
        metadata = {"io.modelcontextprotocol/protocolVersion": version, "io.modelcontextprotocol/clientCapabilities": {}}
        message = {"id": 1, "jsonrpc": "2.0", "method": method, "params": {"_meta": metadata, **(params or {})}}
        return Request(message, 1)

    def request(self, method, params=None, *, version=PROTOCOL_VERSION, interrupted=lambda: False):
        return self.server.respond(self.frame(method, params, version=version), interrupted)

    def call(self, arguments):
        return self.request("tools/call", {"name": "search_http_history", "arguments": arguments})["result"]

    def test_discovery_and_invalid_calls_do_not_trigger_consent(self):
        self.assertEqual(self.request("server/discover")["result"]["supportedVersions"], [PROTOCOL_VERSION])
        (tool,) = self.request("tools/list")["result"]["tools"]
        self.assertEqual(tool["name"], "search_http_history")
        self.assertTrue(tool["annotations"]["readOnlyHint"])
        self.assertEqual(self.request("ping", {"_meta": {}})["error"]["code"], -32602)
        self.assertEqual(self.request("ping", version="2025-11-25")["error"], {
            "code": -32022, "message": "Unsupported protocol version",
            "data": {"supported": [PROTOCOL_VERSION], "requested": "2025-11-25"},
        })
        for invalid in ({"url": "secret"}, {"method": "unknown"}, {"status": False}, {"limit": 26},
                        {"before_id": 1 << 63}, {"scope": "a" * 24}):
            self.assertTrue(self.call(invalid)["isError"])
        self.approve.assert_not_called()
        self.reader.search.assert_not_called()

    def test_search_requires_local_approval_and_scope(self):
        first = self.call({"limit": 1})
        self.assertEqual(first["resultType"], "complete")
        content = first["structuredContent"]
        self.assertEqual(json.loads(first["content"][0]["text"]), content)
        scope = content["scope"]
        self.assertEqual(len(scope), 24)
        self.reader.search.assert_called_once_with(limit=1)
        self.assertTrue(self.call({})["isError"])
        self.assertTrue(self.call({"scope": "x" * 24})["isError"])
        self.assertEqual(self.call({"scope": scope, "status": 200})["structuredContent"], content)
        self.reader.search.assert_called_with(status=200)
        self.approve.assert_called_once()
        self.server.close()
        self.reader.close.assert_called_once()
        self.assertTrue(self.call({"scope": scope})["isError"])

    def test_denial_and_cancellation_stop_export(self):
        self.approve.return_value = None
        self.assertTrue(self.call({})["isError"])
        self.assertTrue(self.call({})["isError"])
        self.approve.assert_called_once()
        self.reader.search.assert_not_called()
        self.assertIsNone(self.request("tools/call", interrupted=lambda: True))

    def test_cancelled_consent_closes_reader_and_allows_new_request(self):
        cancelled = False
        cancelled_reader = Mock()

        def interrupt_approval(_name, _interrupted):
            nonlocal cancelled
            cancelled = True
            return cancelled_reader

        self.approve.side_effect = interrupt_approval
        self.assertIsNone(self.request("tools/call", {"name": "search_http_history"}, interrupted=lambda: cancelled))
        cancelled_reader.close.assert_called_once()
        cancelled_reader.search.assert_not_called()
        self.approve.side_effect = None
        self.assertIn("structuredContent", self.call({}))
        self.assertEqual(self.approve.call_count, 2)

    def test_search_rate_limit_bounds_reader_calls(self):
        scope = self.call({})["structuredContent"]["scope"]
        for _ in range(7):
            self.assertIn("structuredContent", self.call({"scope": scope}))
        self.assertTrue(self.call({"scope": scope})["isError"])
        self.assertEqual(self.reader.search.call_count, 8)

    def test_failed_first_read_drops_unusable_approval_and_retries(self):
        failed_reader = Mock()
        failed_reader.search.side_effect = sqlite3.OperationalError("synthetic read failure")
        self.approve.side_effect = [failed_reader, self.reader]
        failed = self.call({})
        self.assertTrue(failed["isError"])
        self.assertNotIn("structuredContent", failed)
        failed_reader.close.assert_called_once()
        self.dismiss_approval.assert_called_once()
        self.assertIn("structuredContent", self.call({}))
        self.assertEqual(self.approve.call_count, 2)

    def test_cancelled_first_reply_dismisses_approval_before_retry(self):
        discarded_reader = Mock()
        discarded_reader.search.return_value = self.reader.search.return_value
        self.approve.side_effect = [discarded_reader, self.reader]
        request = self.frame("tools/call", {"name": "search_http_history"})
        reply = self.server.respond(request, request.cancelled.is_set)
        discarded = reply["result"]["structuredContent"]["scope"]
        request.cancelled.set()
        self.assertTrue(self.call({"scope": discarded})["isError"])
        discarded_reader.close.assert_called_once()
        self.dismiss_approval.assert_called_once()
        self.assertIn("structuredContent", self.call({}))

    def test_cancellation_as_consent_returns_dismisses_approval(self):
        request = self.frame("tools/call", {"name": "search_http_history"})
        discarded_reader = Mock()

        def cancel_on_approval(*_):
            request.cancelled.set()
            return discarded_reader

        self.approve.side_effect = cancel_on_approval
        self.assertIsNone(self.server.respond(request, request.cancelled.is_set))
        discarded_reader.close.assert_called_once()
        self.dismiss_approval.assert_called_once()
        discarded_reader.search.assert_not_called()
        self.approve.side_effect = None
        self.assertIn("structuredContent", self.call({}))
