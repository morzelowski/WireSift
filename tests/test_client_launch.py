"""Verify child-only HTTP routing, executable selection, and browser profile ownership."""

from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from threading import Thread
from unittest import TestCase
from unittest.mock import patch
import json
import os
import queue
import subprocess
import sys
import tempfile

from tests.http_fixture import NumericHTTPServer
from wiresift.client_launch import launch_chromium, launch_client
from wiresift.proxy import Proxy


RESPONSE = b"synthetic child HTTP response"
CHILD = """
import json, os, sys
from pathlib import Path
from urllib.request import urlopen

origin, literal_argument, output = sys.argv[1:]
with urlopen(origin + '/app-launch-test', timeout=5) as response:
    data = {
        'status': response.status,
        'body': response.read().decode('ascii'),
        'argument': literal_argument,
        'proxy': os.environ.get('http_proxy'),
        'proxy_upper': os.environ.get('HTTP_PROXY'),
        'obsolete': sorted(key for key in os.environ if key.casefold() in {'https_proxy', 'all_proxy', 'no_proxy'}),
    }
Path(output).write_text(json.dumps(data), encoding='utf-8')
"""


class LocalOrigin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if self.path != "/app-launch-test":
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(RESPONSE)))
        self.end_headers()
        self.wfile.write(RESPONSE)

    def log_message(self, *_):
        pass


@contextmanager
def serve_origin():
    with NumericHTTPServer(("127.0.0.1", 0), LocalOrigin) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()


class ClientLaunchTests(TestCase):
    def test_selected_child_uses_actual_proxy_without_mutating_parent_environment(self):
        bypassed_parent = {
            "HTTP_PROXY": "http://127.0.0.1:1",
            "NO_PROXY": "127.0.0.1,localhost",
            "HTTPS_PROXY": "http://127.0.0.1:2",
            "ALL_PROXY": "socks5://127.0.0.1:3",
        }
        literal_arg = 'space & | > " quoted ; literal'
        with (
            patch.dict(os.environ, bypassed_parent),
            tempfile.TemporaryDirectory(prefix="wiresift-client-test-") as temporary,
            serve_origin() as origin,
        ):
            parent = dict(os.environ)
            records = queue.Queue()
            proxy = Proxy(origin, records.put_nowait)
            port = proxy.start()
            try:
                output = Path(temporary) / "child result.json"
                child = launch_client(Path(sys.executable), ["-c", CHILD, origin, literal_arg, str(output)], port)
                with child:
                    try:
                        self.assertEqual(child.wait(timeout=10), 0)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        raise
                self.assertEqual(dict(os.environ), parent)
                child_result = json.loads(output.read_text(encoding="utf-8"))
                address = f"http://127.0.0.1:{port}"
                self.assertEqual(child_result, dict(
                    status=200, body=RESPONSE.decode("ascii"), argument=literal_arg,
                    proxy=address, proxy_upper=address, obsolete=[],
                ))
                exchange = records.get(timeout=5)
                self.assertEqual(exchange.url, f"{origin}/app-launch-test")
                self.assertEqual(exchange.response_preview, RESPONSE)
            finally:
                proxy.stop()

    def test_rejects_bad_executable_port_and_argument_list_before_spawn(self):
        cases = (
            (Path("relative"), [], 8080),
            (Path(sys.executable).parent / "__wiresift_missing_program__", [], 8080),
            (Path(sys.executable), [""], 0),
            (Path(sys.executable), [""], 65536),
            (Path(sys.executable), "not an argument list", 8080),
            (Path(sys.executable), ["embedded\0null"], 8080),
        )
        with patch("wiresift.client_launch.subprocess.Popen") as spawn:
            for executable, arguments, port in cases:
                with self.subTest(executable=executable, arguments=arguments, port=port):
                    with self.assertRaises(ValueError):
                        launch_client(executable, arguments, port)
            spawn.assert_not_called()

    def test_chromium_has_own_profile_and_removes_it_only_when_process_exits(self):
        with patch("wiresift.client_launch.subprocess.Popen") as spawn:
            browser_process = spawn.return_value
            browser_process.poll.return_value = None
            browser = launch_chromium(Path(sys.executable), "http://127.0.0.1:8000", 43210)
            try:
                self.assertEqual(
                    spawn.call_args.args[0],
                    [str(Path(sys.executable)), f"--user-data-dir={browser.profile}",
                     "--proxy-server=http=127.0.0.1:43210", "--proxy-bypass-list=<-loopback>",
                     "--no-first-run", "--no-default-browser-check", "--disable-background-networking",
                     "--new-window", "http://127.0.0.1:8000/"],
                )
                self.assertIs(spawn.call_args.kwargs["shell"], False)
                self.assertEqual(spawn.call_args.kwargs["cwd"], str(browser.profile))
                self.assertEqual(spawn.call_args.kwargs["env"]["HTTP_PROXY"], "http://127.0.0.1:43210")
                self.assertTrue(browser.profile.is_dir())
                self.assertFalse(browser.clean_up())
                self.assertTrue(browser.profile.is_dir())
            finally:
                browser_process.poll.return_value = 0
                with patch("wiresift.client_launch.monotonic", side_effect=[0, 3]):
                    self.assertFalse(browser.clean_up())
                    self.assertFalse(browser.profile.exists())
                    self.assertTrue(browser.clean_up())
            self.assertFalse(browser.profile.exists())
            browser_process.terminate.assert_not_called()
            browser_process.kill.assert_not_called()

    def test_browser_rejects_non_loopback_and_https_origins(self):
        with patch("wiresift.client_launch.subprocess.Popen") as spawn:
            for origin in ("http://10.1.2.3:8000", "https://localhost:8000", "http://localhost:8000/a"):
                with self.subTest(origin=origin):
                    with self.assertRaises(ValueError):
                        launch_chromium(Path(sys.executable), origin, 43210)
            spawn.assert_not_called()

    def test_browser_without_fixed_route_starts_at_a_blank_page(self):
        with patch("wiresift.client_launch.subprocess.Popen") as spawn:
            spawn.return_value.poll.return_value = 0
            browser = launch_chromium(Path(sys.executable), None, 43210)
            self.addCleanup(browser.clean_up)
            self.assertEqual(spawn.call_args.args[0][-2:], ["--new-window", "about:blank"])
            self.assertEqual(spawn.call_args.kwargs["env"]["HTTP_PROXY"], "http://127.0.0.1:43210")

    def test_selected_listen_ip_is_used_by_both_launchers(self):
        with patch("wiresift.client_launch.subprocess.Popen") as spawn:
            launch_client(Path(sys.executable), [], 8080, bind_host="::1")
            self.assertEqual(spawn.call_args.kwargs["env"]["http_proxy"], "http://[::1]:8080")
            spawn.return_value.poll.return_value = 0
            browser = launch_chromium(Path(sys.executable), "http://localhost:8000", 8080, bind_host="::1")
            self.addCleanup(browser.clean_up)
            self.assertIn("--proxy-server=http=[::1]:8080", spawn.call_args.args[0])
            self.assertEqual(spawn.call_args.kwargs["env"]["http_proxy"], "http://[::1]:8080")

    def test_browser_cleanup_continues_when_a_helper_removes_a_nested_file(self):
        with patch("wiresift.client_launch.subprocess.Popen") as spawn:
            spawn.return_value.poll.return_value = 0
            browser = launch_chromium(Path(sys.executable), "http://localhost:8000", 43210)
            self.addCleanup(browser.clean_up)
            (browser.profile / "already-gone").write_text("synthetic browser fixture")
            original_unlink = os.unlink

            def remove_nested_file(path, *args, **kwargs):
                original_unlink(path, *args, **kwargs)
                if Path(path).name == "already-gone":
                    raise FileNotFoundError("nested fixture")

            with patch("os.unlink", side_effect=remove_nested_file):
                self.assertFalse(browser.clean_up())
            self.assertFalse(browser.profile.exists())

    def test_browser_cleanup_restarts_when_a_helper_recreates_the_profile(self):
        with (
            patch("wiresift.client_launch.subprocess.Popen") as spawn,
            patch("wiresift.client_launch.monotonic", side_effect=[0, 1, 2, 4]),
        ):
            spawn.return_value.poll.return_value = 0
            browser = launch_chromium(Path(sys.executable), "http://localhost:8000", 43210)
            self.assertFalse(browser.clean_up())
            self.assertFalse(browser.profile.exists())
            browser.profile.mkdir()
            (browser.profile / "late-write").write_text("synthetic browser fixture")
            self.assertFalse(browser.clean_up())
            self.assertFalse(browser.profile.exists())
            self.assertFalse(browser.clean_up())
            self.assertTrue(browser.clean_up())

    def test_browser_removes_its_profile_on_spawn_failure(self):
        with tempfile.TemporaryDirectory(prefix="wiresift-browser-test-") as temporary:
            profile = Path(temporary) / "nominal browser profile"
            profile.mkdir()
            with (
                patch("wiresift.client_launch.tempfile.mkdtemp", return_value=str(profile)),
                patch("wiresift.client_launch.subprocess.Popen", side_effect=OSError("synthetic spawn error")),
            ):
                with self.assertRaisesRegex(OSError, "synthetic spawn error"):
                    launch_chromium(Path(sys.executable), "http://localhost:8000", 43210)
            self.assertFalse(profile.exists())
