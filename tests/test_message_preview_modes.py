"""Check that offline message formatting preserves the recorded evidence."""

import unittest

from wiresift.message_inspector import inline_http_message_text
from wiresift.model import HttpMessagePreview


def view(body: bytes, mode: str, *, recorded_size: int | None = None) -> str:
    message = HttpMessagePreview(
        (("X-Fixture", "first"), ("X-Fixture", "second")), body,
        len(body) if recorded_size is None else recorded_size,
    )
    return inline_http_message_text("HTTP 200", message, mode, lambda key: key)


class MessagePreviewModesTest(unittest.TestCase):
    def test_pretty_changes_whitespace_without_losing_tokens(self):
        original = br'{"value":1e+2,"value":-0,"nested":["a  b",{"escaped":"\u0041"},{}]}'
        pretty = view(original, "pretty")
        self.assertIn("X-Fixture: first\nX-Fixture: second", pretty)
        self.assertIn('  "value": 1e+2,\n  "value": -0,', pretty)
        self.assertIn('    "a  b",\n    {\n      "escaped": "\\u0041"\n    },\n    {}', pretty)
        self.assertEqual(view(original, "raw").partition("\n\n")[2], original.decode())

    def test_pretty_falls_back_to_recorded_text_when_unsafe_to_format(self):
        fixtures = (
            (b'{"value":3}', 24), (b'{"value":NaN}', None), (b'{"value":', None),
            (b'[' * 41 + b'0' + b']' * 41, None), (b'[' * 40 + b'0,' * 1_000 + b'0' + b']' * 40, None),
            (b'\xff\x00', None),
        )
        for body, size in fixtures:
            with self.subTest(length=len(body), recorded_size=size):
                self.assertEqual(view(body, "pretty", recorded_size=size), view(body, "raw", recorded_size=size))

    def test_hex_lists_body_octets_with_offsets_and_literal_ascii(self):
        body = b"A\x00\xffz" * 5
        preview = view(body, "hex")
        _, _, captured = preview.partition("\n\n")
        label, first, second = captured.splitlines()
        self.assertEqual(label, "msg_hex_body")
        self.assertEqual(first, f"000000  {body[:16].hex(' '):<47}  A..zA..zA..zA..z")
        self.assertEqual(second, f"000010  {body[16:].hex(' '):<47}  A..z")


if __name__ == "__main__":
    unittest.main()
