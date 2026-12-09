import asyncio
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from pbxsense_agent.recordings import RecordingResponse


class RecordingResponseTest(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.workspace = Path(directory.name).resolve()
        root = self.workspace / "recordings"
        root.mkdir()
        recording = root / "call.wav"
        recording.write_bytes(b"0123456789")

        self.root = root
        self.recording = recording

    def request(self, byte_range=None):
        messages = []

        async def send(message):
            messages.append(message)

        async def receive():
            return {"type": "http.request"}

        scope = {"type": "http", "method": "GET", "headers": [],
                 "extensions": {"http.response.pathsend": {}}}
        if byte_range is not None:
            scope["headers"].append((b"range", byte_range.encode("ascii")))
        asyncio.run(RecordingResponse(self.root, self.recording)(scope, receive, send))
        body = b"".join(message["body"] for message in messages[1:])
        return messages[0]["status"], dict(messages[0]["headers"]), body

    def test_serves_full_file_and_byte_ranges(self):
        self.assertEqual(self.request()[2], b"0123456789")
        status, headers, body = self.request("bytes=2-5")
        self.assertEqual(status, 206)
        self.assertEqual(headers[b"content-range"], b"bytes 2-5/10")
        self.assertEqual(body, b"2345")
        status, headers, body = self.request("bytes=0-1,8-9")
        self.assertEqual(status, 206)
        self.assertTrue(headers[b"content-type"].startswith(b"multipart/byteranges;"))
        self.assertEqual(len(body), int(headers[b"content-length"]))
        self.assertEqual(self.request("bytes=99-100")[0], 416)

    def test_rejects_replaced_recording_symlink(self):
        other_file = self.workspace / "other.wav"
        other_file.write_bytes(b"outside")
        self.recording.unlink()
        try:
            self.recording.symlink_to(other_file)
        except OSError as exc:
            self.skipTest(f"Symlinks unavailable: {exc}")
        self.assertEqual(self.request()[0], 404)
