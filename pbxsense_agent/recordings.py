from __future__ import annotations

from pathlib import Path
from contextlib import ExitStack
import os
import re
import stat
import threading
import time
from secrets import token_hex

import anyio
from starlette.datastructures import MutableHeaders
from starlette.responses import FileResponse, PlainTextResponse


_AUDIO_SUFFIXES = {".wav", ".mp3", ".ogg", ".gsm", ".ulaw", ".alaw", ".flac"}
_INDEX_TTL_SECONDS = 15
_MAX_INDEXED_FILES = 50_000
_index_lock = threading.Lock()
_index_cache: dict[str, tuple[float, tuple[Path, ...]]] = {}


def _recording_index(directory: Path) -> tuple[Path, ...]:
    key = str(directory.resolve())
    now = time.monotonic()
    with _index_lock:
        cached = _index_cache.get(key)
        if cached and now - cached[0] < _INDEX_TTL_SECONDS:
            return cached[1]
    found: list[Path] = []
    for current, directories, files in os.walk(directory, followlinks=False):
        directories[:] = [
            name for name in directories if not (Path(current) / name).is_symlink()
        ]
        for name in files:
            candidate = Path(current) / name
            if candidate.suffix.lower() not in _AUDIO_SUFFIXES or candidate.is_symlink():
                continue
            found.append(candidate)
            if len(found) >= _MAX_INDEXED_FILES:
                break
        if len(found) >= _MAX_INDEXED_FILES:
            break
    result = tuple(found)
    with _index_lock:
        _index_cache[key] = (now, result)
        if len(_index_cache) > 8:
            oldest = min(_index_cache, key=lambda item: _index_cache[item][0])
            _index_cache.pop(oldest, None)
    return result


def find_recording(root: str, recording_id: str) -> Path | None:
    """Find an audio file under a configured recording root without exposing paths."""
    if not root or not recording_id:
        return None
    try:
        directory = Path(root)
        if not directory.is_dir():
            return None
        requested_name = Path(recording_id).name.lower()
        requested_stem = Path(requested_name).stem
        exact: list[Path] = []
        bounded: list[Path] = []
        boundary_pattern = re.compile(
            rf"(?<![a-z0-9]){re.escape(requested_stem)}(?![a-z0-9])",
            re.IGNORECASE,
        )
        for candidate in _recording_index(directory):
            candidate_name = candidate.name.lower()
            if candidate_name == requested_name or candidate.stem.lower() == requested_stem:
                exact.append(candidate)
            elif requested_stem and boundary_pattern.search(candidate.stem):
                bounded.append(candidate)
        matches = exact or bounded
        # Ambiguous identifiers must not play an unrelated call recording.
        return matches[0] if len(matches) == 1 else None
    except OSError:
        return None
    return None


def _open_recording(root: Path, path: Path):
    """Open and verify the file once, then serve only from that handle."""
    relative = path.relative_to(root)
    if not relative.parts or ".." in relative.parts:
        raise OSError("Invalid recording path")
    if os.name == "nt":
        expected = root / relative
        stream = expected.open("rb")
        try:
            _check_windows_recording(stream, expected)
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise OSError("Recording is not a regular file")
            return stream
        except BaseException:
            stream.close()
            raise

    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    with ExitStack() as stack:
        directory = os.open(root, directory_flags)
        stack.callback(os.close, directory)
        for part in relative.parts[:-1]:
            directory = os.open(part, directory_flags, dir_fd=directory)
            stack.callback(os.close, directory)
        fd = os.open(
            relative.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory
        )
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError("Recording is not a regular file")
            return os.fdopen(fd, "rb")
        except BaseException:
            os.close(fd)
            raise


def _check_windows_recording(stream, expected: Path) -> None:
    import ctypes
    from ctypes import wintypes
    import msvcrt

    final_path = ctypes.WinDLL("kernel32", use_last_error=True).GetFinalPathNameByHandleW
    final_path.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
    final_path.restype = wintypes.DWORD
    buffer = ctypes.create_unicode_buffer(32768)
    length = final_path(msvcrt.get_osfhandle(stream.fileno()), buffer, len(buffer), 0)
    if not 0 < length < len(buffer):
        raise OSError("Recording path could not be verified")
    prefix = "\\\\?\\"
    name = buffer.value
    if name.startswith(prefix + "UNC\\"):
        name = "\\\\" + name[len(prefix + "UNC\\"):]
    elif name.startswith(prefix):
        name = name[len(prefix):]
    if Path(name) != expected:
        raise OSError("Recording path changed")


class RecordingResponse(FileResponse):
    """Preserve FileResponse range handling while serving a verified handle."""

    def __init__(self, root: Path, path: Path) -> None:
        super().__init__(path, filename=path.name)
        self.root = root

    async def __call__(self, scope, receive, send) -> None:
        try:
            stream = await anyio.to_thread.run_sync(_open_recording, self.root, self.path)
        except (OSError, ValueError):
            await PlainTextResponse("Recording unavailable", status_code=404)(scope, receive, send)
            return
        with stream:
            self.stream = anyio.wrap_file(stream)
            self.stat_result = os.fstat(stream.fileno())
            self.set_stat_headers(self.stat_result)
            await super().__call__(scope, receive, send)

    async def _send_bytes(self, send, start: int, end: int) -> None:
        await self.stream.seek(start)
        while start < end:
            chunk = await self.stream.read(min(self.chunk_size, end - start))
            if not chunk:
                break
            start += len(chunk)
            await send({"type": "http.response.body", "body": chunk, "more_body": True})

    async def _handle_simple(self, send, send_header_only, send_pathsend) -> None:
        await send({"type": "http.response.start", "status": self.status_code, "headers": self.raw_headers})
        if not send_header_only:
            await self._send_bytes(send, 0, self.stat_result.st_size)
        await send({"type": "http.response.body", "body": b""})

    async def _handle_single_range(self, send, start, end, file_size, send_header_only) -> None:
        headers = MutableHeaders(raw=list(self.raw_headers))
        headers["content-range"] = f"bytes {start}-{end - 1}/{file_size}"
        headers["content-length"] = str(end - start)
        await send({"type": "http.response.start", "status": 206, "headers": headers.raw})
        if not send_header_only:
            await self._send_bytes(send, start, end)
        await send({"type": "http.response.body", "body": b""})

    async def _handle_multiple_ranges(self, send, ranges, file_size, send_header_only) -> None:
        boundary = token_hex(13)
        length, part_header = self.generate_multipart(
            ranges, boundary, file_size, self.headers["content-type"]
        )
        headers = MutableHeaders(raw=list(self.raw_headers))
        headers["content-type"] = f"multipart/byteranges; boundary={boundary}"
        headers["content-length"] = str(length)
        await send({"type": "http.response.start", "status": 206, "headers": headers.raw})
        if not send_header_only:
            for start, end in ranges:
                await send({"type": "http.response.body", "body": part_header(start, end), "more_body": True})
                await self._send_bytes(send, start, end)
                await send({"type": "http.response.body", "body": b"\r\n", "more_body": True})
            await send({"type": "http.response.body", "body": f"--{boundary}--".encode("ascii")})
        else:
            await send({"type": "http.response.body", "body": b""})
