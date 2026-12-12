import ast
import asyncio
import threading
import inspect
import time
import unittest
from pathlib import Path
from dataclasses import replace
from unittest.mock import patch

from pbxsense_agent import main
from pbxsense_agent.ami import AmiClient, AmiError
from pbxsense_agent.freeswitch import FreeSwitchClient, FreeSwitchError
from pbxsense_agent.connectors import MockConnector
from pbxsense_agent.settings import AgentSettings
from pbxsense_agent.snapshot_runtime import SnapshotRuntime
from starlette.requests import Request


class DripSocket:
    def __init__(self, clock, packet=b"x"):
        self.clock, self.packet = clock, packet
        self.reads = 0

    def settimeout(self, seconds):
        self.timeout = seconds

    def recv(self, size, flags=0):
        self.clock[0] += 0.4
        self.reads += 1
        return self.packet[:size]

    def sendall(self, data):
        pass


class ConcurrencyDeadlineTest(unittest.TestCase):
    def test_ami_trickled_frame_has_absolute_deadline(self):
        clock = [0.0]
        sock = DripSocket(clock)
        client = AmiClient(replace(AgentSettings.from_env(), timeout_seconds=1))
        with patch("pbxsense_agent.socket_deadline.time.monotonic", side_effect=lambda: clock[0]):
            with self.assertRaises(AmiError):
                client._read_packet(sock, phase="test")
        self.assertLessEqual(sock.reads, 4)

    def test_esl_trickled_header_has_absolute_deadline(self):
        clock = [0.0]
        sock = DripSocket(clock)
        client = FreeSwitchClient(replace(AgentSettings.from_env(), timeout_seconds=1))
        with patch("pbxsense_agent.socket_deadline.time.monotonic", side_effect=lambda: clock[0]):
            with self.assertRaises(FreeSwitchError):
                client._read_reply(sock, phase="test")
        self.assertLessEqual(sock.reads, 4)

    def test_ami_many_complete_packets_cannot_extend_action(self):
        clock = [0.0]
        sock = DripSocket(clock, b"Event: Item\r\n\r\n")
        client = AmiClient(replace(AgentSettings.from_env(), timeout_seconds=1))
        with patch("pbxsense_agent.socket_deadline.time.monotonic", side_effect=lambda: clock[0]):
            with self.assertRaises(AmiError):
                client._collect_action_events(sock, action="test", complete_event="Never")
        self.assertLessEqual(sock.reads, 4)

    def test_cached_home_is_available_during_collection(self):
        entered, release = threading.Event(), threading.Event()
        worker = None
        clock = [0.0]
        runtime = SnapshotRuntime(
            collect=lambda: main._collect_home_state(),
            build_payload=lambda state, hours: main._home_payload_from_state(state, moment_hours=hours),
            stale_after=10, stall_after=60, clock=lambda: clock[0],
        )
        try:
            with patch.object(main, "connector", MockConnector()), patch.object(main, "_snapshot_runtime", runtime):
                state = main._refresh_home_state()
                cached = main._home_payload()
                def collect():
                    entered.set()
                    release.wait(2)
                    return state
                with patch.object(main, "_collect_home_state", side_effect=collect):
                    worker = threading.Thread(target=main._refresh_home_state)
                    worker.start()
                    self.assertTrue(entered.wait(1))
                    self.assertIs(main._home_payload(), cached)
                    # A second reader can inspect freshness without PBX I/O.
                    clock[0] = 100
                    stale = main._home_payload()
                    self.assertTrue(stale["snapshotStale"])
                    self.assertEqual(stale["connection"]["kind"], "reconnecting")
                    self.assertFalse(cached["snapshotStale"])
                    self.assertTrue(main._runtime_diagnostics()["snapshot"]["collectionInProgress"])
                    release.set()
                    worker.join(2)
        finally:
            release.set()
            if worker:
                worker.join(2)
