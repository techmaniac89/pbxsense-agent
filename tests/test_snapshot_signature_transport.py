from __future__ import annotations

import unittest
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

from pbxsense_agent import main as agent_main


class SnapshotSignatureTransportTest(unittest.TestCase):
    def test_pairing_qr_pins_the_agent_key_not_the_relay_response(self) -> None:
        request = SimpleNamespace(base_url="https://agent.example/")
        with patch.object(agent_main.push_relay, "activation", return_value={
            "id": "activation", "secret": "secret"
        }), patch.object(agent_main.push_relay, "signing_public_key", return_value="trusted-agent-key"):
            payload = agent_main._pairing_payload(request)
        query = parse_qs(urlparse(payload).query)
        self.assertEqual(query["agentSigningKey"], ["trusted-agent-key"])

if __name__ == "__main__":
    unittest.main()
