import unittest

from pbxsense_agent.live import home_live_events
from pbxsense_agent.relay import _secure_snapshot_projection


class AgentDeliveryTest(unittest.TestCase):
    def test_relay_keeps_pbx_failure_separate_from_transport(self):
        projected = _secure_snapshot_projection({"connection": {"kind": "reconnecting", "label": "Reconnecting"}})
        self.assertEqual(projected["connection"]["kind"], "reconnecting")
        self.assertEqual(projected["connection"]["transport"], "internetRelay")
        self.assertFalse(projected["connection"]["pbxReachable"])
        self.assertEqual(_secure_snapshot_projection({"connection": {"kind": "local"}})["connection"]["kind"], "internetRelay")

    def test_removal_with_other_changes_replaces_full_state(self):
        for collection, key in (("people", "extension"), ("trunks", "endpoint"), ("queues", "queue")):
            previous = {collection: [{key: "one"}, {key: "two"}], "signals": []}
            current = {collection: [{key: "one"}], "signals": [{"id": "new"}]}
            self.assertEqual(home_live_events(previous, current), [{"type": "home_snapshot", "data": current}])
