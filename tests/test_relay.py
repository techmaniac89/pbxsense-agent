from __future__ import annotations

import base64
import hashlib
import http.client
import json
import tempfile
import time
import threading
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from pbxsense_agent.relay import (
    AgentRelay,
    RelayRequestError,
    _encrypt_snapshot_for_device,
    _secure_snapshot_projection,
)
from pbxsense_agent.relay_state_store import RelayStateStore


class RelayStateStoreTest(unittest.TestCase):
    def test_load_preserves_existing_unreadable_or_invalid_state(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "identity.json"
            store = RelayStateStore(str(path), storage_secret="state-key")
            self.assertEqual(store.load(), {"outbox": [], "delivered": {}})
            path.write_text("{", encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "invalid JSON"):
                store.load()
            self.assertEqual(path.read_text(encoding="utf-8"), "{")
            with patch.object(Path, "read_text", side_effect=PermissionError):
                with self.assertRaisesRegex(RuntimeError, "could not be read"):
                    store.load()


def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode().rstrip("=")


def _unb64(value: object) -> bytes:
    text = str(value)
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class _RecordingRelay(AgentRelay):
    def __init__(self, path: str) -> None:
        super().__init__(
            url="https://relay.example",
            identity_path=path,
            display_name="Test PBX",
            storage_secret="test-storage-secret",
        )
        self._state["agent_id"] = "agent_test"
        self.requests: list[tuple[str, dict, bool]] = []

    def _request(self, path: str, payload: dict, *, signed: bool) -> dict:
        self.requests.append((path, payload, signed))
        if path.endswith("/devices/list"):
            registrations = [
                request_payload
                for request_path, request_payload, _ in self.requests
                if request_path.endswith("/devices")
            ]
            return {
                "devices": [
                    {
                        "id": registration.get("relayDeviceId") or hashlib.sha256(
                            str(registration["fcmToken"]).encode("utf-8")
                        ).hexdigest()[:12]
                    }
                    for registration in registrations
                ]
            }
        return {"status": "accepted"}


def _offline_phone(extension: str) -> dict[str, object]:
    return {
        "id": f"sig_endpoint_{extension}_unavailable",
        "kind": "endpoint_unavailable",
        "state": "active",
        "category": "health",
        "importance": "attention",
        "title": f"Phone {extension} looks unavailable",
        "body": f"Extension {extension} is currently unreachable.",
    }


class _ActivationRelay(AgentRelay):
    def __init__(self, path: str, enrollment_ticket: str = "") -> None:
        super().__init__(
            url="https://relay.example",
            identity_path=path,
            display_name="Test PBX",
            enrollment_ticket=enrollment_ticket,
            storage_secret="test-storage-secret",
        )
        self.requests: list[tuple[str, dict, bool]] = []

    def _request(self, path: str, payload: dict, *, signed: bool) -> dict:
        self.requests.append((path, payload, signed))
        return {
            "activationId": "activation_new",
            "activationSecret": "secret_new",
            "expiresAt": "2030-01-01T00:10:00+00:00",
        }


class _ClaimedActivationRelay(_ActivationRelay):
    def _request(self, path: str, payload: dict, *, signed: bool) -> dict:
        self.requests.append((path, payload, signed))
        if path.endswith("/status"):
            return {"claimed": True, "agentId": "agent_claimed"}
        return super()._request(path, payload, signed=signed)


class _SecureExchangeRelay(_RecordingRelay):
    def _request(
        self,
        path: str,
        payload: dict,
        *,
        signed: bool,
        replay_protected: bool = False,
    ) -> dict:
        self.requests.append((path, payload, replay_protected))
        if path.endswith("/secure/snapshots"):
            return {"stored": len(payload.get("envelopes", []))}
        return {"protocolVersion": 1, "commands": []}


class RelayTest(unittest.TestCase):
    def test_unchanged_relay_state_is_not_reencrypted(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            identity_path = Path(directory) / "identity.json"
            relay = AgentRelay(
                url="https://relay.example",
                identity_path=str(identity_path),
                display_name="Test PBX",
                storage_secret="test-storage-secret",
            )
            relay._save()
            first_envelope = identity_path.read_bytes()

            relay._save()

            self.assertEqual(identity_path.read_bytes(), first_envelope)

    def test_relay_requests_reuse_the_https_connection(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = AgentRelay(
                url="https://relay.example",
                identity_path=str(Path(directory) / "identity.json"),
                display_name="Test PBX",
                storage_secret="test-storage-secret",
            )
            response = MagicMock(status=200)
            response.read.return_value = b'{"status":"accepted"}'
            connection = MagicMock()
            connection.getresponse.return_value = response

            with patch("pbxsense_agent.relay_transport.http.client.HTTPSConnection", return_value=connection) as factory:
                relay._request("/v1/first", {}, signed=False)
                relay._request("/v1/second", {}, signed=False)

            factory.assert_called_once_with("relay.example", port=None, timeout=5)
            self.assertEqual(connection.request.call_count, 2)

    def test_relay_transport_failure_discards_the_connection(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = AgentRelay(
                url="https://relay.example",
                identity_path=str(Path(directory) / "identity.json"),
                display_name="Test PBX",
                storage_secret="test-storage-secret",
            )
            connection = MagicMock()
            connection.getresponse.side_effect = http.client.RemoteDisconnected()

            with patch("pbxsense_agent.relay_transport.http.client.HTTPSConnection", return_value=connection):
                with self.assertRaises(OSError):
                    relay._request("/v1/heartbeat", {}, signed=False)

            connection.close.assert_called_once()
            self.assertIsNone(relay._transport._connection)

    def test_new_relay_activation_is_signed_and_carries_provisioned_ticket(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = _ActivationRelay(
                str(Path(directory) / "identity.json"),
                enrollment_ticket="ticket_provisioned",
            )

            relay.activation()

            path, payload, signed = relay.requests[-1]
            self.assertEqual(path, "/v1/activations")
            self.assertEqual(payload["enrollmentTicket"], "ticket_provisioned")
            self.assertTrue(signed)

    def test_secure_projection_exposes_only_customer_facing_relay_status(self) -> None:
        projected = _secure_snapshot_projection({
            "connection": {"pbxHost": "10.0.0.1", "pbxPort": 5038},
            "internetRelay": {
                "enabled": True, "connected": True, "lastError": "",
                "sessionId": "private-session", "lastExchangeAt": 123,
            },
            "calls": [],
        })
        self.assertEqual(projected["internetRelay"], {
            "enabled": True, "connected": True, "lastError": "",
        })

    def test_unchanged_snapshot_is_not_rewritten_on_a_timer(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = _SecureExchangeRelay(str(Path(directory) / "identity.json"))
            app_private = X25519PrivateKey.generate()
            public = app_private.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
            relay._secure_devices = [{
                "id": "device_test", "encryptionPublicKey": _b64(public),
            }]
            relay._secure_devices_refreshed_at = time.monotonic()

            self.assertEqual(relay.publish_secure_snapshot({"mood": "Quiet"}), 1)
            self.assertEqual(relay.publish_secure_snapshot({"mood": "Quiet"}), 0)
            writes = [path for path, _, _ in relay.requests
                      if path.endswith("/secure/snapshots")]
            self.assertEqual(len(writes), 1)

    def test_secure_snapshot_is_end_to_end_decryptable_by_only_the_app_key(self) -> None:
        app_private = X25519PrivateKey.generate()
        app_public = app_private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        plaintext = json.dumps({"greeting": "Good morning"}).encode()
        signing_key = Ed25519PrivateKey.generate()
        envelope = _encrypt_snapshot_for_device(
            plaintext, "agent_test",
            {"id": "device_test", "encryptionPublicKey": _b64(app_public)}, 7,
            signing_key,
        )
        ephemeral = X25519PublicKey.from_public_bytes(_unb64(envelope["ephemeralPublicKey"]))
        key = HKDF(
            algorithm=SHA256(), length=32, salt=_unb64(envelope["salt"]),
            info=b"pbxsense-secure-relay-v1",
        ).derive(app_private.exchange(ephemeral))
        decrypted = AESGCM(key).decrypt(
            _unb64(envelope["nonce"]), _unb64(envelope["ciphertext"]),
            (
                "pbxsense-relay-v1|agent_test|device_test|7|"
                + str(envelope["createdAt"])
            ).encode(),
        )
        self.assertEqual(decrypted, plaintext)
        signed_message = "\n".join([
            "pbxsense-relay-envelope-signature-v1", "agent_test", "device_test",
            "7", str(envelope["createdAt"]), str(envelope["ephemeralPublicKey"]),
            str(envelope["salt"]), str(envelope["nonce"]), str(envelope["ciphertext"]),
        ]).encode()
        signing_key.public_key().verify(_unb64(envelope["signature"]), signed_message)

    def test_qr_signing_key_is_durable(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "identity.json")
            relay = _SecureExchangeRelay(path)
            key = relay.signing_public_key()
            self.assertEqual(len(_unb64(key)), 32)
            restored = _SecureExchangeRelay(path)
            self.assertEqual(restored.signing_public_key(), key)

    def test_all_relay_traffic_rejects_plain_http_outside_local_development(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "must use HTTPS"):
                AgentRelay(
                    url="http://relay.example",
                    identity_path=str(Path(directory) / "identity.json"),
                    display_name="Test PBX",
                )

    def test_plain_http_is_allowed_for_local_relay_development(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = AgentRelay(
                url="http://localhost:8080",
                identity_path=str(Path(directory) / "identity.json"),
                display_name="Test PBX",
                storage_secret="test-storage-secret",
            )
            self.assertEqual(relay._url, "http://localhost:8080")

    def test_plaintext_identity_is_migrated_to_authenticated_encryption(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "identity.json"
            path.write_text(
                json.dumps({"agent_id": "agent_existing", "private_key": "secret"}),
                encoding="utf-8",
            )
            relay = AgentRelay(
                url="https://relay.example",
                identity_path=str(path),
                display_name="Test PBX",
                storage_secret="state-secret",
            )
            relay._save()

            stored = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(stored["format"], "pbxsense-relay-state-v1")
            self.assertNotIn("agent_existing", path.read_text(encoding="utf-8"))
            reloaded = AgentRelay(
                url="https://relay.example",
                identity_path=str(path),
                display_name="Test PBX",
                storage_secret="state-secret",
            )
            self.assertEqual(reloaded.status()["agentId"], "agent_existing")

    def test_encrypted_identity_fails_closed_with_wrong_key(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "identity.json"
            relay = AgentRelay(
                url="https://relay.example",
                identity_path=str(path),
                display_name="Test PBX",
                storage_secret="right-secret",
            )
            relay._state["agent_id"] = "agent_existing"
            relay._save()
            with self.assertRaisesRegex(RuntimeError, "could not be decrypted"):
                AgentRelay(
                    url="https://relay.example",
                    identity_path=str(path),
                    display_name="Test PBX",
                    storage_secret="wrong-secret",
                )

    def test_permanent_outbox_error_does_not_block_later_items(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = _RecordingRelay(str(Path(directory) / "identity.json"))
            relay._state["outbox"] = [
                {"kind": "events", "payload": {"id": "invalid"}},
                {"kind": "events", "payload": {"id": "valid"}},
            ]
            attempts = 0

            def request(path: str, payload: dict, *, signed: bool) -> dict:
                nonlocal attempts
                attempts += 1
                if attempts == 1:
                    raise RelayRequestError(400, "Relay returned HTTP 400")
                return {"status": "accepted"}

            relay._request = request  # type: ignore[method-assign]
            relay._flush()

            self.assertEqual(relay._state["outbox"], [])
            self.assertEqual(relay.status()["rejectedOutboxItems"], 1)
            self.assertEqual(attempts, 2)

    def test_outbox_coalesces_signal_updates_and_discards_oldest_events_at_cap(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = _RecordingRelay(str(Path(directory) / "identity.json"))
            with (
                patch("pbxsense_agent.relay.MAX_RELAY_OUTBOX_ITEMS", 2),
                patch("pbxsense_agent.relay.MAX_RELAY_OUTBOX_BYTES", 1024 * 1024),
            ):
                relay._queue("events", {"signalId": "one", "state": "active"})
                relay._queue("events", {"signalId": "one", "state": "recovered"})
                relay._queue("events", {"signalId": "two", "state": "active"})
                relay._queue("events", {"signalId": "three", "state": "active"})

            queued = relay._state["outbox"]
            self.assertEqual(
                [item["payload"]["signalId"] for item in queued],
                ["two", "three"],
            )
            self.assertEqual(relay.status()["droppedOutboxItems"], 1)
            self.assertIn("safety limit", relay.status()["lastOutboxError"])

    def test_secure_exchange_requires_replay_protected_signing(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = _SecureExchangeRelay(str(Path(directory) / "identity.json"))
            result = relay.secure_exchange({"protocolVersion": 1})
            self.assertEqual(result["protocolVersion"], 1)
            self.assertEqual(
                relay.requests[-1],
                (
                    "/v1/agents/agent_test/secure/exchange",
                    {"protocolVersion": 1},
                    True,
                ),
            )
    def test_pair_page_refresh_adopts_claim_before_serving_second_app(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = _ClaimedActivationRelay(str(Path(directory) / "identity.json"))
            relay._state["activation"] = {
                "id": "activation_claimed",
                "secret": "secret_claimed",
                "expires_at": 9999999999.0,
            }

            activation = relay.activation()

            self.assertEqual(
                activation,
                {"id": "activation_new", "secret": "secret_new"},
            )
            self.assertTrue(relay.configured)
            self.assertEqual(relay.status()["agentId"], "agent_claimed")

    def test_enrolled_agent_issues_activation_for_an_additional_app(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = _ActivationRelay(str(Path(directory) / "identity.json"))
            relay._state["agent_id"] = "agent_existing"

            activation = relay.activation()

            self.assertEqual(
                activation,
                {"id": "activation_new", "secret": "secret_new"},
            )
            self.assertEqual(relay.requests[0][0], "/v1/activations")
            self.assertEqual(relay.status()["agentId"], "agent_existing")

    def test_expired_activation_is_replaced_in_pairing_qr(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = _ActivationRelay(str(Path(directory) / "identity.json"))
            relay._state["activation"] = {
                "id": "activation_old",
                "secret": "secret_old",
                "expires_at": 100.0,
            }

            with patch("pbxsense_agent.relay.time.time", return_value=200.0):
                activation = relay.activation()

            self.assertEqual(activation, {"id": "activation_new", "secret": "secret_new"})
            self.assertEqual(relay.requests[0][0], "/v1/activations")

    def test_corrupt_activation_expiry_does_not_break_pairing(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = _ActivationRelay(str(Path(directory) / "identity.json"))
            relay._state["activation"] = {
                "id": "activation_old",
                "secret": "secret_old",
                "expires_at": "not-a-timestamp",
            }

            activation = relay.activation()

            self.assertEqual(activation, {"id": "activation_new", "secret": "secret_new"})
            self.assertEqual(relay.requests[0][0], "/v1/activations")

    def test_activation_failure_is_retained_for_agent_diagnostics(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = _ActivationRelay(str(Path(directory) / "identity.json"))

            def unavailable(path: str, payload: dict, *, signed: bool) -> dict:
                raise RelayRequestError(429, "Relay returned HTTP 429")

            relay._request = unavailable  # type: ignore[method-assign]

            self.assertEqual(relay.activation(), {})
            self.assertEqual(
                relay.status()["lastActivationError"],
                "The relay activation request failed.",
            )

    def test_unconfirmed_cached_activation_is_not_reused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = _ActivationRelay(str(Path(directory) / "identity.json"))
            relay._state["activation"] = {
                "id": "activation_maybe_consumed",
                "secret": "secret_maybe_consumed",
                "expires_at": 9999999999.0,
            }

            def unavailable(path: str, payload: dict, *, signed: bool) -> dict:
                raise OSError("status unavailable")

            relay._request = unavailable  # type: ignore[method-assign]

            self.assertEqual(relay.activation(), {})
            self.assertEqual(
                relay.status()["lastActivationError"],
                "The relay activation request failed.",
            )

    def test_relay_status_expiry_removes_stale_activation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = _ActivationRelay(str(Path(directory) / "identity.json"))
            relay._state["activation"] = {
                "id": "activation_old",
                "secret": "secret_old",
                "expires_at": 9999999999.0,
            }

            def expired_status(path: str, payload: dict, *, signed: bool) -> dict:
                return {"claimed": False, "expired": True}

            relay._request = expired_status  # type: ignore[method-assign]
            self.assertFalse(relay._ensure_enrolled())
            self.assertNotIn("activation", relay._state)

    def test_queues_only_eligible_signals_for_a_qr_enrolled_agent(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = _RecordingRelay(str(Path(directory) / "identity.json"))
            relay.observe(
                [
                    {
                        "id": "sig_activity",
                        "state": "active",
                        "category": "activity",
                        "importance": "feed",
                        "title": "Phone recovered",
                        "body": "101 is online again.",
                    },
                    {
                        "id": "sig_tip",
                        "state": "active",
                        "category": "recommendation",
                        "importance": "feed",
                        "title": "A tip",
                    },
                ]
            )

            self.assertEqual(
                [request[0] for request in relay.requests],
                ["/v1/agents/agent_test/events"],
            )

            relay.observe(
                [
                    {
                        "id": "sig_activity",
                        "state": "active",
                        "category": "activity",
                        "importance": "feed",
                        "title": "Phone recovered",
                        "body": "101 is online again.",
                    }
                ]
            )
            self.assertEqual(len(relay.requests), 1)

    def test_relay_uses_episode_id_but_ignores_it_for_active_dedupe(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = _RecordingRelay(str(Path(directory) / "identity.json"))
            base = {
                "id": "sig_endpoint_200_unavailable",
                "kind": "endpoint_unavailable",
                "state": "active",
                "category": "health",
                "importance": "attention",
                "title": "Phone looks unavailable.",
                "body": "The phone is offline.",
            }
            relay.observe([{**base, "notificationId": "episode_one"}])
            relay.observe([{**base, "notificationId": "episode_restart"}])

            events = [payload for path, payload, _ in relay.requests if path.endswith("/events")]
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["id"], "episode_one")
            self.assertEqual(events[0]["signalId"], base["id"])

            relay.observe([])
            relay.observe([{**base, "notificationId": "episode_two"}])
            events = [payload for path, payload, _ in relay.requests if path.endswith("/events")]
            self.assertEqual(len(events), 2)
            self.assertEqual(events[1]["id"], "episode_two")

    def test_one_phone_is_released_after_the_correlation_window(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = _RecordingRelay(str(Path(directory) / "identity.json"))
            phone = _offline_phone("101")

            relay.observe([phone], total_phones=3, observed_at=100)
            self.assertEqual(relay.requests, [])
            relay.observe([phone], total_phones=3, observed_at=115)

            events = [payload for path, payload, _ in relay.requests if path.endswith("/events")]
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["title"], "Phone 101 looks unavailable")

    def test_single_monitored_phone_waits_ten_seconds_before_push(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = _RecordingRelay(str(Path(directory) / "identity.json"))
            phone = _offline_phone("101")

            relay.observe([phone], total_phones=1, observed_at=100)
            relay.observe([phone], total_phones=1, observed_at=109)
            self.assertEqual(relay.requests, [])
            relay.observe([phone], total_phones=1, observed_at=110)

            events = [payload for path, payload, _ in relay.requests if path.endswith("/events")]
            self.assertEqual(len(events), 1)

    def test_two_phones_are_grouped_after_the_correlation_window(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = _RecordingRelay(str(Path(directory) / "identity.json"))
            phones = [_offline_phone("101"), _offline_phone("102")]

            relay.observe(phones, total_phones=3, observed_at=100)
            relay.observe(phones, total_phones=3, observed_at=115)

            events = [payload for path, payload, _ in relay.requests if path.endswith("/events")]
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["title"], "2 phones look unavailable")
            self.assertEqual(
                events[0]["body"],
                "PBXSense confirmed that both phones are currently unreachable.",
            )
            self.assertEqual(
                events[0]["notificationTag"],
                "pbxsense_endpoint_availability_incident",
            )

    def test_three_phones_are_grouped_immediately_as_a_shared_incident(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = _RecordingRelay(str(Path(directory) / "identity.json"))
            phones = [_offline_phone("101"), _offline_phone("102"), _offline_phone("103")]

            relay.observe(phones, total_phones=5, observed_at=100)

            events = [payload for path, payload, _ in relay.requests if path.endswith("/events")]
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["title"], "3 phones look unavailable")
            self.assertEqual(
                events[0]["body"],
                "A shared network, power, or PBX interruption may be affecting "
                "3 out of 5 monitored phones.",
            )

    def test_group_update_uses_remaining_count_and_replaces_notification(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = _RecordingRelay(str(Path(directory) / "identity.json"))
            phones = [_offline_phone("101"), _offline_phone("102"), _offline_phone("103")]
            relay.observe(phones, total_phones=3, observed_at=100)
            relay.observe(phones[:1], total_phones=3, observed_at=120)
            relay.observe(phones[:1], total_phones=3, observed_at=130)

            events = [payload for path, payload, _ in relay.requests if path.endswith("/events")]
            self.assertEqual(len(events), 2)
            self.assertEqual(events[1]["title"], "1 phone still looks unavailable")
            self.assertEqual(events[1]["body"], "The other affected phones recovered.")
            self.assertEqual(events[0]["notificationTag"], events[1]["notificationTag"])

    def test_group_recovery_requires_fifteen_stable_seconds(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = _RecordingRelay(str(Path(directory) / "identity.json"))
            phones = [_offline_phone("101"), _offline_phone("102"), _offline_phone("103")]
            relay.observe(phones, total_phones=3, observed_at=100)
            relay.observe([], total_phones=3, observed_at=130)
            relay.observe([], total_phones=3, observed_at=144)
            relay.observe([], total_phones=3, observed_at=145)

            events = [payload for path, payload, _ in relay.requests if path.endswith("/events")]
            self.assertEqual(len(events), 2)
            self.assertEqual(events[1]["title"], "Phone availability restored")
            self.assertEqual(events[1]["body"], "All 3 affected phones are reachable again.")

    def test_connection_loss_suppresses_phone_incident_pushes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = _RecordingRelay(str(Path(directory) / "identity.json"))
            phones = [_offline_phone("101"), _offline_phone("102"), _offline_phone("103")]

            relay.observe(
                phones,
                total_phones=3,
                connection_ok=False,
                observed_at=100,
            )

            self.assertEqual(relay.requests, [])

    def test_live_call_activity_stays_in_feed_without_push_events(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = _RecordingRelay(str(Path(directory) / "identity.json"))
            relay.observe(
                [
                    {
                        "id": f"sig_{kind}",
                        "kind": kind,
                        "state": "active",
                        "category": "activity",
                        "importance": "feed",
                        "title": "Live call activity",
                    }
                    for kind in (
                        "call_active",
                        "pbx_live_calls_activity",
                        "trunk_active",
                        "trunk_call_active",
                    )
                ]
            )

            self.assertEqual(relay.requests, [])

    def test_registers_paired_device_with_notification_preferences(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = _RecordingRelay(str(Path(directory) / "identity.json"))
            result = relay.register_device(
                fcm_token="token-123",
                meaningful=False,
                activity=False,
                muted_signal_ids=["sig_endpoint_200_unavailable"],
            )

            self.assertEqual(
                result,
                {"configured": True, "queued": False, "delivered": True},
            )
            registration_request = next(
                request
                for request in relay.requests
                if request[0] == "/v1/agents/agent_test/devices"
            )
            self.assertEqual(registration_request[0], "/v1/agents/agent_test/devices")
            self.assertEqual(
                registration_request[1],
                {
                    "fcmToken": "token-123",
                    "meaningfulEnabled": False,
                    "activityEnabled": False,
                    "mutedSignalIds": ["sig_endpoint_200_unavailable"],
                    "platform": "android",
                    "appVersion": "",
                    "deviceModel": "",
                    "deviceName": "",
                    "osVersion": "",
                },
            )
            self.assertIn(
                "/v1/activations",
                [request[0] for request in relay.requests],
            )

    def test_registration_is_not_ready_until_device_is_visible_in_relay_list(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = _RecordingRelay(str(Path(directory) / "identity.json"))
            original_request = relay._request

            def missing_from_list(path: str, payload: dict, *, signed: bool) -> dict:
                if path.endswith("/devices/list"):
                    relay.requests.append((path, payload, signed))
                    return {"devices": []}
                return original_request(path, payload, signed=signed)

            relay._request = missing_from_list  # type: ignore[method-assign]

            result = relay.register_device(
                fcm_token="token-123",
                meaningful=True,
                activity=True,
            )

            self.assertEqual(
                result,
                {"configured": True, "queued": True, "delivered": False},
            )

    def test_rejected_registration_does_not_prepare_another_activation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = _RecordingRelay(str(Path(directory) / "identity.json"))

            def reject_registration(path: str, payload: dict, *, signed: bool) -> dict:
                relay.requests.append((path, payload, signed))
                if path.endswith("/devices"):
                    raise RelayRequestError(400, "invalid registration")
                return {"devices": []}

            relay._request = reject_registration  # type: ignore[method-assign]

            result = relay.register_device(
                fcm_token="token-rejected",
                meaningful=True,
                activity=True,
            )

            self.assertFalse(result["delivered"])
            self.assertNotIn(
                "/v1/activations",
                [request[0] for request in relay.requests],
            )

    def test_registers_optional_app_and_device_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = _RecordingRelay(str(Path(directory) / "identity.json"))

            relay.register_device(
                fcm_token="token-123",
                meaningful=True,
                activity=False,
                platform="android",
                app_version="0.2.86-beta+208",
                device_model="Pixel 8",
                device_name="Work phone",
                os_version="16",
            )

            registration = next(
                payload for path, payload, _ in relay.requests if path.endswith("/devices")
            )
            self.assertEqual(registration["appVersion"], "0.2.86-beta+208")
            self.assertEqual(registration["deviceModel"], "Pixel 8")
            self.assertEqual(registration["deviceName"], "Work phone")
            self.assertEqual(registration["osVersion"], "16")

    def test_secure_device_registration_is_confirmed_by_credential_id(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = _RecordingRelay(str(Path(directory) / "identity.json"))

            result = relay.register_device(
                fcm_token="token-123",
                meaningful=True,
                activity=True,
                relay_device_id="device_secure",
                encryption_public_key="app-public-key",
            )

            self.assertTrue(result["delivered"])
            registration = next(
                payload for path, payload, _ in relay.requests if path.endswith("/devices")
            )
            self.assertEqual(registration["relayDeviceId"], "device_secure")
            self.assertEqual(registration["encryptionPublicKey"], "app-public-key")

    def test_device_registration_advances_pair_page_revision(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = _RecordingRelay(str(Path(directory) / "identity.json"))
            initial_revision = relay.status()["deviceRegistrationRevision"]

            relay.register_device(
                fcm_token="token-123",
                meaningful=True,
                activity=True,
            )

            self.assertEqual(
                relay.status()["deviceRegistrationRevision"],
                int(initial_revision) + 1,
            )

    def test_queued_registration_does_not_redirect_before_relay_delivery(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = _RecordingRelay(str(Path(directory) / "identity.json"))
            relay._state.pop("agent_id")
            initial_revision = relay.status()["deviceRegistrationRevision"]
            initial_attempt_revision = relay.status()["deviceRegistrationAttemptRevision"]

            relay.register_device(
                fcm_token="token-123",
                meaningful=True,
                activity=True,
            )

            self.assertEqual(
                relay.status()["deviceRegistrationRevision"],
                initial_revision,
            )
            self.assertEqual(
                relay.status()["deviceRegistrationAttemptRevision"],
                int(initial_attempt_revision) + 1,
            )

            relay._state["agent_id"] = "agent_test"
            relay._flush()

            self.assertEqual(
                relay.status()["deviceRegistrationRevision"],
                int(initial_revision) + 1,
            )

    def test_lists_only_relay_sanitized_device_summaries(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = _RecordingRelay(str(Path(directory) / "identity.json"))

            def list_response(path: str, payload: dict, *, signed: bool) -> dict:
                relay.requests.append((path, payload, signed))
                return {"devices": [{"id": "abc123", "deviceModel": "Pixel 8"}]}

            relay._request = list_response  # type: ignore[method-assign]
            result = relay.devices()

            self.assertTrue(result["available"])
            self.assertEqual(result["devices"], [{"id": "abc123", "deviceModel": "Pixel 8"}])
            self.assertEqual(relay.requests[-1], ("/v1/agents/agent_test/devices/list", {}, True))

    def test_device_list_treats_first_pairing_as_an_empty_setup_state(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = _RecordingRelay(str(Path(directory) / "identity.json"))
            relay._state.pop("agent_id")

            result = relay.devices()

            self.assertFalse(result["available"])
            self.assertEqual(result["state"], "notEnrolled")
            self.assertEqual(result["devices"], [])

    def test_removes_one_relay_device_by_registration_id(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = _RecordingRelay(str(Path(directory) / "identity.json"))

            self.assertTrue(relay.remove_device(
                fcm_token="", relay_device_id="device_phone_one"
            ))
            self.assertIn(
                (
                    "/v1/agents/agent_test/devices/revoke",
                    {"fcmToken": "", "relayDeviceId": "device_phone_one"},
                    True,
                ),
                relay.requests,
            )
            self.assertIn("/v1/activations", [request[0] for request in relay.requests])

    def test_queues_device_registration_until_qr_enrollment_completes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = _RecordingRelay(str(Path(directory) / "identity.json"))
            relay._state.pop("agent_id")

            result = relay.register_device(
                fcm_token="token-123",
                meaningful=True,
                activity=True,
            )

            self.assertEqual(
                result,
                {"configured": False, "queued": True, "delivered": False},
            )
            self.assertEqual(relay.status()["queued"], 1)
            self.assertEqual(relay.requests, [])

    def test_preserves_distinct_device_registrations_while_offline(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = _RecordingRelay(str(Path(directory) / "identity.json"))
            relay._state.pop("agent_id")

            relay.register_device(fcm_token="phone-one", meaningful=True, activity=True)
            relay.register_device(fcm_token="phone-two", meaningful=False, activity=True)
            relay.register_device(fcm_token="phone-one", meaningful=False, activity=False)

            queued = relay._state["outbox"]
            self.assertEqual(len(queued), 2)
            self.assertEqual(
                {item["payload"]["fcmToken"] for item in queued},
                {"phone-one", "phone-two"},
            )
            phone_one = next(item for item in queued if item["payload"]["fcmToken"] == "phone-one")
            self.assertFalse(phone_one["payload"]["meaningfulEnabled"])

    def test_heartbeats_every_thirty_seconds(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = _RecordingRelay(str(Path(directory) / "identity.json"))
            relay._last_heartbeat_at = 100.0

            with patch("pbxsense_agent.relay.time.monotonic", return_value=129.0):
                relay.heartbeat()
            self.assertEqual(relay.requests, [])

            with patch("pbxsense_agent.relay.time.monotonic", return_value=130.0):
                relay.heartbeat()
            self.assertEqual([request[0] for request in relay.requests], ["/v1/agents/agent_test/heartbeat"])

    def test_heartbeat_is_not_blocked_by_delivery_lock(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = _RecordingRelay(str(Path(directory) / "identity.json"))
            completed = threading.Event()
            def heartbeat():
                try:
                    relay.heartbeat()
                finally:
                    completed.set()
            with relay._lock:
                worker = threading.Thread(target=heartbeat, daemon=True)
                worker.start()
                self.assertTrue(completed.wait(2), "heartbeat waited for the outbox lock")
            worker.join(2)
            self.assertTrue(any(path.endswith("/heartbeat") for path, _, _ in relay.requests))

    def test_heartbeat_uses_and_closes_its_own_http_connection(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = AgentRelay(url="https://relay.example", identity_path=str(Path(directory) / "id.json"),
                               display_name="PBX", storage_secret="test-secret")
            relay._state["agent_id"] = "agent-test"
            relay._private_key()
            shared = MagicMock()
            relay._transport._connection = shared
            dedicated = MagicMock()
            dedicated.getresponse.return_value.status = 200
            dedicated.getresponse.return_value.read.return_value = b"{}"
            with patch("pbxsense_agent.relay_transport.http.client.HTTPSConnection", return_value=dedicated):
                self.assertTrue(relay.heartbeat())
            dedicated.request.assert_called_once()
            dedicated.close.assert_called_once()
            shared.request.assert_not_called()
            shared.close.assert_not_called()
            self.assertIs(relay._transport._connection, shared)

    def test_flush_leaves_backlog_for_later_batches(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = _RecordingRelay(str(Path(directory) / "identity.json"))
            relay._state["outbox"] = [
                {"kind": "events", "payload": {"id": str(index)}} for index in range(30)
            ]
            relay._flush()
            self.assertEqual(len(relay.requests), 10)
            self.assertEqual(len(relay._state["outbox"]), 20)

    def test_removal_discards_queued_registration(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            relay = _RecordingRelay(str(Path(directory) / "identity.json"))
            relay._queue("devices", {"fcmToken": "phone", "relayDeviceId": "device-one"})
            relay.remove_device(fcm_token="", relay_device_id="device-one")
            self.assertEqual(relay._state["outbox"], [])
