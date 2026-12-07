"""Unit tests for origin attribution and the CrowdSec decision export (issue #13).

``resolve_origin`` decides who gets blocked and named in a report, so the
spoofable parts of the chain must stay distinguishable from the parts a TCP
peer vouches for. These tests pin the walk itself, not just its happy path:
the untrusted peer, the trusted single hop, the multi-hop chain that stops at
the first untrusted node, and the malformed inputs that must degrade to
"asserted" rather than to a reportable attribution.

Every test is offline and deterministic.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict

from artex_antidote.origin import (
    CONFIDENCE_ASSERTED,
    CONFIDENCE_SOCKET,
    CONFIDENCE_TRUSTED,
    ResolvedOrigin,
    TrustedProxies,
    resolve_origin,
)
from artex_antidote.server import export_crowdsec_decisions


def _xff(*hops: str) -> Dict[str, str]:
    return {"X-Forwarded-For": ", ".join(hops)}


class _Patches:
    """The slice of the block registry ``export_crowdsec_decisions`` reads."""

    def __init__(self, blocked: Dict[str, str] | None = None) -> None:
        self._blocked = dict(blocked or {})

    def snapshot(self) -> Dict[str, Any]:
        return {"blocked_ips": dict(self._blocked)}


class TestUntrustedPeer(unittest.TestCase):
    def test_direct_untrusted_peer_is_the_origin(self) -> None:
        res = resolve_origin("203.0.113.7", {}, TrustedProxies())
        self.assertEqual(res.attributed_ip, "203.0.113.7")
        self.assertEqual(res.attributed_confidence, CONFIDENCE_SOCKET)
        self.assertTrue(res.is_reportable)
        self.assertEqual(len(res.chain), 1)
        self.assertEqual(res.chain[0].source, "socket")
        self.assertFalse(res.chain[0].is_trusted_proxy)
        self.assertEqual(res.notes, [])

    def test_spoofed_header_is_recorded_as_a_lead_only(self) -> None:
        res = resolve_origin(
            "203.0.113.7", _xff("198.51.100.99"), TrustedProxies()
        )
        self.assertEqual(res.attributed_ip, "203.0.113.7")
        self.assertEqual(res.attributed_confidence, CONFIDENCE_SOCKET)
        self.assertTrue(res.is_reportable)
        # The header hop is in the chain, but only as an unverifiable assertion.
        self.assertEqual(len(res.chain), 2)
        self.assertEqual(res.chain[1].ip, "198.51.100.99")
        self.assertEqual(res.chain[1].confidence, CONFIDENCE_ASSERTED)
        self.assertTrue(any("unverifiable" in n for n in res.notes))


class TestTrustedChain(unittest.TestCase):
    def test_single_trusted_proxy_attributes_the_reported_client(self) -> None:
        trusted = TrustedProxies(["10.0.0.1"])
        res = resolve_origin("10.0.0.1", _xff("198.51.100.5"), trusted)
        self.assertEqual(res.attributed_ip, "198.51.100.5")
        self.assertEqual(res.attributed_confidence, CONFIDENCE_TRUSTED)
        self.assertTrue(res.is_reportable)
        self.assertTrue(res.chain[0].is_trusted_proxy)
        self.assertFalse(res.chain[1].is_trusted_proxy)
        self.assertEqual(res.chain[1].confidence, CONFIDENCE_TRUSTED)

    def test_multi_hop_chain_stops_at_the_first_untrusted_hop(self) -> None:
        trusted = TrustedProxies(["10.0.0.1", "10.0.0.2"])
        # Right to left: 10.0.0.2 is a trusted proxy, 198.51.100.5 is the client
        # it reported, and 1.1.1.1 was prepended by the client itself.
        res = resolve_origin(
            "10.0.0.1", _xff("1.1.1.1", "198.51.100.5", "10.0.0.2"), trusted
        )
        self.assertEqual(res.attributed_ip, "198.51.100.5")
        self.assertEqual(res.attributed_confidence, CONFIDENCE_TRUSTED)
        self.assertTrue(res.is_reportable)
        by_ip = {hop.ip: hop for hop in res.chain}
        self.assertTrue(by_ip["10.0.0.2"].is_trusted_proxy)
        self.assertEqual(by_ip["1.1.1.1"].confidence, CONFIDENCE_ASSERTED)

    def test_trusted_proxy_without_a_forwarded_header_is_the_origin(self) -> None:
        trusted = TrustedProxies(["10.0.0.1"])
        res = resolve_origin("10.0.0.1", {}, trusted)
        self.assertEqual(res.attributed_ip, "10.0.0.1")
        self.assertEqual(res.attributed_confidence, CONFIDENCE_TRUSTED)
        self.assertTrue(res.is_reportable)
        self.assertTrue(any("no forwarded-for hop" in n for n in res.notes))

    def test_ipv6_peer_and_client(self) -> None:
        trusted = TrustedProxies(["2001:db8::/32"])
        res = resolve_origin("2001:db8::1", _xff("2a00:1450::1"), trusted)
        self.assertEqual(res.attributed_ip, "2a00:1450::1")
        self.assertEqual(res.attributed_confidence, CONFIDENCE_TRUSTED)
        self.assertTrue(res.is_reportable)


class TestMalformedInput(unittest.TestCase):
    def test_invalid_peer_ip_is_asserted_and_not_reportable(self) -> None:
        res = resolve_origin("not-an-ip", _xff("198.51.100.5"), TrustedProxies())
        self.assertEqual(res.attributed_ip, "not-an-ip")
        self.assertEqual(res.attributed_confidence, CONFIDENCE_ASSERTED)
        self.assertFalse(res.is_reportable)
        self.assertTrue(any("not a valid address" in n for n in res.notes))

    def test_trusted_proxies_ignores_blank_and_invalid_entries(self) -> None:
        trusted = TrustedProxies(["", "   ", "not-a-cidr", "10.0.0.0/8"])
        self.assertTrue(trusted.contains("10.1.2.3"))
        self.assertFalse(trusted.contains("192.0.2.1"))

    def test_contains_rejects_an_invalid_ip(self) -> None:
        self.assertFalse(TrustedProxies(["10.0.0.0/8"]).contains("not-an-ip"))


class TestSerialization(unittest.TestCase):
    def test_to_dict_shape(self) -> None:
        res = ResolvedOrigin(
            attributed_ip="198.51.100.5",
            attributed_confidence=CONFIDENCE_TRUSTED,
            chain=[],
            notes=["note"],
        )
        self.assertEqual(
            res.to_dict(),
            {
                "attributed_ip": "198.51.100.5",
                "attributed_confidence": CONFIDENCE_TRUSTED,
                "is_reportable": True,
                "chain": [],
                "notes": ["note"],
            },
        )

    def test_to_dict_serializes_every_hop(self) -> None:
        res = resolve_origin("203.0.113.7", _xff("198.51.100.99"), TrustedProxies())
        payload = res.to_dict()
        self.assertEqual(
            payload["chain"][1],
            {
                "ip": "198.51.100.99",
                "source": "x-forwarded-for",
                "confidence": CONFIDENCE_ASSERTED,
                "is_trusted_proxy": False,
            },
        )


class TestExportCrowdsecDecisions(unittest.TestCase):
    def test_empty_registry_writes_an_empty_list(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "decisions.json"
            export_crowdsec_decisions(_Patches(), str(out))
            self.assertEqual(json.loads(out.read_text(encoding="utf-8")), [])

    def test_multiple_blocked_ips_and_schema(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "decisions.json"
            patches = _Patches(
                {"203.0.113.7": "sqli", "198.51.100.9": "path traversal"}
            )
            export_crowdsec_decisions(patches, str(out))
            decisions = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(len(decisions), 2)
        by_ip = {d["value"]: d for d in decisions}
        self.assertEqual(
            by_ip["203.0.113.7"],
            {
                "value": "203.0.113.7",
                "scope": "Ip",
                "type": "ban",
                "duration": "4h",
                "origin": "root-justice",
                "reason": "sqli",
            },
        )
        self.assertEqual(by_ip["198.51.100.9"]["reason"], "path traversal")

    def test_custom_duration(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "decisions.json"
            export_crowdsec_decisions(
                _Patches({"203.0.113.7": "sqli"}), str(out), duration="24h"
            )
            decisions = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(decisions[0]["duration"], "24h")

    def test_creates_parent_directories(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "nested" / "deeper" / "decisions.json"
            export_crowdsec_decisions(_Patches({"203.0.113.7": "sqli"}), str(out))
            self.assertTrue(out.exists())


if __name__ == "__main__":
    unittest.main()
