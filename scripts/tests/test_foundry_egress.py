# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Unit tests for adapters/foundry/egress.py (exact-FQDN egress & sha256 image digest pinning)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "adapters/foundry"))
import egress  # noqa: E402

VALID_DIGEST = "sha256:" + "a" * 64


class EgressValidationTests(unittest.TestCase):
    def test_valid_rules_deduplicate_and_lowercase(self):
        rules = [
            {"fqdn": "Model.Contoso.Example", "protocol": "https", "port": 443, "purpose": "Call model endpoint."},
            {"fqdn": "model.contoso.example", "protocol": "https", "port": 443, "purpose": "Duplicate."},
            {"fqdn": "mcp.contoso.example", "protocol": "https", "port": 443, "purpose": "Call tool layer."},
        ]
        out = egress.validate_egress_rules(rules)
        self.assertEqual(len(out), 2)
        self.assertEqual([r["fqdn"] for r in out], ["mcp.contoso.example", "model.contoso.example"])
        self.assertEqual(out[1]["purpose"], "Call model endpoint.")

    def test_rejects_trailing_newline_wildcards_ips_urls_and_github(self):
        for bad in (
            "api.example.com\n",
            "*.azure.com",
            "10.0.0.1",
            "https://api.example.com",
            "api.example.com/path",
            "localhost",
            "github.com",
            "API.GITHUB.COM",
            "raw.githubusercontent.com",
            "objects.githubusercontent.com",
            "avd-ops.github.io",
            "",
        ):
            with self.subTest(fqdn=bad), self.assertRaises(ValueError):
                egress.validate_fqdn(bad)

    def test_rejects_non_https_bool_port_and_bad_purpose_chars(self):
        base = {"fqdn": "mcp.contoso.example", "protocol": "https", "port": 443, "purpose": "Read AVD."}
        for bad in (
            dict(base, protocol="http"),
            dict(base, port=True),
            dict(base, port=80),
            dict(base, port=64001),
            dict(base, purpose="   "),
            dict(base, purpose="line\nbreak"),
            dict(base, purpose="del\x7fchar"),
            dict(base, purpose="c1\x85char"),
            dict(base, purpose="bidi\u202echar"),
            dict(base, extra="nope"),
        ):
            with self.subTest(rule=bad), self.assertRaises(ValueError):
                egress.validate_egress_rule(bad)

    def test_image_digest_pinning(self):
        good = f"Contoso.Azurecr.IO/avd/hosts-agent@{VALID_DIGEST}"
        self.assertEqual(egress.validate_image_digest_ref(good), f"contoso.azurecr.io/avd/hosts-agent@{VALID_DIGEST}")
        self.assertEqual(
            egress.validate_image_digest_ref(f"ghcr.io/avd-ops/avd-swarm@{VALID_DIGEST}"),
            f"ghcr.io/avd-ops/avd-swarm@{VALID_DIGEST}",
        )

        for bad in (
            "contoso.azurecr.io/avd/hosts-agent:latest",
            f"contoso.azurecr.io/avd/hosts-agent:v1@{VALID_DIGEST}",
            f"contoso.azurecr.io/avd/hosts-agent@sha256:{'A' * 64}",
            f"http://contoso.azurecr.io/avd/hosts-agent@{VALID_DIGEST}",
            f"https://contoso.azurecr.io/avd/hosts-agent@{VALID_DIGEST}",
            f"contoso.azurecr.io/avd/../agent@{VALID_DIGEST}",
            f"github.com/org/repo@{VALID_DIGEST}",
            f"contoso.azurecr.io/avd/hosts-agent@{VALID_DIGEST}\n",
            f"hosts-agent@{VALID_DIGEST}",
        ):
            with self.subTest(image=bad), self.assertRaises(ValueError):
                egress.validate_image_digest_ref(bad)


if __name__ == "__main__":
    unittest.main()
