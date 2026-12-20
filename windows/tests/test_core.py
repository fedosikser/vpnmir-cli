from __future__ import annotations

import base64
import json
import os
import pathlib
import sys
import unittest

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import vpnmir_core as core  # noqa: E402


class TestVPNMirCore(unittest.TestCase):
    def test_decrypt_config_roundtrip(self) -> None:
        payload = {"outbounds": [{"protocol": "vless", "settings": {"vnext": [{"address": "203.0.113.10", "port": 443}]}}]}
        nonce = os.urandom(12)
        sealed = AESGCM(core.PROFILE_KEY).encrypt(nonce, json.dumps(payload).encode("utf-8"), None)
        ciphertext, tag = sealed[:-16], sealed[-16:]
        server = {
            "id": 42,
            "hash": base64.b64encode(ciphertext).decode("ascii"),
            "iv": base64.b64encode(nonce).decode("ascii"),
            "tag": base64.b64encode(tag).decode("ascii"),
        }
        decrypted = core.decrypt_config(server)
        self.assertEqual(decrypted["outbounds"][0]["protocol"], "vless")

    def test_ensure_socks_inbound_adds_default(self) -> None:
        cfg, host, port = core.ensure_socks_inbound({"outbounds": [{"protocol": "vless"}]})
        self.assertEqual(host, "127.0.0.1")
        self.assertEqual(port, 10808)
        self.assertEqual(cfg["inbounds"][0]["protocol"], "socks")

    def test_ensure_socks_inbound_preserves_existing(self) -> None:
        orig = {"inbounds": [{"protocol": "socks", "listen": "0.0.0.0", "port": 1080}], "outbounds": []}
        _cfg, host, port = core.ensure_socks_inbound(orig)
        self.assertEqual(host, "127.0.0.1")
        self.assertEqual(port, 1080)

    def test_extract_bypass_ipv4s(self) -> None:
        cfg = {
            "outbounds": [
                {
                    "protocol": "vless",
                    "settings": {"vnext": [{"address": "203.0.113.10", "port": 443}]},
                },
                {
                    "protocol": "wireguard",
                    "settings": {"peers": [{"endpoint": "198.51.100.7:51820"}]},
                },
                {"protocol": "freedom", "settings": {}},
            ]
        }
        ips = core.extract_bypass_ipv4s(cfg, server={"ip": "192.0.2.5"}, extra_hosts=())
        self.assertEqual(ips, ["192.0.2.5", "198.51.100.7", "203.0.113.10"])

    def test_parse_connect_args(self) -> None:
        self.assertEqual(core.parse_connect_args(["BY", "--server", "12", "--socks"]), ("BY", 12, False, "socks"))
        self.assertEqual(core.parse_connect_args(["--server", "7"]), (None, 7, False, None))
        self.assertEqual(core.parse_connect_args(["--try-offline", "--tun"]), (None, None, True, "tun"))
        with self.assertRaises(core.CLIError):
            core.parse_connect_args(["--server", "abc"])
        with self.assertRaises(core.CLIError):
            core.parse_connect_args(["--unknown"])

    def test_format_account_lines(self) -> None:
        sample_acc = "1234" + "56789012" + "3456"
        lines = core.format_account_lines(
            {
                "account_number": sample_acc,
                "has_active_access": True,
                "has_unlimited_time_access": True,
                "has_secret_servers_access": True,
                "has_extra_locations_access": False,
                "paid_until": "2027-01-15T12:30:00Z",
            },
            "API VPN MIR",
        )
        text = "\n".join(lines)
        self.assertIn("Активация: активна", text)
        self.assertIn("Дополнительные локации: недоступны", text)
        self.assertIn("1234••••••••3456", text)
        self.assertIn("15.01.2027 12:30", text)


if __name__ == "__main__":
    unittest.main()
