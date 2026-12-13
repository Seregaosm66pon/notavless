"""
Unit and integration test suite for Nota Vless Health Checker & Tester Engine.
"""

from __future__ import annotations

import asyncio
import unittest
from unittest import mock

from checker import (
    NodeCheckResult,
    build_health_report,
    classify_russian_tier,
    classify_tier,
    detect_country_info,
    get_security_tag,
    make_sparkline,
)
from protocols import ParsedConfig, parse_any_proxy_url


class TestCountryDetection(unittest.TestCase):
    def test_russian_remarks(self):
        cases = [
            ("[Ультра] Польша #1 NOTAVLESS", "pl", "🇵🇱", "Польша"),
            ("[Быстрый] Германия #1 NOTAVLESS", "de", "🇩🇪", "Германия"),
            ("[Базовый] Нидерланды #1 NOTAVLESS", "nl", "🇳🇱", "Нидерланды"),
            ("[Базовый] Гондурас #1 NOTAVLESS", "hn", "🇭🇳", "Гондурас"),
            ("[Стандарт] США #4 NOTAVLESS", "us", "🇺🇸", "США"),
            ("[Быстрый] Россия #1 NOTAVLESS", "ru", "🇷🇺", "Россия"),
            ("[Быстрый] Беларусь #1 NOTAVLESS", "by", "🇧🇾", "Беларусь"),
            ("[Базовый] Турция #1 NOTAVLESS", "tr", "🇹🇷", "Турция"),
            ("[Базовый] Албания #1 NOTAVLESS", "al", "🇦🇱", "Албания"),
            ("[Быстрый] Швеция #1 NOTAVLESS", "se", "🇸🇪", "Швеция"),
            ("[Базовый] Финляндия #1 NOTAVLESS", "fi", "🇫🇮", "Финляндия"),
            ("[Базовый] Канада #1 NOTAVLESS", "ca", "🇨🇦", "Канада"),
            ("[Быстрый] Сингапур #1 NOTAVLESS", "sg", "🇸🇬", "Сингапур"),
            ("[Базовый] AU #1 NOTAVLESS", "au", "🇦🇺", "Австралия"),
            ("[Стандарт] Украина #1 NOTAVLESS", "ua", "🇺🇦", "Украина"),
        ]
        for rem, exp_code, exp_flag, exp_name in cases:
            code, flag, name = detect_country_info(rem)
            self.assertEqual(code, exp_code, f"Failed code for {rem}")
            self.assertEqual(flag, exp_flag, f"Failed flag for {rem}")
            self.assertEqual(name, exp_name, f"Failed name for {rem}")

    def test_direct_flag_emojis(self):
        rem = "🇩🇪 Frankfurt High Speed"
        code, flag, name = detect_country_info(rem)
        self.assertEqual(code, "de")
        self.assertEqual(flag, "🇩🇪")
        self.assertEqual(name, "Германия")

    def test_percent_encoded_remarks(self):
        # Russian word "Россия" percent-encoded
        code, flag, name = detect_country_info("%D0%A0%D0%BE%D1%81%D1%81%D0%B8%D1%8F")
        self.assertEqual(code, "ru")
        self.assertEqual(flag, "🇷🇺")
        self.assertEqual(name, "Россия")

        # Percent-encoded German flag %F0%9F%87%A9%F0%9F%87%AA
        code, flag, name = detect_country_info("%F0%9F%87%A9%F0%9F%87%AA%20Server")
        self.assertEqual(code, "de")
        self.assertEqual(flag, "🇩🇪")
        self.assertEqual(name, "Германия")

    def test_domain_cues(self):
        code, flag, name = detect_country_info("Node", host="server.de", sni="de2.node.net")
        self.assertEqual(code, "de")
        self.assertEqual(flag, "🇩🇪")


class TestTiersAndSparklines(unittest.TestCase):
    def test_tiers(self):
        self.assertEqual(classify_tier(50.0, True), "⚡ ULTRA")
        self.assertEqual(classify_tier(120.0, True), "🟢 FAST")
        self.assertEqual(classify_tier(250.0, True), "🟡 NORMAL")
        self.assertEqual(classify_tier(450.0, True), "🔴 SLOW")
        self.assertEqual(classify_tier(50.0, False), "💀 DEAD")

    def test_russian_tier_classification(self):
        self.assertEqual(classify_russian_tier(50.0), "Ультра")
        self.assertEqual(classify_russian_tier(120.0), "Быстрый")
        self.assertEqual(classify_russian_tier(250.0), "Стандарт")
        self.assertEqual(classify_russian_tier(450.0), "Базовый")

    def test_sparklines(self):
        # Empty
        self.assertEqual(make_sparkline([]), "───")
        # Constant
        self.assertEqual(make_sparkline([50.0, 50.0]), "▅▅")
        # Ascending
        spark = make_sparkline([10.0, 50.0, 100.0])
        self.assertEqual(len(spark), 3)
        self.assertEqual(spark[0], " ")
        self.assertEqual(spark[-1], "█")


class TestSecurityTag(unittest.TestCase):
    def test_reality_vision(self):
        cfg = ParsedConfig(
            protocol="vless",
            uuid="1234",
            host="1.2.3.4",
            port=443,
            remark="test",
            security="reality",
            network_type="tcp",
            path="",
            host_header="",
            sni="google.com",
            alpn="",
            fingerprint="chrome",
            public_key="abc",
            short_id="12",
            raw_url="vless://1234@1.2.3.4:443?security=reality&flow=xtls-rprx-vision",
            flow="xtls-rprx-vision",
        )
        tag = get_security_tag(cfg)
        self.assertEqual(tag, "Reality (XTLS-Vision)")

    def test_tls(self):
        cfg = ParsedConfig(
            protocol="trojan",
            uuid="pass",
            host="1.2.3.4",
            port=443,
            remark="test",
            security="tls",
            network_type="tcp",
            path="",
            host_header="",
            sni="google.com",
            alpn="",
            fingerprint="",
            public_key="",
            short_id="",
            raw_url="trojan://pass@1.2.3.4:443",
        )
        tag = get_security_tag(cfg)
        self.assertEqual(tag, "TLS 1.3")


class TestReportGeneration(unittest.TestCase):
    def test_build_report(self):
        cfg = ParsedConfig(
            protocol="vless",
            uuid="1234",
            host="1.2.3.4",
            port=443,
            remark="[Ультра] Германия #1",
            security="reality",
            network_type="tcp",
            path="",
            host_header="",
            sni="test.com",
            alpn="",
            fingerprint="",
            public_key="",
            short_id="",
            raw_url="vless://...",
        )
        res1 = NodeCheckResult(
            config=cfg,
            alive=True,
            latency_ms=45.0,
            tls_ok=True,
            country_code="de",
            country_flag="🇩🇪",
            country_name="Германия",
            quality_tier="⚡ ULTRA",
            jitter_ms=1.2,
            security_tag="Reality (XTLS-Vision)",
            sparkline=" █",
        )
        res2 = NodeCheckResult(
            config=cfg,
            alive=False,
            latency_ms=9999.0,
            tls_ok=False,
            country_code="de",
            country_flag="🇩🇪",
            country_name="Германия",
            quality_tier="💀 DEAD",
            error_msg="Timeout",
        )
        res1.http_ok = True
        res1.http_delay_ms = 115.0
        rep = build_health_report([res1, res2])
        self.assertEqual(rep["total"], 2)
        self.assertEqual(rep["alive"], 1)
        self.assertEqual(rep["dead"], 1)
        self.assertEqual(rep["success_rate_pct"], 50.0)
        self.assertEqual(rep["min_ping_ms"], 45.0)
        self.assertEqual(rep["avg_ping_ms"], 45.0)
        self.assertEqual(rep["tiers"]["ultra"], 1)
        self.assertEqual(len(rep["fastest_nodes"]), 1)
        self.assertIn("http_verified", rep)
        self.assertEqual(rep["http_verified"], 1)


class TestExecutableLocators(unittest.TestCase):
    def test_find_sing_box_behavior(self):
        from checker import find_sing_box_executable
        import unittest.mock as mock

        sb = find_sing_box_executable()
        if sb is not None:
            self.assertTrue(len(sb) > 0)

        with mock.patch("os.path.isfile", return_value=False), mock.patch("shutil.which", return_value=None):
            self.assertIsNone(find_sing_box_executable())

        with mock.patch.dict("os.environ", {"SING_BOX_PATH": "/custom/sing-box"}):
            with mock.patch("os.path.isfile", side_effect=lambda p: p == "/custom/sing-box"):
                self.assertEqual(find_sing_box_executable(), "/custom/sing-box")

    def test_find_xray_behavior(self):
        from checker import find_xray_executable
        import unittest.mock as mock

        xr = find_xray_executable()
        if xr is not None:
            self.assertTrue(len(xr) > 0)

        with mock.patch("os.path.isfile", return_value=False), mock.patch("shutil.which", return_value=None):
            self.assertIsNone(find_xray_executable())

        with mock.patch.dict("os.environ", {"XRAY_PATH": "/custom/xray"}):
            with mock.patch("os.path.isfile", side_effect=lambda p: p == "/custom/xray"):
                self.assertEqual(find_xray_executable(), "/custom/xray")


class TestHttpProbeStructures(unittest.TestCase):
    def test_node_result_http_fields(self):
        cfg = ParsedConfig(
            protocol="vless",
            uuid="1234",
            host="1.2.3.4",
            port=443,
            remark="test",
            security="reality",
            network_type="tcp",
            path="",
            host_header="",
            sni="google.com",
            alpn="",
            fingerprint="",
            public_key="",
            short_id="",
            raw_url="vless://...",
        )
        res = NodeCheckResult(
            config=cfg,
            alive=True,
            latency_ms=50.0,
            tls_ok=True,
            country_code="de",
            country_flag="🇩🇪",
            country_name="Германия",
            quality_tier="⚡ ULTRA",
            http_ok=True,
            http_delay_ms=145.0,
            http_probe_msg="204 OK",
        )
        self.assertTrue(res.http_ok)
        self.assertEqual(res.http_delay_ms, 145.0)
        self.assertIn("[HTTP ✔]", res.display_tag)


class TestConfigParsing(unittest.TestCase):
    def test_secret_saved_locally_without_echo_or_error_logging(self):
        import io
        import os
        import tempfile
        from pathlib import Path
        import cli
        import config
        import refresh_vless_repo as update

        value = "example:fake_value"
        with (
            tempfile.TemporaryDirectory() as td,
            mock.patch.object(cli, "REPO_ROOT", Path(td)),
            mock.patch.dict(os.environ),
            mock.patch.object(config, "TG_NOTIFY_TOKEN", ""),
            mock.patch.object(update, "TG_NOTIFY_TOKEN", ""),
            mock.patch("builtins.input", return_value="3"),
            mock.patch("getpass.getpass", return_value=value),
            mock.patch("sys.stdout", new_callable=io.StringIO) as output,
        ):
            cli.cmd_config()
            self.assertEqual((Path(td) / ".env").read_text().strip(), "TG_NOTIFY_TOKEN=" + value)
            self.assertNotIn(value, output.getvalue())
            self.assertEqual(update._sanitize_error(value + " example%3Afake_value"), "[REDACTED] [REDACTED]")

    def test_subscription_sources_preserved(self):
        import tempfile
        from pathlib import Path
        import contributors

        urls = [
            "https://example.org/a?access_key=example",
            "https://example.org/a?url=x%3Ftoken%3Dexample",
            "https://example.org/sub/example12345",
            "https://example.org/data?alt=media&key=example",
        ]
        bot_url = "https://example.org/bot123456789%3A" + "x" * 35
        with tempfile.TemporaryDirectory() as td, mock.patch.object(
            contributors, "CONTRIBUTIONS_FILE", Path(td) / "contributions.json"
        ):
            path = Path(td) / "sources.txt"
            path.write_text("\n".join(urls + [bot_url]), encoding="utf-8")
            items = contributors.read_sources_with_contributors(path)
            self.assertEqual([url for url, _ in items], urls)

    def test_no_bot_token_in_public_files(self):
        import re
        from pathlib import Path
        root = Path(__file__).parent
        for name in ("config.py", "README.md", ".github/workflows/update.yml", "sources.txt", "contributions.json"):
            data = (root / name).read_bytes()
            if re.search(rb"\d{7,13}:[\w-]{30,}", data):
                self.fail(f"Potential hardcoded credential in {name}")

    def test_env_empty_and_default_helpers(self):
        import os
        from config import _get_bool, _get_float, _get_int, _get_str

        # Empty string handling
        os.environ["TEST_EMPTY"] = ""
        self.assertEqual(_get_str("TEST_EMPTY", "default_val"), "default_val")
        self.assertEqual(_get_int("TEST_EMPTY", 42), 42)
        self.assertEqual(_get_float("TEST_EMPTY", 3.14), 3.14)
        self.assertTrue(_get_bool("TEST_EMPTY", True))
        self.assertFalse(_get_bool("TEST_EMPTY", False))

        # Whitespace handling
        os.environ["TEST_WS"] = "   "
        self.assertEqual(_get_str("TEST_WS", "fallback"), "fallback")
        self.assertEqual(_get_int("TEST_WS", 10), 10)
        self.assertEqual(_get_float("TEST_WS", 1.5), 1.5)

        # Malformed handling
        os.environ["TEST_BAD_NUM"] = "not_a_number"
        self.assertEqual(_get_int("TEST_BAD_NUM", 99), 99)
        self.assertEqual(_get_float("TEST_BAD_NUM", 9.9), 9.9)

        # Valid values
        os.environ["TEST_VALID_INT"] = " 123 "
        self.assertEqual(_get_int("TEST_VALID_INT", 0), 123)
        os.environ["TEST_VALID_FLOAT"] = " 4.56 "
        self.assertEqual(_get_float("TEST_VALID_FLOAT", 0.0), 4.56)
        os.environ["TEST_VALID_BOOL"] = "false"
        self.assertFalse(_get_bool("TEST_VALID_BOOL", True))

    def test_config_import_with_gh_actions_empty_secrets(self):
        import os
        import importlib
        import config

        orig_env = os.environ.copy()
        try:
            # Simulate GitHub Actions runner with empty secrets
            os.environ["TG_API_ID"] = ""
            os.environ["TG_API_HASH"] = ""
            os.environ["TG_SESSION_STRING"] = ""
            os.environ["VPN_SOURCE_CHANNELS"] = ""
            os.environ["TG_BOT_TOKEN"] = ""
            os.environ["TG_NOTIFY_TOKEN"] = ""
            os.environ["TG_NOTIFY_CHANNEL"] = ""

            reloaded_config = importlib.reload(config)
            self.assertEqual(reloaded_config.TG_API_ID, 0)
            self.assertEqual(reloaded_config.TG_API_HASH, "")
            self.assertEqual(reloaded_config.TG_BOT_TOKEN, "")
            self.assertEqual(reloaded_config.TG_NOTIFY_TOKEN, "")
            self.assertEqual(reloaded_config.TG_NOTIFY_CHANNEL, "@notavless")
            self.assertEqual(reloaded_config.VPN_SOURCE_CHANNELS, [])
        finally:
            os.environ.clear()
            os.environ.update(orig_env)
            importlib.reload(config)


class TestProtocolParsing(unittest.TestCase):
    def test_vless_parsing_reality(self):
        from protocols import parse_vless_url

        url = (
            "vless://98765432-1234-1234-1234-123456789abc@198.51.100.1:443"
            "?security=reality&sni=dl.google.com&fp=chrome&pbk=fakePub123&sid=1234"
            "&type=tcp&flow=xtls-rprx-vision#%F0%9F%87%A9%F0%9F%87%AA%20Frankfurt"
        )
        cfg = parse_vless_url(url, added_by="@tester")
        self.assertIsNotNone(cfg)
        self.assertEqual(cfg.protocol, "vless")
        self.assertEqual(cfg.uuid, "98765432-1234-1234-1234-123456789abc")
        self.assertEqual(cfg.host, "198.51.100.1")
        self.assertEqual(cfg.port, 443)
        self.assertEqual(cfg.security, "reality")
        self.assertEqual(cfg.sni, "dl.google.com")
        self.assertEqual(cfg.fingerprint, "chrome")
        self.assertEqual(cfg.public_key, "fakePub123")
        self.assertEqual(cfg.short_id, "1234")
        self.assertEqual(cfg.flow, "xtls-rprx-vision")
        self.assertEqual(cfg.remark, "🇩🇪 Frankfurt")
        self.assertEqual(cfg.added_by, "@tester")

    def test_vless_rejections(self):
        from protocols import parse_vless_url
        from checker import build_sing_box_outbound, build_xray_outbound
        from protocols import ParsedConfig

        # Invalid port
        self.assertIsNone(parse_vless_url("vless://user@host:0"))
        self.assertIsNone(parse_vless_url("vless://user@host:99999"))
        # Iranian host & Iranian SNI
        self.assertIsNone(parse_vless_url("vless://98765432-1234-1234-1234-123456789abc@server.ir:443"))
        self.assertIsNone(parse_vless_url("vless://98765432-1234-1234-1234-123456789abc@1.2.3.4:443?security=tls&sni=node.soft10.ir"))
        # Truncated / corrupt transport (e.g. ellipsis '…')
        self.assertIsNone(parse_vless_url("vless://98765432-1234-1234-1234-123456789abc@1.2.3.4:443?type=…&security=reality&pbk=abc"))
        # Spam query filter (case-insensitive)
        self.assertIsNone(parse_vless_url("vless://98765432-1234-1234-1234-123456789abc@server.com:443?fear_config=1"))
        self.assertIsNone(parse_vless_url("vless://98765432-1234-1234-1234-123456789abc@server.com:443?path=/?VPsave"))
        # Outbound builder guards against unknown transport
        bad_cfg = ParsedConfig(
            protocol="vless", uuid="u1", host="1.2.3.4", port=443,
            remark="bad", security="reality", network_type="…", path="",
            host_header="", sni="s.com", alpn="", fingerprint="chrome",
            public_key="abc", short_id="", raw_url="vless://...",
        )
        self.assertIsNone(build_sing_box_outbound(bad_cfg))
        self.assertIsNone(build_xray_outbound(bad_cfg))

    def test_trojan_parsing(self):
        from protocols import parse_trojan_url

        url = "trojan://mypassword@example.com:443?security=tls&sni=example.com#MyTrojan"
        cfg = parse_trojan_url(url)
        self.assertIsNotNone(cfg)
        self.assertEqual(cfg.protocol, "trojan")
        self.assertEqual(cfg.uuid, "mypassword")
        self.assertEqual(cfg.host, "example.com")
        self.assertEqual(cfg.port, 443)
        self.assertEqual(cfg.sni, "example.com")
        self.assertEqual(cfg.remark, "MyTrojan")

    def test_hysteria2_parsing(self):
        from protocols import parse_hysteria2_url

        url1 = "hysteria2://myauth@example.com:8443?sni=example.com#Hy2Node"
        cfg1 = parse_hysteria2_url(url1)
        self.assertIsNotNone(cfg1)
        self.assertEqual(cfg1.protocol, "hysteria2")
        self.assertEqual(cfg1.uuid, "myauth")
        self.assertEqual(cfg1.port, 8443)

        url2 = "hy2://myauth@example.com:8443?sni=example.com#Hy2Node"
        cfg2 = parse_hysteria2_url(url2)
        self.assertIsNotNone(cfg2)
        self.assertEqual(cfg2.protocol, "hysteria2")

    def test_extract_and_sanitize_urls(self):
        from protocols import extract_all_proxy_urls

        raw_text = (
            "Here are configs:\n"
            "*vless://98765432-1234-1234-1234-123456789abc@1.2.3.4:443?security=reality#Node1*\n"
            "_trojan://pass@5.6.7.8:443?security=tls#Node2_\n"
            "hy2://pass@9.10.11.12:443#Node3,\n"
        )
        urls = extract_all_proxy_urls(raw_text)
        self.assertEqual(len(urls), 3)
        self.assertFalse(urls[0].endswith("*"))
        self.assertFalse(urls[1].endswith("_"))
        self.assertFalse(urls[2].endswith(","))

    def test_decode_base64_subscription(self):
        import base64
        from protocols import decode_maybe_base64

        plain = "vless://98765432-1234-1234-1234-123456789abc@1.2.3.4:443?security=reality#Test\n"
        b64 = base64.b64encode(plain.encode("utf-8")).decode("ascii")
        decoded = decode_maybe_base64(b64)
        self.assertIn("vless://", decoded)


class TestDeduplicationAndNormalization(unittest.TestCase):
    def test_dedupe_configs(self):
        from refresh_vless_repo import dedupe_configs
        from protocols import ParsedConfig

        cfg1 = ParsedConfig(
            protocol="vless", uuid="u1", host="1.1.1.1", port=443,
            remark="r1", security="reality", network_type="tcp", path="",
            host_header="", sni="s1", alpn="", fingerprint="", public_key="",
            short_id="", raw_url="vless://u1@1.1.1.1:443",
        )
        cfg2 = ParsedConfig(
            protocol="vless", uuid="u2", host="1.1.1.1", port=443,
            remark="r2", security="reality", network_type="tcp", path="",
            host_header="", sni="s1", alpn="", fingerprint="", public_key="",
            short_id="", raw_url="vless://u2@1.1.1.1:443",
        )
        cfg3 = ParsedConfig(
            protocol="vless", uuid="u3", host="1.1.1.1", port=443,
            remark="r3", security="reality", network_type="tcp", path="",
            host_header="", sni="s1", alpn="", fingerprint="", public_key="",
            short_id="", raw_url="vless://u3@1.1.1.1:443",
        )
        # Duplicate of cfg1
        dup = ParsedConfig(
            protocol="vless", uuid="u1", host="1.1.1.1", port=443,
            remark="r1_diff_remark", security="reality", network_type="tcp", path="",
            host_header="", sni="s1", alpn="", fingerprint="", public_key="",
            short_id="", raw_url="vless://u1@1.1.1.1:443",
        )

        deduped = dedupe_configs([cfg1, dup, cfg2, cfg3], max_per_host_port=2)
        # Exact duplicate filtered out, and max_per_host_port limits total to 2
        self.assertEqual(len(deduped), 2)
        self.assertEqual(deduped[0].uuid, "u1")
        self.assertEqual(deduped[1].uuid, "u2")

    def test_normalize_urls_sni_injection(self):
        from refresh_vless_repo import normalize_urls
        from protocols import ParsedConfig

        cfg = ParsedConfig(
            protocol="vless", uuid="u1", host="1.2.3.4", port=443,
            remark="[Ультра] Германия #1 NOTAVLESS", security="reality", network_type="tcp",
            path="", host_header="", sni="sni.example.com", alpn="", fingerprint="",
            public_key="", short_id="", raw_url="vless://u1@1.2.3.4:443?type=tcp",
        )
        normalized = normalize_urls([cfg])
        self.assertEqual(len(normalized), 1)
        self.assertIn("sni=sni.example.com", normalized[0])
        self.assertIn("NOTAVLESS", normalized[0])

    def test_split_lte_wifi(self):
        from refresh_vless_repo import split_lte_wifi
        from protocols import ParsedConfig

        lte_cfg = ParsedConfig(
            protocol="vless", uuid="u1", host="1.2.3.4", port=443,
            remark="Megafon RU Mobile", security="reality", network_type="tcp",
            path="", host_header="", sni="", alpn="", fingerprint="",
            public_key="", short_id="", raw_url="vless://...",
        )
        wifi_cfg = ParsedConfig(
            protocol="vless", uuid="u2", host="5.6.7.8", port=443,
            remark="Frankfurt Home", security="reality", network_type="tcp",
            path="", host_header="", sni="", alpn="", fingerprint="",
            public_key="", short_id="", raw_url="vless://...",
        )
        lte, wifi = split_lte_wifi([lte_cfg, wifi_cfg])
        self.assertEqual(len(lte), 1)
        self.assertEqual(lte[0].uuid, "u1")
        self.assertEqual(len(wifi), 1)
        self.assertEqual(wifi[0].uuid, "u2")

    def test_select_diverse_fastest_limits_cluster(self):
        from refresh_vless_repo import select_diverse_fastest
        from protocols import ParsedConfig

        cfgs = [
            ParsedConfig(
                protocol="vless", uuid="sameuuid12345678", host=f"198.51.100.{i}", port=443,
                remark="Germany", security="reality", network_type="tcp", path="",
                host_header="", sni="s.com", alpn="", fingerprint="chrome",
                public_key="abc", short_id="", raw_url=f"vless://u@198.51.100.{i}:443",
            )
            for i in range(1, 7)
        ] + [
            ParsedConfig(
                protocol="vless", uuid="otheruuid1234567", host="203.0.113.10", port=443,
                remark="Netherlands", security="reality", network_type="tcp", path="",
                host_header="", sni="n.com", alpn="", fingerprint="chrome",
                public_key="abc", short_id="", raw_url="vless://u2@203.0.113.10:443",
            )
        ]
        lats = {(c.protocol, c.host, c.port): 50.0 for c in cfgs}
        picked = select_diverse_fastest(cfgs, lats, limit=3, max_per_cluster=2)
        self.assertEqual(len(picked), 3)
        hosts = [c.host for c in picked]
        self.assertIn("203.0.113.10", hosts)


class TestGitPublicationLogic(unittest.TestCase):
    def test_push_if_changed_empty(self):
        from refresh_vless_repo import push_if_changed

        status = push_if_changed([])
        self.assertEqual(status, "skip: no changed files")


class TestRKPAndHardcoreIntegration(unittest.TestCase):
    def test_extract_yaml_and_nested_base64_preserves_remarks(self):
        import base64
        from protocols import extract_all_proxy_urls

        raw_vless = "vless://11111111-1111-1111-1111-111111111111@198.51.100.7:443?security=reality&sni=google.com&pbk=abc&type=tcp#Super%20RU%20Node"
        b64_payload = base64.b64encode(raw_vless.encode("utf-8")).decode("ascii")
        urls = extract_all_proxy_urls(b64_payload)
        self.assertTrue(any("#Super%20RU%20Node" in u for u in urls), urls)

        clash_yaml = (
            "proxies:\n"
            "  - name: Berlin Reality\n"
            "    type: vless\n"
            "    server: 203.0.113.55\n"
            "    port: 443\n"
            "    uuid: 22222222-2222-2222-2222-222222222222\n"
            "    tls: true\n"
            "    servername: ya.ru\n"
            "    reality-opts:\n"
            "      public-key: pub123\n"
            "      short-id: ab12\n"
        )
        yaml_urls = extract_all_proxy_urls(clash_yaml)
        self.assertTrue(any("203.0.113.55:443" in u and "Berlin" in u for u in yaml_urls), yaml_urls)

    def test_whitelist_asn_detection(self):
        from checker import is_whitelist_asn, load_whitelist_asns

        asns = load_whitelist_asns()
        self.assertGreater(len(asns), 100)
        hit, org = is_whitelist_asn("AS9123 Timeweb Ltd.")
        self.assertTrue(hit)
        self.assertIn("Timeweb", org)
        miss, _ = is_whitelist_asn("AS15169 Google LLC")
        self.assertFalse(miss)

    def test_compute_node_grade(self):
        from checker import NodeCheckResult, compute_node_grade
        from protocols import ParsedConfig

        cfg = ParsedConfig(
            protocol="vless", uuid="u1", host="198.51.100.1", port=443,
            remark="DE", security="reality", network_type="tcp",
            path="", host_header="", sni="google.com", alpn="", fingerprint="chrome",
            public_key="abc", short_id="", raw_url="vless://...",
        )
        s_plus = NodeCheckResult(
            config=cfg, alive=True, latency_ms=45.0, tls_ok=True,
            country_code="de", country_flag="🇩🇪", country_name="Германия",
            quality_tier="⚡ ULTRA", http_ok=True, http_delay_ms=110.0,
            speed_mbps=42.0, multi_ok=3, multi_total=3, wl_asn=True,
        )
        self.assertEqual(compute_node_grade(s_plus), "🏆 S+")

        dead = NodeCheckResult(
            config=cfg, alive=False, latency_ms=9999.0, tls_ok=False,
            country_code="xx", country_flag="🌐", country_name="Неизвестно",
            quality_tier="💀 DEAD",
        )
        self.assertEqual(compute_node_grade(dead), "💀 D")

    def test_select_sources_for_run_rotation(self):
        from refresh_vless_repo import _select_sources_for_run

        items = [("https://priority.example/1.txt", "@serega")] + [
            (f"https://rkp.example/{i}.txt", "@RKP_channel") for i in range(500)
        ]
        priority, bulk = _select_sources_for_run(items, max_bulk_per_run=50)
        self.assertEqual(priority, [("https://priority.example/1.txt", "@serega")])
        self.assertEqual(len(bulk), 50)
        all_priority, all_bulk = _select_sources_for_run(items, max_bulk_per_run=0)
        self.assertEqual(len(all_priority), 1)
        self.assertEqual(len(all_bulk), 500)


class TestOutboundValidationAndSchemaHardening(unittest.TestCase):
    VALID_UUID = "501a2da5-cb22-4a3f-915e-e3b821d1d62d"
    VALID_PBK = "W-9zyiOq287RtXVTZlTFbSDJ0Mx8joyBLJoA7ZE7eBw"

    def test_xray_and_singbox_reject_malformed_fields(self):
        from checker import build_sing_box_outbound, build_xray_outbound
        from protocols import ParsedConfig

        # Reality over WebSocket is rejected by Xray 26
        ws_reality = ParsedConfig(
            protocol="vless", uuid=self.VALID_UUID, host="198.51.100.1", port=443,
            remark="bad", security="reality", network_type="ws",
            path="/ws", host_header="", sni="google.com", alpn="", fingerprint="chrome",
            public_key=self.VALID_PBK, short_id="1234", raw_url="vless://...",
        )
        self.assertIsNone(build_xray_outbound(ws_reality))

        # Invalid Reality public key (not 32 bytes) rejected by both cores
        bad_pbk = ParsedConfig(
            protocol="vless", uuid=self.VALID_UUID, host="198.51.100.1", port=443,
            remark="bad", security="reality", network_type="tcp",
            path="", host_header="", sni="google.com", alpn="", fingerprint="chrome",
            public_key="abc", short_id="1234", raw_url="vless://...",
        )
        self.assertIsNone(build_xray_outbound(bad_pbk))
        self.assertIsNone(build_sing_box_outbound(bad_pbk))

        # Odd-length or non-hex short_id rejected by both cores
        bad_sid = ParsedConfig(
            protocol="vless", uuid=self.VALID_UUID, host="198.51.100.1", port=443,
            remark="bad", security="reality", network_type="tcp",
            path="", host_header="", sni="google.com", alpn="", fingerprint="chrome",
            public_key=self.VALID_PBK, short_id="abc", raw_url="vless://...",
        )
        self.assertIsNone(build_xray_outbound(bad_sid))
        self.assertIsNone(build_sing_box_outbound(bad_sid))

        # Non-UUID rejected on VLESS
        bad_uuid = ParsedConfig(
            protocol="vless", uuid="not-a-valid-uuid", host="198.51.100.1", port=443,
            remark="bad", security="tls", network_type="ws",
            path="/", host_header="", sni="example.com", alpn="", fingerprint="chrome",
            public_key="", short_id="", raw_url="vless://...",
        )
        self.assertIsNone(build_xray_outbound(bad_uuid))
        self.assertIsNone(build_sing_box_outbound(bad_uuid))

        # Legacy h2/http routes cleanly to sing-box (not Xray 26)
        h2_cfg = ParsedConfig(
            protocol="vless", uuid=self.VALID_UUID, host="198.51.100.1", port=443,
            remark="h2", security="tls", network_type="h2",
            path="/h2", host_header="cdn.example.com", sni="cdn.example.com", alpn="", fingerprint="chrome",
            public_key="", short_id="", raw_url="vless://...",
        )
        self.assertIsNone(build_xray_outbound(h2_cfg))
        sb_h2 = build_sing_box_outbound(h2_cfg)
        self.assertIsNotNone(sb_h2)
        self.assertEqual(sb_h2["transport"]["type"], "http")

    def test_valid_xhttp_ws_and_singbox_alpn_defaults(self):
        from checker import build_sing_box_outbound, build_xray_outbound
        from protocols import parse_vless_url

        xhttp_url = (
            f"vless://{self.VALID_UUID}@198.51.100.2:443?type=xhttp&security=reality"
            f"&pbk={self.VALID_PBK}&sid=ab12&sni=yandex.ru&host=yandex.ru&path=%2Fxh"
            f"&mode=packet-up&spx=%2F&extra=%7B%22scMaxEachPostBytes%22%3A1000000%7D#XHTTP"
        )
        cfg = parse_vless_url(xhttp_url)
        self.assertIsNotNone(cfg)
        self.assertEqual(cfg.spider_x, "/")
        xob = build_xray_outbound(cfg)
        self.assertIsNotNone(xob)
        xh_set = xob["streamSettings"]["xhttpSettings"]
        self.assertEqual(xh_set["mode"], "packet-up")
        self.assertEqual(xh_set["extra"]["scMaxEachPostBytes"], 1000000)
        self.assertEqual(xob["streamSettings"]["realitySettings"]["spiderX"], "/")

        ws_url = f"vless://{self.VALID_UUID}@198.51.100.3:443?type=ws&security=tls&sni=example.com&host=ws.example.com&path=%2Fchat#WS"
        ws_cfg = parse_vless_url(ws_url)
        self.assertIsNotNone(ws_cfg)
        sb_ws = build_sing_box_outbound(ws_cfg)
        self.assertEqual(sb_ws["tls"]["alpn"], ["http/1.1"])
        xr_ws = build_xray_outbound(ws_cfg)
        self.assertEqual(xr_ws["streamSettings"]["wsSettings"]["host"], "ws.example.com")


class TestSniSanitizationAndExtras(unittest.TestCase):
    def test_garbage_sni_and_host_rejected(self):
        from protocols import parse_hysteria2_url, parse_trojan_url

        self.assertIsNone(parse_hysteria2_url("hy2://pass@198.51.100.1:443?sni=https%3A%2F%2Ft.me%2FWangCai2"))
        self.assertIsNone(parse_hysteria2_url("hy2://pass@198.51.100.1:443?sni=https%3A"))
        self.assertIsNone(parse_hysteria2_url("hy2://pass@198.51.100.1:443?sni=127.0.0.1"))
        tr = parse_trojan_url("trojan://mypass@198.51.100.1:443?security=tls&host=cdn.example.com.&sni=cdn.example.com#OK")
        self.assertIsNotNone(tr)
        self.assertEqual(tr.host_header, "cdn.example.com")

    def test_contributors_bulk_stats_preserved(self):
        import json
        import tempfile
        import unittest.mock as mock
        from pathlib import Path
        import contributors

        with tempfile.TemporaryDirectory() as td:
            cpath = Path(td) / "contributions.json"
            cpath.write_text(
                json.dumps({
                    "version": 1,
                    "contributors": {"@serega": 2, "@RKP_channel": 8973},
                    "sources": [{"url": "https://a.example/1.txt", "added_by": "@serega"}],
                    "custom_nodes": [{"raw_url": "vless://1", "added_by": "@serega"}],
                }),
                encoding="utf-8",
            )
            with mock.patch.object(contributors, "CONTRIBUTIONS_FILE", cpath):
                stats = contributors.get_contributor_stats()
                self.assertEqual(stats["@RKP_channel"], 8973)
                self.assertEqual(stats["@serega"], 2)

    def test_grade_loss_penalty_and_html_json_export(self):
        import json
        import tempfile
        from pathlib import Path
        from checker import NodeCheckResult, build_health_report, compute_node_grade, format_unblock_summary
        from protocols import ParsedConfig
        from tester import export_html_report, export_json_report

        cfg = ParsedConfig(
            protocol="vless", uuid="501a2da5-cb22-4a3f-915e-e3b821d1d62d", host="198.51.100.5", port=443,
            remark="<script>alert(1)</script>", security="reality", network_type="tcp",
            path="", host_header="", sni="yandex.ru", alpn="", fingerprint="chrome",
            public_key="W-9zyiOq287RtXVTZlTFbSDJ0Mx8joyBLJoA7ZE7eBw", short_id="1234",
            raw_url="vless://501a2da5-cb22-4a3f-915e-e3b821d1d62d@198.51.100.5:443?security=reality",
        )
        lossy = NodeCheckResult(
            config=cfg, alive=True, latency_ms=45.0, tls_ok=True,
            country_code="de", country_flag="🇩🇪", country_name="Германия",
            quality_tier="⚡ ULTRA", http_ok=True, http_delay_ms=110.0,
            http_loss_pct=60.0, speed_mbps=42.0, multi_ok=3, multi_total=3, wl_asn=True,
            unblock_map={"CF": True, "YT": True, "DC": True, "TG": False, "GH": True},
        )
        self.assertNotEqual(compute_node_grade(lossy), "🏆 S+")
        summary = format_unblock_summary(lossy)
        self.assertIn("YouTube", summary)
        self.assertIn("Discord", summary)
        self.assertIn("WL-ASN", summary)

        rep = build_health_report([lossy])
        with tempfile.TemporaryDirectory() as td:
            hp = export_html_report([lossy], rep, Path(td) / "rep.html", source_label="test")
            jp = export_json_report([lossy], rep, Path(td) / "rep.json", source_label="test")
            html_txt = hp.read_text(encoding="utf-8")
            self.assertNotIn("<script>alert(1)</script>", html_txt)
            self.assertIn("198.51.100.5", html_txt)
            self.assertIn("YT", html_txt)
            jdata = json.loads(jp.read_text(encoding="utf-8"))
            self.assertEqual(jdata["all_nodes"][0]["http_loss_pct"], 60.0)

    def test_sni_dpi_bypass_diagnosis_with_local_mock_server(self):
        from checker import probe_sni_dpi_bypass

        async def _run():
            async def handle(reader, writer):
                try:
                    data = await asyncio.wait_for(reader.read(512), timeout=1.0)
                    if b"yandex.ru" in data:
                        writer.write(b"\x16\x03\x03\x00\x05hello")
                        await writer.drain()
                    # For blocked.example, close immediately (EOF/drop)
                except Exception:
                    pass
                finally:
                    writer.close()

            srv = await asyncio.start_server(handle, "127.0.0.1", 0)
            port = srv.sockets[0].getsockname()[1]
            async with srv:
                status, msg = await probe_sni_dpi_bypass("127.0.0.1", port, "blocked.example", timeout=1.5)
                self.assertEqual(status, "sni_dpi_blocked")
                self.assertIn("yandex.ru", msg)

        asyncio.run(_run())

    def test_cli_imports_and_commands(self):
        import cli
        self.assertTrue(hasattr(cli, "json"))
        self.assertTrue(hasattr(cli, "subprocess"))
        self.assertTrue(callable(cli.cmd_hunt))
        self.assertTrue(callable(cli.cmd_test))


class TestBoostedHardeningAndDiagnostics(unittest.TestCase):
    VALID_UUID = "501a2da5-cb22-4a3f-915e-e3b821d1d62d"
    VALID_PBK = "W-9zyiOq287RtXVTZlTFbSDJ0Mx8joyBLJoA7ZE7eBw"

    def test_xray_extra_float_coercion_and_flow_pin_guards(self):
        import json
        from checker import build_sing_box_outbound, build_xray_outbound
        from protocols import ParsedConfig

        xhttp_floats = ParsedConfig(
            protocol="vless", uuid=self.VALID_UUID, host="198.51.100.1", port=443,
            remark="xf", security="tls", network_type="xhttp", path="/x", host_header="a.com",
            sni="a.com", alpn="", fingerprint="chrome", public_key="", short_id="",
            raw_url="vless://...",
            extra=json.dumps({"xmux": {"cMaxReuseTimes": 0.0, "maxConnections": 3.0}}),
            pin_sha256="not-hex-pin",
        )
        xob = build_xray_outbound(xhttp_floats)
        self.assertIsNotNone(xob)
        xmux = xob["streamSettings"]["xhttpSettings"]["extra"]["xmux"]
        self.assertIs(type(xmux["cMaxReuseTimes"]), int)
        self.assertEqual(xmux["maxConnections"], 3)
        self.assertNotIn("pinnedPeerCertSha256", xob["streamSettings"]["tlsSettings"])

        # Legacy xtls-rprx-direct stripped, xtls-rprx-vision-udp443 kept, valid sha256 normalized
        legacy_flow = ParsedConfig(
            protocol="vless", uuid=self.VALID_UUID, host="198.51.100.1", port=443,
            remark="lf", security="tls", network_type="tcp", path="", host_header="",
            sni="a.com", alpn="", fingerprint="chrome", public_key="", short_id="",
            raw_url="vless://...", flow="xtls-rprx-direct",
            pin_sha256="AB:CD:" + "01" * 30,
        )
        xob2 = build_xray_outbound(legacy_flow)
        self.assertNotIn("flow", xob2["settings"]["vnext"][0]["users"][0])
        self.assertEqual(
            xob2["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"],
            "abcd" + "01" * 30,
        )

        # Hysteria2 missing obfs_password or unsupported obfs omits obfs block cleanly
        hy2_bad = ParsedConfig(
            protocol="hysteria2", uuid="authpass", host="198.51.100.2", port=8443,
            remark="hy", security="tls", network_type="udp", path="", host_header="",
            sni="a.com", alpn="", fingerprint="", public_key="", short_id="",
            raw_url="hy2://...", obfs="salamander", obfs_password="",
        )
        sb_hy = build_sing_box_outbound(hy2_bad)
        self.assertIsNotNone(sb_hy)
        self.assertNotIn("obfs", sb_hy)

    def test_partial_unblock_grade_and_full_client_configs(self):
        from checker import NodeCheckResult, build_full_client_configs, compute_node_grade
        from protocols import ParsedConfig

        cfg = ParsedConfig(
            protocol="vless", uuid=self.VALID_UUID, host="198.51.100.1", port=443,
            remark="DE", security="reality", network_type="tcp", path="", host_header="",
            sni="yandex.ru", alpn="", fingerprint="chrome", public_key=self.VALID_PBK,
            short_id="1234", raw_url="vless://...",
        )
        partial = NodeCheckResult(
            config=cfg, alive=True, latency_ms=18.0, tls_ok=True,
            country_code="ru", country_flag="🇷🇺", country_name="Россия",
            quality_tier="⚡ ULTRA", http_ok=True, http_delay_ms=220.0,
            speed_mbps=0.0, multi_ok=3, multi_total=5,
        )
        # 3/5 partial bypass must not receive S+ / S / A
        self.assertEqual(compute_node_grade(partial), "🟢 B")

        four_of_five = NodeCheckResult(
            config=cfg, alive=True, latency_ms=18.0, tls_ok=True,
            country_code="de", country_flag="🇩🇪", country_name="Германия",
            quality_tier="⚡ ULTRA", http_ok=True, http_delay_ms=150.0,
            speed_mbps=20.0, multi_ok=4, multi_total=5,
        )
        self.assertEqual(compute_node_grade(four_of_five), "⚡ A")

        bundle = build_full_client_configs(cfg, socks_port=10808, http_port=10809)
        self.assertIsNotNone(bundle["xray_config"])
        self.assertIsNotNone(bundle["sing_box_config"])
        self.assertEqual(bundle["xray_config"]["inbounds"][0]["port"], 10808)
        self.assertEqual(bundle["sing_box_config"]["inbounds"][1]["listen_port"], 10809)

    def test_verified_pool_and_html_top10_filters_dead_http(self):
        import json
        import re
        import tempfile
        from pathlib import Path
        from checker import NodeCheckResult, build_health_report
        from protocols import ParsedConfig
        from tester import _pick_verified_pool, export_html_report

        nodes = []
        for idx, ok in enumerate((True, True, False, False, False), 1):
            cfg = ParsedConfig(
                protocol="vless", uuid=self.VALID_UUID, host=f"198.51.100.{idx}", port=443,
                remark=f"Node{idx}", security="reality", network_type="tcp", path="",
                host_header="", sni="yandex.ru", alpn="", fingerprint="chrome",
                public_key=self.VALID_PBK, short_id="1234",
                raw_url=f"vless://{self.VALID_UUID}@198.51.100.{idx}:443?security=reality#Node{idx}",
            )
            nodes.append(
                NodeCheckResult(
                    config=cfg, alive=True, latency_ms=20.0 + idx, tls_ok=True,
                    country_code="de", country_flag="🇩🇪", country_name="Германия",
                    quality_tier="⚡ ULTRA", http_ok=ok,
                    http_delay_ms=120.0 if ok else 9999.0,
                    http_probe_msg="5/5" if ok else "Tunnel Timeout",
                    multi_ok=5 if ok else 0, multi_total=5 if ok else 0,
                )
            )
        pool = _pick_verified_pool(nodes)
        self.assertEqual(len(pool), 2)
        rep = build_health_report(nodes)
        with tempfile.TemporaryDirectory() as td:
            hp = export_html_report(
                nodes, rep, Path(td) / "r.html",
                source_label="test",
                direct_baseline={"CF": True, "YT": False, "DC": False, "TG": False, "GH": True},
            )
            txt = hp.read_text(encoding="utf-8")
            m = re.search(r"const TOP10 = (\[.*?\]);", txt)
            self.assertIsNotNone(m)
            top10 = json.loads(m.group(1))
            self.assertEqual(len(top10), 2)
            self.assertIn("Прямая сеть", txt)
            self.assertIn("downloadSub()", txt)

    def test_direct_baseline_unblock_pills_and_round_robin(self):
        import unittest.mock as mock
        from checker import probe_direct_baseline_sync
        from protocols import ParsedConfig
        from tester import _diversify_configs_round_robin, _format_unblock_pills

        pills = _format_unblock_pills({"CF": True, "YT": False, "TG": True})
        self.assertIn("CF✓", pills)
        self.assertIn("YT✗", pills)
        self.assertIn("TG✓", pills)

        class _FakeResp:
            status = 204
            def __enter__(self): return self
            def __exit__(self, *a): return False

        def fake_open(req, timeout=2.5):
            if "telegram" in req.full_url:
                raise TimeoutError("blocked")
            return _FakeResp()

        with mock.patch("checker._LOCAL_OPENER.open", side_effect=fake_open):
            base = probe_direct_baseline_sync(timeout=1.0)
        self.assertTrue(base["CF"])
        self.assertFalse(base["TG"])

        # Round-robin mixes source A (flooded on 1.2.3.x) with source B
        src_a = [
            ParsedConfig("vless", self.VALID_UUID, f"198.51.100.{i}", 443, "", "reality", "tcp", "", "", "a.com", "", "chrome", self.VALID_PBK, "", f"vless://a{i}")
            for i in range(1, 8)
        ]
        src_b = [
            ParsedConfig("trojan", "pass", f"203.0.113.{i}", 443, "", "tls", "tcp", "", "", "b.com", "", "chrome", "", "", f"trojan://b{i}")
            for i in range(1, 4)
        ]
        mixed = _diversify_configs_round_robin([src_a, src_b])
        self.assertEqual(len(mixed), 10)
        self.assertIn("trojan", [c.protocol for c in mixed[:4]])

    def test_measure_throughput_and_exit_ip_fallbacks(self):
        import io
        import json
        from checker import _lookup_exit_ip_via_opener, _measure_throughput_via_opener

        seen_uas = []

        class _SpeedResp:
            status = 200
            def __init__(self): self._buf = io.BytesIO(b"x" * 65536)
            def read(self, n): return self._buf.read(n)
            def __enter__(self): return self
            def __exit__(self, *a): return False

        class _FakeOpenerSpeed:
            def open(self, req, timeout=4.5):
                ua = req.headers.get("User-agent") or req.headers.get("User-Agent") or ""
                seen_uas.append(ua)
                return _SpeedResp()

        ok, mbps, b_read, _, _ = _measure_throughput_via_opener(_FakeOpenerSpeed(), byte_limit=65536, timeout=2.0)
        self.assertTrue(ok)
        self.assertGreater(mbps, 0.0)
        self.assertEqual(b_read, 65536)
        self.assertTrue(any("Mozilla/5.0" in ua for ua in seen_uas))

        class _JsonResp:
            def __init__(self, payload): self._raw = json.dumps(payload).encode("utf-8")
            def read(self): return self._raw
            def __enter__(self): return self
            def __exit__(self, *a): return False

        class _FakeOpenerIp:
            def open(self, req, timeout=3.0):
                if "ip-api.com" in req.full_url:
                    raise TimeoutError("rate limit")
                if "api.ip.sb" in req.full_url:
                    return _JsonResp({"ip": "203.0.113.77", "country_code": "NL", "asn": 12345, "asn_organization": "TestNet"})
                raise RuntimeError("unused")

        ip_ok, ip, c_disp, isp, as_str = _lookup_exit_ip_via_opener(_FakeOpenerIp(), timeout=2.0)
        self.assertTrue(ip_ok)
        self.assertEqual(ip, "203.0.113.77")
        self.assertIn("Нидерланды", c_disp)
        self.assertEqual(isp, "TestNet")
        self.assertIn("AS12345", as_str)


class TestStrictVerification(unittest.TestCase):
    def node(self, password="example"):
        cfg = parse_any_proxy_url(f"trojan://{password}@198.51.100.10:443?security=tls&sni=example.org#Germany")
        self.assertIsNotNone(cfg)
        return NodeCheckResult(cfg, True, 0.6, True, "de", "🇩🇪", "Германия", "⚡ ULTRA")

    def test_no_winners_after_failure_or_precheck_only(self):
        import json
        import tempfile
        from pathlib import Path
        import tester

        failed, pending = self.node("bad"), self.node("pending")
        failed.http_probe_msg = "Tunnel Timeout"
        failed.grade = "🏆 S+"
        nodes = [failed, pending]
        report = build_health_report(nodes)
        self.assertEqual((report["alive"], report["dead"], report["untested"]), (0, 1, 1))
        self.assertEqual(report["success_rate_pct"], 0)
        self.assertEqual(report["fastest_nodes"], [])
        self.assertEqual(tester._pick_verified_pool(nodes), [])
        with tempfile.TemporaryDirectory() as td, mock.patch.object(tester, "REPO_ROOT", Path(td)):
            previous = Path(td) / "local_fastest.txt"
            previous.write_text("previous")
            self.assertEqual(tester._save_local_fastest(nodes, {})[1], 0)
            self.assertEqual(previous.read_text(), "previous")
            html = tester.export_html_report(nodes, report, Path(td) / "r.html").read_text(encoding="utf-8")
            self.assertIn("const TOP10 = [];", html)
            self.assertIn("const SUB_URLS = [];", html)
            self.assertNotIn(failed.config.raw_url, html)
            data = json.loads(tester.export_json_report(nodes, report, Path(td) / "r.json").read_text(encoding="utf-8"))
            self.assertEqual([r["status"] for r in data["all_nodes"]], ["failed", "untested"])
            self.assertTrue(all(not r["alive"] and not r["tier"] for r in data["all_nodes"]))

    def test_both_cores_require_exact_status_even_with_no_proxy(self):
        import checker
        for core in ("xray", "sing-box"):
            for status in (200, 204, 301, 302, 401, 403, 404, 429, 503):
                with self.subTest(core=core, status=status), (
                    mock.patch.dict("os.environ", {"NO_PROXY": "*"})
                ), mock.patch("checker.find_xray_executable", return_value="xr"), mock.patch(
                    "checker.find_sing_box_executable", return_value="sb"
                ), mock.patch("checker.subprocess.Popen") as proc, mock.patch(
                    "checker.socket.create_connection"
                ), mock.patch("checker.http.client.HTTPSConnection") as https:
                    proc.return_value.poll.return_value = None
                    conn = https.return_value
                    conn.getresponse.return_value.__enter__.return_value.status = status
                    r = self.node()
                    r.http_ok = True
                    checker._probe_batch_sync(core, [(r, {"tag": "n"})], 1, checker.PROBE_URL, 1)
                    self.assertEqual(r.verified, status == 204)
                    self.assertEqual(https.call_args.args[0], "127.0.0.1")
                    conn.set_tunnel.assert_called_once_with("cp.cloudflare.com", 443)
                    conn.request.assert_called_once()

    @mock.patch("checker.find_xray_executable", return_value=None)
    @mock.patch("checker.find_sing_box_executable", return_value=None)
    def test_no_core_and_udp_connect_are_not_proof(self, _sb, _xr):
        import checker
        cfg = self.node().config
        cfg.protocol = "hysteria2"
        cfg.host = "127.0.0.1"
        r = asyncio.run(checker.check_node_advanced(cfg))
        self.assertFalse(r.tls_ok)
        results = asyncio.run(checker.probe_nodes_http_batch([r, self.node()]))
        self.assertEqual(build_health_report(results)["untested"], 2)
        self.assertFalse(any(n.verified for n in results))

    @mock.patch("checker._run_temp_http_proxy")
    @mock.patch("checker._tunnel_status")
    def test_stress_rejects_pages_errors_and_failed_retries(self, status, proxy):
        import checker
        proxy.return_value = (mock.Mock(), 12345, "")
        for code in (200, 302, 403, 404, 429):
            r = self.node()
            r.http_ok = True
            status.return_value = code
            checker._hardcore_stress_one_sync(r)
            self.assertFalse(r.verified)
        status.side_effect = [204] * len(checker.UNBLOCK_TARGETS) + [TimeoutError()] * 4
        r = checker._hardcore_stress_one_sync(self.node())
        self.assertFalse(r.verified)
        self.assertIn("retry", r.http_probe_msg)

    def test_update_only_keeps_proven_credentials_and_protects_empty_run(self):
        import refresh_vless_repo as update
        good, bad, hy2 = (self.node(p).config for p in ("good", "bad", "hy2"))
        hy2.protocol = "hysteria2"
        configs = [good, bad, hy2]
        source = ("test", {"valid_configs": configs, "valid_count": 3, "total_candidates": 3})

        async def probe(items, **kwargs):
            self.assertEqual(kwargs["top_n"], 3)
            for item in items:
                item.http_ok = item.config is good
                item.http_delay_ms = 115
            return items

        with (
            mock.patch.object(update, "find_xray_executable", return_value="xr"),
            mock.patch.object(update, "load_source_result", return_value=source),
            mock.patch.object(update, "check_url_test", return_value=True),
            mock.patch.object(update, "filter_reachable_configs", return_value=(configs, 0, {}, [])),
            mock.patch.object(update, "probe_nodes_http_batch", side_effect=probe) as audit,
            mock.patch.object(update, "enrich_country_geoip_batch"),
            mock.patch.object(update, "write_output_file") as write,
            mock.patch.object(update, "write_base64_file") as b64,
            mock.patch.object(update, "get_contributors_summary"),
            mock.patch.object(update, "push_if_changed", return_value="skip") as push,
            mock.patch.object(update, "send_notification") as notify,
        ):
            result = asyncio.run(update.run_update_pipeline())
            self.assertEqual(result["live_mega"], 1)
            self.assertEqual(result["hy2"], 0)
            self.assertIn("trojan://good@", write.call_args_list[0].args[0][0])
            self.assertNotIn("trojan://bad@", str(write.call_args_list))
            for fn in (write, b64, push, notify):
                fn.reset_mock()
            audit.side_effect = None
            audit.return_value = []
            with self.assertRaisesRegex(RuntimeError, "No verified"):
                asyncio.run(update.run_update_pipeline())
            for fn in (write, b64, push, notify):
                fn.assert_not_called()


if __name__ == "__main__":
    unittest.main()
