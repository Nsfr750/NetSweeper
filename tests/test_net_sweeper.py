"""Test del motore di NetSweeper (componenti non-GUI).

Esecuzione: ``pytest`` dalla radice del progetto.
"""

import argparse
import json
import socket
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import config  # noqa: E402
import db  # noqa: E402
import ed25519  # noqa: E402
import net_sweeper as ns  # noqa: E402
from cve import cpe_from_banner, parse_nvd  # noqa: E402
from lang.language_manager import set_language, tr  # noqa: E402


# --------------------------------------------------------------------------
# expand_targets / parse_ports / host_key
# --------------------------------------------------------------------------
class TestExpandTargets:
    def test_single_ip(self):
        assert ns.expand_targets("192.168.1.10") == ["192.168.1.10"]

    def test_cidr(self):
        hosts = ns.expand_targets("192.168.1.0/30")
        assert hosts == ["192.168.1.1", "192.168.1.2"]

    def test_short_range(self):
        hosts = ns.expand_targets("192.168.1.1-3")
        assert hosts == ["192.168.1.1", "192.168.1.2", "192.168.1.3"]

    def test_full_range_and_dedup(self):
        hosts = ns.expand_targets("10.0.0.1-10.0.0.2, 10.0.0.1")
        assert hosts == ["10.0.0.1", "10.0.0.2"]

    def test_hostname_localhost(self):
        assert ns.expand_targets("localhost") == ["127.0.0.1"]

    def test_network_too_large(self):
        with pytest.raises(ValueError):
            ns.expand_targets("10.0.0.0/8")

    def test_invalid_hostname(self):
        with pytest.raises(OSError):
            ns.expand_targets("non-esiste-questo-host.invalid")


class TestParsePorts:
    def test_top(self):
        assert ns.parse_ports("top") == sorted(ns.TOP_PORTS)

    def test_empty_uses_default(self):
        assert ns.parse_ports("") == sorted(ns.TOP_PORTS)
        assert ns.parse_ports("", [53]) == [53]

    def test_ranges_and_list(self):
        assert ns.parse_ports("80,443,100-102") == [80, 100, 101, 102, 443]

    def test_inverted_range(self):
        assert ns.parse_ports("3-1") == [1, 2, 3]

    def test_invalid_port(self):
        with pytest.raises(ValueError):
            ns.parse_ports("70000")


class TestHostKey:
    def test_ip_sorts_before_names(self):
        ordered = sorted(["zzz", "10.0.0.2", "10.0.0.10", "9.9.9.9"], key=ns.host_key)
        assert ordered == ["9.9.9.9", "10.0.0.2", "10.0.0.10", "zzz"]


# --------------------------------------------------------------------------
# Regole
# --------------------------------------------------------------------------
class TestMakeRule:
    def test_valid_port_rule(self):
        r = ns.make_rule({"protocol": "tcp", "port": 8080, "severity": "ALTA",
                          "title": "t", "description": "d", "remediation": "f"},
                         "port", "personalizzata")
        assert r["kind"] == "port" and r["port"] == 8080 and r["severity"] == "ALTA"

    def test_valid_version_rule(self):
        r = ns.make_rule({"pattern": "nginx/1\\.1", "severity": "medium", "title": "t"},
                         "version", "personalizzata")
        assert r["kind"] == "version" and r["severity"] == "MEDIA"
        assert r["regex"].search("NGINX/1.15.0")

    @pytest.mark.parametrize("d", [
        {"port": 80, "severity": "MEDIA"},                       # title mancante
        {"port": 80, "severity": "MEDIA", "title": "t"},         # ok per port…
    ])
    def test_title_required(self, d):
        if "severity" in d and "title" in d:
            ns.make_rule(d, "port", "test")  # non deve sollevare
        else:
            with pytest.raises(ValueError):
                ns.make_rule(d, "port", "test")

    def test_bad_severity(self):
        with pytest.raises(ValueError):
            ns.make_rule({"port": 80, "severity": "X", "title": "t"}, "port", "t")

    def test_bad_port(self):
        for bad in (0, 65536, "80", True):
            with pytest.raises(ValueError):
                ns.make_rule({"port": bad, "severity": "INFO", "title": "t"},
                             "port", "t")

    def test_bad_regex(self):
        with pytest.raises(ValueError):
            ns.make_rule({"pattern": "([", "severity": "INFO", "title": "t"},
                         "version", "t")


class TestRuleSet:
    def _write_rules(self, tmp_path):
        path = tmp_path / "rules.json"
        path.write_text(json.dumps({
            "port_rules": [{"protocol": "tcp", "port": 8161, "severity": "ALTA",
                            "title": "ActiveMQ", "description": "d", "remediation": "f"}],
            "version_rules": [{"pattern": "testsvc/1\\.", "severity": "BASSA",
                               "title": "testsvc", "description": "d",
                               "remediation": "f"}],
        }), encoding="utf-8")
        return str(path)

    def test_import(self, tmp_path):
        rs = ns.RuleSet()
        n0 = len(rs.rules)
        added, skipped, errors = rs.import_file(self._write_rules(tmp_path))
        assert (added, skipped) == (2, 0)
        assert errors == []
        assert len(rs.rules) == n0 + 2
        assert rs.custom_count() == 2

    def test_import_dedup(self, tmp_path):
        rs = ns.RuleSet()
        path = self._write_rules(tmp_path)
        rs.import_file(path)
        added, skipped, _ = rs.import_file(path)
        assert added == 0 and skipped == 2

    def test_import_replace(self, tmp_path):
        rs = ns.RuleSet()
        added, _, _ = rs.import_file(self._write_rules(tmp_path), replace=True)
        assert added == 2 and len(rs.rules) == 2

    def test_import_invalid_file(self, tmp_path):
        path = tmp_path / "bad.json"
        path.write_text("{}", encoding="utf-8")
        with pytest.raises(ValueError):
            ns.RuleSet().import_file(str(path))

    def test_remove_custom_and_reset(self, tmp_path):
        rs = ns.RuleSet()
        rs.import_file(self._write_rules(tmp_path))
        assert rs.remove_custom() == 2
        assert rs.custom_count() == 0
        rs.import_file(self._write_rules(tmp_path))
        rs.reset()
        assert rs.custom_count() == 0

    def test_export_roundtrip(self, tmp_path):
        rs = ns.RuleSet()
        path = tmp_path / "out.json"
        rs.export_file(str(path))
        data = json.loads(path.read_text(encoding="utf-8"))
        assert "port_rules" in data and "version_rules" in data
        rs2 = ns.RuleSet()
        rs2.rules = []
        added, skipped, errors = rs2.import_file(str(path))
        assert errors == [] and added == len(rs.rules)


# --------------------------------------------------------------------------
# Parsing delle risposte UDP
# --------------------------------------------------------------------------
class TestUdpServiceInfo:
    def test_sip(self):
        banner, meta = ns.udp_service_info(
            5060, b"SIP/2.0 200 OK\r\nServer: Asterisk PBX 20.1\r\n\r\n")
        assert "SIP: SIP/2.0 200 OK" in banner and "Asterisk" in banner
        assert meta["sip"]

    def test_ike(self):
        data = b"\x11" * 8 + b"\x22" * 8 + b"\x02\x10\x02\x00" + b"\x00" * 40
        banner, meta = ns.udp_service_info(500, data)
        assert "IKE" in banner and meta["ike"]

    def test_ike_natt_marker(self):
        data = b"\x00" * 4 + b"\x11" * 8 + b"\x22" * 8 + b"\x02\x10\x02\x00" + b"\x00" * 40
        banner, meta = ns.udp_service_info(4500, data)
        assert "IKE" in banner and meta["ike"]

    def test_mdns(self):
        banner, meta = ns.udp_service_info(5353, b"\x00\x00\x00\x00\x00\x00\x00\x03" + b"\x00" * 8)
        assert "3" in banner and meta["mdns"]

    def test_cldap(self):
        banner, meta = ns.udp_service_info(389, b"\x30\x84" + b"\x00" * 30)
        assert "CLDAP" in banner and meta["cldap"]

    def test_openvpn(self):
        banner, meta = ns.udp_service_info(1194, b"\x40" + b"\x00" * 30)
        assert "OpenVPN" in banner and meta["openvpn"]

    def test_stun(self):
        data = (b"\x01\x01\x00\x00" + b"\x21\x12\xa4\x42" + b"\x00" * 12)
        banner, meta = ns.udp_service_info(3478, data)
        assert "STUN" in banner and meta["stun"]

    def test_coap(self):
        banner, meta = ns.udp_service_info(5683, b"\x60\x45\x00\x01\xff</sensors>")
        assert "CoAP" in banner and "2.05" in banner and meta["coap"]

    def test_quic_version_negotiation(self):
        data = (b"\x80" + b"\x00" * 4 + b"\x08" + b"\x01" * 8 + b"\x00"
                + b"\x00\x00\x00\x01")
        banner, meta = ns.udp_service_info(443, data)
        assert "QUIC" in banner and "0x00000001" in banner and meta["quic"]

    def test_a2s(self):
        banner, meta = ns.udp_service_info(
            27015, b"\xff" * 4 + b"\x49\x11Test Server\x00")
        assert "Test Server" in banner and meta["a2s"]

    def test_xdmcp_willing(self):
        banner, meta = ns.udp_service_info(
            177, b"\x00\x01\x00\x07\x00\x10\x00\x04SUNW\x00\x04HOST\x00\x04OK!!")
        assert "WILLING" in banner and meta["xdmcp"]

    def test_dns_open_resolver(self):
        # risposta DNS con QR=1, RA=1, rcode=0 e una risposta
        data = (b"\x4e\x53" + b"\x81\x80" + b"\x00\x01" + b"\x00\x01"
                + b"\x00" * 8 + b"\x00" * 20)
        banner, meta = ns.udp_service_info(53, data)
        assert meta["dns_open_resolver"]

    def test_fallback_banner(self):
        banner, _ = ns.udp_service_info(9999, b"\x00\x01ABC")
        assert banner  # dump ascii di fallback

    def test_memcached_udp_header(self):
        # la risposta memcached UDP ha un header binario di 8 byte da saltare
        data = b"\x00\x01\x00\x00\x00\x01\x00\x00" + b"VERSION 1.6.9\r\n"
        banner, _ = ns.udp_service_info(11211, data)
        assert banner == "VERSION 1.6.9"


# --------------------------------------------------------------------------
# Analisi
# --------------------------------------------------------------------------
class TestAnalyze:
    def test_port_rule_tcp(self):
        findings = ns.analyze("10.0.0.1", 23, "telnet", "", {}, ns.RuleSet().rules)
        assert any(f["severity"] == "ALTA" and "Telnet" in f["title"]
                   for f in findings)

    def test_port_rule_udp(self):
        findings = ns.analyze("10.0.0.1", 5060, "sip", "", {},
                              ns.RuleSet().rules, proto="udp")
        assert any("SIP" in f["title"] for f in findings)

    def test_version_rule(self):
        findings = ns.analyze("10.0.0.1", 80, "http",
                              "HTTP/1.1 200 OK | Server: Apache/2.4.50",
                              {}, ns.RuleSet().rules)
        assert any(f["severity"] == "CRITICA" for f in findings)

    def test_redis_noauth(self):
        findings = ns.analyze("10.0.0.1", 6379, "redis", "+PONG",
                              {"redis_noauth": True}, ns.RuleSet().rules)
        assert any(f["severity"] == "CRITICA" and "Redis" in f["title"]
                   for f in findings)

    def test_snmp_public(self):
        findings = ns.analyze("10.0.0.1", 161, "snmp", "SNMP: x",
                              {"snmp_public": True}, ns.RuleSet().rules,
                              proto="udp")
        assert any("public" in f["title"] for f in findings)

    def test_missing_http_headers(self):
        meta = {"status": "HTTP/1.1 200 OK", "headers": {"server": "x/1.0"},
                "https": True}
        findings = ns.analyze("10.0.0.1", 443, "https", "HTTP/1.1 200 OK",
                              meta, [])
        assert any("Header" in f["title"] for f in findings)

    def test_udp_port_rules_only_on_response(self):
        # una regola "any" su pattern non deve scattare senza banner
        findings = ns.analyze("10.0.0.1", 5353, "mdns", "", {},
                              ns.RuleSet().rules, proto="udp")
        assert any("mDNS" in f["title"] for f in findings)


# --------------------------------------------------------------------------
# Ed25519: firma e verifica
# --------------------------------------------------------------------------
class TestEd25519:
    # vettore ufficiale RFC 8032, TEST 1 (messaggio vuoto)
    SK = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc4"
                       "4449c5697b326919703bac031cae7f60")
    PK = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a"
                       "0ee172f3daa62325af021a68f707511a")
    SIG = bytes.fromhex("e5564300c360ac729086e2cc806e828a"
                        "84877f1eb8e5d974d873e06522490155"
                        "5fb8821590a33bacc61e39701cf9b46b"
                        "d25bf5f0595bbe24655141438e7a100b")

    def test_rfc8032_vector(self):
        assert ed25519.publickey(self.SK) == self.PK
        assert ed25519.sign(self.SK, b"") == self.SIG
        assert ed25519.verify(self.SIG, b"", self.PK)

    def test_roundtrip(self):
        import os
        seed = os.urandom(32)
        pub = ed25519.publickey(seed)
        sig = ed25519.sign(seed, b"regole.json")
        assert len(sig) == 64 and len(pub) == 32
        assert ed25519.verify(sig, b"regole.json", pub)

    def test_verify_rejects_tampering(self):
        import os
        seed = os.urandom(32)
        pub = ed25519.publickey(seed)
        sig = ed25519.sign(seed, b"regole")
        assert not ed25519.verify(sig, b"regole modificate", pub)
        assert not ed25519.verify(sig, b"regole", os.urandom(32))

    def test_sign_bad_seed(self):
        with pytest.raises(ValueError):
            ed25519.publickey(b"corto")

    def test_cli_sign_verify(self, tmp_path):
        seckey = tmp_path / "rules_seckey.hex"
        pubkey = tmp_path / "rules_pubkey.hex"
        rules = tmp_path / "regole.json"
        seckey.write_text(self.SK.hex(), encoding="ascii")
        pubkey.write_text(self.PK.hex(), encoding="ascii")
        rules.write_bytes(b"{}")
        assert ed25519._main(["sign", str(rules), "--seckey", str(seckey)]) == 0
        assert (tmp_path / "regole.json.sig").exists()
        assert ed25519._main(["verify", str(rules), "--pubkey",
                              str(pubkey)]) == 0
        rules.write_bytes(b'{"x": 1}')
        assert ed25519._main(["verify", str(rules), "--pubkey",
                              str(pubkey)]) == 1


# --------------------------------------------------------------------------
# Mappa banner -> CPE
# --------------------------------------------------------------------------
class TestCpeFromBanner:
    def test_apache(self):
        assert cpe_from_banner("HTTP/1.1 200 OK | Server: Apache/2.4.49") == (
            "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*")

    def test_nginx(self):
        assert cpe_from_banner("Server: nginx/1.18.0") == (
            "cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*")

    def test_openssh(self):
        assert cpe_from_banner("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1") == (
            "cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*")

    def test_iis(self):
        assert cpe_from_banner("Server: Microsoft-IIS/10.0") == (
            "cpe:2.3:a:microsoft:internet_information_services"
            ":10.0:*:*:*:*:*:*:*")

    def test_proftpd(self):
        assert cpe_from_banner("220 ProFTPD 1.3.5 Server") == (
            "cpe:2.3:a:proftpd_project:proftpd:1.3.5:*:*:*:*:*:*:*")

    def test_no_version_uses_wildcard(self):
        assert cpe_from_banner("220 Pure-FTPd server") == (
            "cpe:2.3:a:pureftpd:pure-ftpd:*:*:*:*:*:*:*:*")

    def test_os_products(self):
        assert cpe_from_banner("OpenWrt 22.03") == (
            "cpe:2.3:o:openwrt:openwrt:22.03:*:*:*:*:*:*:*")

    def test_unknown_banner(self):
        assert cpe_from_banner("220 Servizio sconosciuto") is None
        assert cpe_from_banner("") is None


# --------------------------------------------------------------------------
# Report
# --------------------------------------------------------------------------
class TestReport:
    def _meta(self):
        from datetime import datetime
        return dict(started=datetime(2026, 11, 27, 10, 0),
                    ended=datetime(2026, 11, 27, 10, 5),
                    stopped=False, targets="192.168.1.0/24", n_hosts=254,
                    tcp_count=50, udp_count=22, discovery=True)

    def test_html_report(self):
        open_ports = [dict(host="192.168.1.1", protocol="tcp", port=23,
                           service="telnet", banner="x")]
        findings = [dict(host="192.168.1.1", port=23, protocol="tcp",
                         service="telnet", severity="ALTA", title="Telnet",
                         description="d", remediation="f", origin="predefinita")]
        page = ns.build_report_html(self._meta(), open_ports, findings, "10 attive")
        assert "Report di scansione di rete" in page
        assert "Telnet" in page and "192.168.1.1" in page

    def test_html_escapes_banner(self):
        open_ports = [dict(host="h", protocol="tcp", port=80, service="http",
                           banner="<script>alert(1)</script>")]
        page = ns.build_report_html(self._meta(), open_ports, [])
        assert "<script>" not in page and "&lt;script&gt;" in page


# --------------------------------------------------------------------------
# Struttura dati
# --------------------------------------------------------------------------
def test_udp_ports_coherent():
    """Ogni porta UDP del profilo top ha probe, servizio e regola."""
    for p in ns.UDP_PORTS:
        assert p in ns.UDP_PROBES, f"probe mancante per {p}"
        assert p in ns.UDP_SERVICES, f"servizio mancante per {p}"
        assert p in ns.UDP_PORT_RULES, f"regola mancante per {p}"


def test_default_rules_valid():
    rules = ns.RuleSet().rules
    assert len(rules) > 30
    assert all(r["severity"] in ns.SEV_RANK for r in rules)


# --------------------------------------------------------------------------
# IPv6
# --------------------------------------------------------------------------
class TestIPv6:
    def test_literal(self):
        assert ns.expand_targets("::1") == ["::1"]

    def test_brackets_and_dedup(self):
        assert ns.expand_targets("[::1], ::1") == ["::1"]

    def test_v6_cidr(self):
        hosts = ns.expand_targets("2001:db8::/126")
        assert "::1" in hosts[0] or "2001:db8::1" in hosts
        assert "2001:db8::" not in hosts  # network esclusa

    def test_v6_network_too_large(self):
        with pytest.raises(ValueError):
            ns.expand_targets("2001:db8::/64")


# --------------------------------------------------------------------------
# OS guess / checksum / fetch
# --------------------------------------------------------------------------
class TestHelpers:
    @pytest.mark.parametrize("ttl,expected", [
        (64, "Linux/Unix/macOS"), (128, "Windows"), (255, "router/appliance"),
        (None, ""),
    ])
    def test_guess_os(self, ttl, expected):
        assert ns.guess_os(ttl) == expected

    def test_checksum_ip_header(self):
        # esempio classico RFC 791: header IPv4 con checksum 0xb1e6
        data = bytes.fromhex("4500003c1c4640004006b1e6ac100a63ac100a0c")
        assert ns._checksum(data) == 0

    def test_sha256(self):
        assert ns.sha256_hex(b"abc") == (
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

    def test_fetch_rules_requires_https(self):
        with pytest.raises(ValueError):
            ns.fetch_rules("http://example.com/rules.json")

    @pytest.mark.parametrize("host,expected", [
        ("192.168.1.1", "192.168.1.1"), ("example.com", "example.com"),
        ("::1", "[::1]"), ("2001:db8::1", "[2001:db8::1]"),
    ])
    def test_host_header(self, host, expected):
        assert ns.host_header(host) == expected

    def test_syn_scan_ipv6_raises(self):
        with pytest.raises(ValueError):
            ns.syn_scan_port("::1", 80, 0.5)


# --------------------------------------------------------------------------
# Storico SQLite
# --------------------------------------------------------------------------
class TestHistoryDb:
    def _meta(self):
        from datetime import datetime
        return dict(started=datetime(2026, 12, 14, 10, 0),
                    ended=datetime(2026, 12, 14, 10, 5), stopped=False,
                    targets="192.168.1.0/24", n_hosts=254, tcp_count=50,
                    udp_count=22, discovery=False)

    def test_meta_json_roundtrip(self):
        sid = db.save_scan(self._meta(), [], [])
        try:
            meta = db.get_scan(sid)["meta"]
        finally:
            db.delete_scan(sid)
        assert meta["started"].year == 2026 and meta["ended"].hour == 10
        assert meta["discovery"] is False and meta["stopped"] is False
        assert meta["targets"] == "192.168.1.0/24"

    def test_legacy_row_without_meta_json(self):
        """Righe precedenti a meta_json restano leggibili e il report non crasha."""
        import sqlite3
        sid = db.save_scan(self._meta(), [], [])
        try:
            with sqlite3.connect(db.DB_FILE) as conn:
                conn.execute("UPDATE scans SET meta_json = NULL WHERE id = ?",
                             (sid,))
            scan = db.get_scan(sid)
            assert scan["meta"]["started"] is not None  # stringa ISO
            page = ns.build_report_html(scan["meta"], scan["open_ports"],
                                        scan["findings"])
            assert "Report di scansione di rete" in page
        finally:
            db.delete_scan(sid)


# --------------------------------------------------------------------------
# Nuovi controlli analyze
# --------------------------------------------------------------------------
class TestAnalyzeSafeChecks:
    RULES = None

    @classmethod
    def rules(cls):
        if cls.RULES is None:
            cls.RULES = ns.RuleSet().rules
        return cls.RULES

    def test_vnc_noauth(self):
        fs = ns.analyze("h", 5900, "vnc", "RFB 003.008",
                        {"vnc_noauth": True}, self.rules())
        assert any("VNC" in f["title"] and f["severity"] == "ALTA" for f in fs)

    def test_mqtt_anon(self):
        fs = ns.analyze("h", 1883, "mqtt", "MQTT CONNACK rc=0",
                        {"mqtt_anon": True}, self.rules())
        assert any("MQTT" in f["title"] for f in fs)

    def test_zk_open(self):
        fs = ns.analyze("h", 2181, "zookeeper", "Zookeeper version: 3.9",
                        {"zk_open": True}, self.rules())
        assert any("Zookeeper" in f["title"] for f in fs)

    def test_mongo_noauth(self):
        fs = ns.analyze("h", 27017, "mongodb", "x", {"mongo_noauth": True},
                        self.rules())
        assert any("MongoDB" in f["title"] for f in fs)

    def test_kibana_exposed(self):
        meta = {"status": "HTTP/1.1 200 OK", "headers": {"kbn-name": "k"}}
        fs = ns.analyze("h", 5601, "kibana", "HTTP/1.1 200 OK", meta, [])
        assert any("Kibana" in f["title"] for f in fs)

    def test_cert_expired(self):
        fs = ns.analyze("h", 443, "https", "x", {"cert_days": -5,
                                                 "cert_expiry": "01/01/2020"}, [])
        assert any("scaduto" in f["title"] for f in fs)

    def test_cert_expiring(self):
        fs = ns.analyze("h", 443, "https", "x", {"cert_days": 10,
                                                 "cert_expiry": "01/01/2027"}, [])
        assert any("in scadenza" in f["title"] for f in fs)

    def test_cert_selfsigned(self):
        fs = ns.analyze("h", 443, "https", "x",
                        {"cert_days": 300, "cert_expiry": "x",
                         "cert_selfsigned": True, "cert_cn": "test"}, [])
        assert any("autofirmato" in f["title"] for f in fs)

    def test_weak_cipher(self):
        fs = ns.analyze("h", 443, "https", "x",
                        {"cipher": "TLS_RSA_WITH_RC4_128_SHA"}, [])
        assert any("Cipher" in f["title"] for f in fs)


# --------------------------------------------------------------------------
# Diff / export / storico
# --------------------------------------------------------------------------
class TestDiffExport:
    def _meta(self):
        from datetime import datetime
        return dict(started=datetime(2026, 11, 27, 10), ended=None, stopped=False,
                    targets="t", n_hosts=1, tcp_count=2, udp_count=0,
                    discovery=True)

    def test_diff(self):
        old = {"open_ports": [dict(host="h", protocol="tcp", port=80,
                                   service="http", banner="b")],
               "findings": [dict(host="h", protocol="tcp", port=80,
                                 severity="MEDIA", title="A")]}
        new_p = [dict(host="h", protocol="tcp", port=443, service="https",
                      banner="b")]
        new_f = [dict(host="h", protocol="tcp", port=443, severity="ALTA",
                      title="B")]
        d = ns.diff_scans(old, new_p, new_f)
        assert len(d["ports_added"]) == 1 and len(d["ports_removed"]) == 1
        assert len(d["findings_added"]) == 1 and len(d["findings_removed"]) == 1

    def test_export_xml(self, tmp_path):
        out = tmp_path / "r.xml"
        ns.export_xml(str(out), self._meta(),
                      [dict(host="h1", protocol="tcp", port=80, service="http",
                            banner="Apache")],
                      [dict(host="h1", port=80, protocol="tcp", service="http",
                            severity="MEDIA", title="T", description="d",
                            remediation="f", origin="predefinita")])
        text = out.read_text(encoding="utf-8")
        assert "<nmaprun" in text and 'portid="80"' in text and "hostscript" in text

    def test_export_markdown(self, tmp_path):
        out = tmp_path / "r.md"
        ns.export_markdown(str(out), self._meta(),
                           [dict(host="h1", protocol="tcp", port=80,
                                 service="http", banner="x")],
                           [dict(host="h1", port=80, protocol="tcp",
                                 service="http", severity="ALTA", title="T|x",
                                 description="d", remediation="f",
                                 origin="predefinita")])
        text = out.read_text(encoding="utf-8")
        assert "# Report NetSweeper" in text and "T\\|x" in text

    @pytest.mark.parametrize("name", ["o.json", "o.csv", "o.xml", "o.md", "o.html"])
    def test_write_output_all_formats(self, tmp_path, name):
        out = tmp_path / name
        ns.write_output(str(out), self._meta(), [], [])
        assert out.exists() and out.stat().st_size > 0


class TestDb:
    def test_roundtrip(self, tmp_path, monkeypatch):
        monkeypatch.setattr(db, "DB_FILE", tmp_path / "scans.db")
        sid = db.save_scan({"started": "2026-11-27T10:00:00", "targets": "t",
                            "n_hosts": 1, "tcp_count": 2, "udp_count": 0,
                            "stopped": False},
                           [dict(host="h", protocol="tcp", port=80,
                                 service="http", banner="b")],
                           [dict(host="h", port=80, protocol="tcp",
                                 severity="ALTA", title="T")])
        scans = db.list_scans()
        assert len(scans) == 1 and scans[0]["id"] == sid
        assert scans[0]["n_ports"] == 1 and scans[0]["n_findings"] == 1
        scan = db.get_scan(sid)
        assert scan["open_ports"][0]["port"] == 80
        db.delete_scan(sid)
        assert db.list_scans() == []


# --------------------------------------------------------------------------
# CLI headless
# --------------------------------------------------------------------------
class TestHeadless:
    def test_scan_localhost(self, tmp_path):
        """Scansiona una porta realmente aperta da un listener locale."""
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        out = tmp_path / "o.json"
        opts = argparse.Namespace(
            targets="127.0.0.1", ports=str(port), tcp=True, udp_ports="",
            threads=10, timeout=0.5, discovery=False,
            rules=None, replace_rules=False, out=[str(out)], db=False)
        try:
            assert ns.run_headless(opts) == 0
        finally:
            srv.close()
        data = json.loads(out.read_text(encoding="utf-8"))
        assert any(p["port"] == port and p["protocol"] == "tcp"
                   for p in data["open_ports"])

    def test_tcp_scan_item_on_listener(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        try:
            res = ns.tcp_scan_item("127.0.0.1", port, 0.5, ns.RuleSet().rules)
            assert res is not None
            op, _ = res
            assert op["port"] == port and op["protocol"] == "tcp"
        finally:
            srv.close()

    def test_tcp_probe_item_on_listener(self):
        """tcp_probe_item sonda una porta già aperta senza connect check."""
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        try:
            res = ns.tcp_probe_item("127.0.0.1", port, 0.5, ns.RuleSet().rules)
            op, _ = res
            assert op["port"] == port and op["protocol"] == "tcp"
        finally:
            srv.close()


# --------------------------------------------------------------------------
# i18n
# --------------------------------------------------------------------------
def test_i18n_switch():
    assert tr("Configurazione") == "Configurazione"
    set_language("en")
    try:
        assert tr("Configurazione") == "Configuration"
        assert tr("stringa-non-tradotta") == "stringa-non-tradotta"
    finally:
        set_language("it")
    assert tr("Configurazione") == "Configurazione"


# --------------------------------------------------------------------------
# Config / tema
# --------------------------------------------------------------------------
class TestConfig:
    def test_roundtrip(self, tmp_path, monkeypatch):
        monkeypatch.setattr(config, "CONFIG_FILE", tmp_path / "c.json")
        monkeypatch.setattr(config, "_cache", None)
        assert config.get("language") is None
        config.set("language", "en")
        monkeypatch.setattr(config, "_cache", None)  # forza rilettura
        assert config.get("language") == "en"

    def test_corrupt_file(self, tmp_path, monkeypatch):
        f = tmp_path / "c.json"
        f.write_text("{rotto", encoding="utf-8")
        monkeypatch.setattr(config, "CONFIG_FILE", f)
        monkeypatch.setattr(config, "_cache", None)
        assert config.get("x", "d") == "d"


# --------------------------------------------------------------------------
# Ed25519 (vettori RFC 8032)
# --------------------------------------------------------------------------
class TestEd25519:
    PK1 = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325"
                        "af021a68f707511a")
    SIG1 = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974"
                         "d873e065224901555fb8821590a33bacc61e39701cf9b46bd2"
                         "5bf5f0595bbe24655141438e7a100b")
    PK2 = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968c"
                        "c0cd55f12af4660c")
    SIG2 = bytes.fromhex("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8f"
                         "b3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c"
                         "387b2eaeb4302aeeb00d291612bb0c00")

    def test_rfc8032_vector1(self):
        assert ed25519.verify(self.SIG1, b"", self.PK1)

    def test_rfc8032_vector2(self):
        assert ed25519.verify(self.SIG2, bytes([0x72]), self.PK2)

    def test_tampered_message(self):
        assert not ed25519.verify(self.SIG2, b"x", self.PK2)

    def test_wrong_key(self):
        assert not ed25519.verify(self.SIG1, b"", self.PK2)

    def test_bad_lengths(self):
        assert not ed25519.verify(b"ab", b"", self.PK1)
        assert not ed25519.verify(self.SIG1, b"", b"\xff" * 10)
        assert not ed25519.verify(self.SIG1, b"", b"")


# --------------------------------------------------------------------------
# CVE (parsing risposta NVD, senza rete)
# --------------------------------------------------------------------------
class TestCve:
    PAYLOAD = {"vulnerabilities": [{"cve": {
        "id": "CVE-2021-41773",
        "published": "2021-10-05T16:15:13.143",
        "descriptions": [{"lang": "en", "value": "Path traversal in Apache"},
                          {"lang": "es", "value": "x"}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5},
                                       "baseSeverity": "HIGH"}],
                    "cvssMetricV2": [{"cvssData": {"baseScore": 5.0}}]}}},
        {"cve": {"id": "CVE-1999-0001", "published": "x",
                 "descriptions": [{"lang": "en", "value": "old"}],
                 "metrics": {}}}]}

    def test_parse(self):
        cves = parse_nvd(self.PAYLOAD)
        assert len(cves) == 2
        first = cves[0]
        assert first["id"] == "CVE-2021-41773"
        assert first["severity"] == "HIGH" and first["score"] == "7.5"
        assert first["published"] == "2021-10-05"
        assert "Path traversal" in first["description"]

    def test_sort_by_score(self):
        cves = parse_nvd(self.PAYLOAD)
        assert cves[0]["id"] == "CVE-2021-41773"  # score 7.5 prima di 0

    def test_empty(self):
        assert parse_nvd({}) == []
        assert parse_nvd({"vulnerabilities": []}) == []


# --------------------------------------------------------------------------
# SYN scan helpers
# --------------------------------------------------------------------------
def test_npcap_check():
    """npcap_available restituisce un bool senza eccezioni."""
    assert isinstance(ns.npcap_available(), bool)


# --------------------------------------------------------------------------
# Parser DER dei certificati X.509 (sostituisce ssl._ssl._test_decode_cert)
# --------------------------------------------------------------------------
class TestDecodeCertDer:
    def _selfsigned_der(self):
        cryptography = pytest.importorskip("cryptography")
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        from datetime import datetime, timedelta, timezone
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "test.local"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "NetSweeper"),
        ])
        cert = (x509.CertificateBuilder()
                .subject_name(name).issuer_name(name)
                .public_key(key.public_key())
                .serial_number(1)
                .not_valid_before(datetime.now(timezone.utc) - timedelta(days=1))
                .not_valid_after(datetime.now(timezone.utc) + timedelta(days=90))
                .sign(key, hashes.SHA256()))
        return cert.public_bytes(serialization.Encoding.DER)

    def test_decode_selfsigned(self):
        cert = ns._decode_cert_der(self._selfsigned_der())
        subj = dict(r[0] for r in cert["subject"])
        iss = dict(r[0] for r in cert["issuer"])
        assert subj["commonName"] == "test.local"
        assert iss["organizationName"] == "NetSweeper"
        assert cert["subject"] == cert["issuer"]  # autofirmato
        assert 0 < cert["notAfter"].year

    def test_cert_meta(self):
        class FakeSock:
            def __init__(self, der):
                self._der = der
            def getpeercert(self, binary_form=False):
                return self._der if binary_form else {}
        meta = ns._cert_meta(FakeSock(self._selfsigned_der()))
        assert meta["cert_cn"] == "test.local"
        assert meta["cert_selfsigned"] is True
        assert meta["cert_days"] in (89, 90)
        assert meta["cert_expiry"].endswith(str(cert_year(meta)))

    def test_cert_meta_no_cert(self):
        class NoCert:
            def getpeercert(self, binary_form=False):
                return b""
        assert ns._cert_meta(NoCert()) == {}


def cert_year(meta):
    """Anno estratto da ``cert_expiry`` (dd/mm/yyyy)."""
    return int(meta["cert_expiry"].split("/")[2])
