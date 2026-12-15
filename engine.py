#!/usr/bin/env python3
"""Motore di scansione di NetSweeper (senza dipendenze dalla GUI).

Raccoglie parsing dei bersagli, discovery host, probe TCP/UDP/SYN, analisi
delle regole di rilevamento, export dei risultati, report HTML e modalita'
CLI headless. La GUI in ``net_sweeper.py`` riutilizza queste funzioni.

USARE SOLO SU RETI E SISTEMI PER CUI SI HA UN'AUTORIZZAZIONE ESPLICITA.
"""
import csv
import hashlib
import html
import ipaddress
import json
import os
import random
import re
import socket
import ssl
import struct
import subprocess
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime

import db
from lang.language_manager import tr
from version import VERSION

MAX_HOSTS = 65536

# --------------------------------------------------------------------------
# Dati di riferimento
# --------------------------------------------------------------------------
TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 161, 389, 443, 445, 465,
    512, 513, 514, 587, 631, 993, 995, 1433, 1521, 1883, 2049, 2181, 2375,
    3000, 3306, 3389, 5000, 5432, 5601, 5900, 5985, 6000, 6379, 8000, 8008,
    8080, 8081, 8443, 8888, 9000, 9090, 9200, 11211, 27017,
]

# porte UDP per cui esiste un probe specifico
UDP_PORTS = [19, 53, 69, 111, 123, 137, 161, 177, 389, 443, 500, 623,
             1194, 1434, 1900, 3478, 4500, 5060, 5353, 5683, 11211, 27015]

SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap",
    389: "ldap", 443: "https", 445: "smb", 465: "smtps", 512: "rexec",
    513: "rlogin", 514: "rsh", 587: "submission", 631: "ipp", 993: "imaps",
    995: "pop3s", 1433: "mssql", 1521: "oracle", 1883: "mqtt", 2049: "nfs",
    2181: "zookeeper", 2375: "docker",
    3000: "http-alt", 3306: "mysql", 3389: "rdp", 5000: "http-alt",
    5432: "postgresql", 5601: "kibana", 5900: "vnc", 5985: "winrm",
    6000: "x11", 6379: "redis", 8000: "http-alt", 8008: "http-alt",
    8080: "http-proxy", 8081: "http-alt", 8443: "https-alt", 8888: "http-alt",
    9000: "http-alt", 9090: "http-alt", 9200: "elasticsearch",
    11211: "memcached", 27017: "mongodb",
}
UDP_SERVICES = {
    19: "chargen", 53: "dns", 69: "tftp", 111: "rpcbind", 123: "ntp",
    137: "netbios-ns", 161: "snmp", 177: "xdmcp", 389: "ldap/cldap",
    443: "quic/http3", 500: "isakmp/ike", 623: "ipmi", 1194: "openvpn",
    1434: "mssql-browser", 1900: "ssdp", 3478: "stun/turn",
    4500: "ipsec-nat-t", 5060: "sip", 5353: "mdns", 5683: "coap",
    11211: "memcached", 27015: "a2s/source",
}

HTTP_PORTS = {80, 3000, 5000, 5601, 8000, 8008, 8080, 8081, 8888, 9000, 9090, 9200, 2375}
TLS_PORTS = {443, 8443}
DISCOVERY_PORTS = [80, 443, 22, 445, 135, 139, 3389, 8080]

SEV_RANK = {"CRITICA": 4, "ALTA": 3, "MEDIA": 2, "BASSA": 1, "INFO": 0}
RANK_SEV = {v: k for k, v in SEV_RANK.items()}
SEV_COLOR = {
    "CRITICA": "#d32f2f", "ALTA": "#f57c00", "MEDIA": "#fbc02d",
    "BASSA": "#81c784", "INFO": "#90caf9",
}
SEV_ALIASES = {
    "critical": "CRITICA", "high": "ALTA", "medium": "MEDIA", "low": "BASSA",
    "informational": "INFO", "info": "INFO", "critica": "CRITICA",
    "alta": "ALTA", "media": "MEDIA", "bassa": "BASSA",
}

# --- regole predefinite -----------------------------------------------------
# porta -> (severità, titolo, descrizione, rimedio)   [TCP]
PORT_RULES = {
    21: ("MEDIA", "FTP esposto (traffico in chiaro)",
         "FTP trasmette credenziali e dati senza cifratura.",
         "Sostituire con SFTP/FTPS o limitare l'accesso via firewall."),
    23: ("ALTA", "Telnet esposto",
         "Telnet è non cifrato e spesso con credenziali deboli/default.",
         "Disabilitare Telnet e usare SSH."),
    111: ("BASSA", "rpcbind esposto",
          "Può rivelare servizi RPC/NFS e facilitare attacchi di amplificazione.",
          "Filtrare la porta dall'esterno."),
    135: ("MEDIA", "MSRPC esposto",
          "Superficie d'attacco Windows utile per enumerazione e movimento laterale.",
          "Limitare l'accesso alla rete interna."),
    139: ("MEDIA", "NetBIOS/SMB esposto",
          "Servizio di condivisione esposto: rischio enumerazione e attacchi SMB.",
          "Filtrare la porta e disabilitare NetBIOS se non necessario."),
    445: ("MEDIA", "SMB esposto",
          "SMB esposto: verificare che SMBv1 sia disabilitato e che le patch (es. MS17-010) siano installate.",
          "Disabilitare SMBv1, applicare patch, filtrare dall'esterno."),
    512: ("ALTA", "r-services (rexec) esposto",
          "Servizio legacy senza cifratura e con autenticazione debole.", "Disabilitare."),
    513: ("ALTA", "r-services (rlogin) esposto",
          "Servizio legacy senza cifratura e con autenticazione debole.", "Disabilitare."),
    514: ("ALTA", "r-services (rsh) esposto",
          "Servizio legacy senza cifratura e con autenticazione debole.", "Disabilitare."),
    1433: ("MEDIA", "Microsoft SQL Server esposto",
           "Database raggiungibile dalla rete: rischio brute force e exploit.",
           "Limitare l'accesso ai soli host applicativi."),
    1521: ("MEDIA", "Oracle DB esposto",
           "Database raggiungibile dalla rete.", "Limitare l'accesso ai soli host applicativi."),
    2049: ("MEDIA", "NFS esposto",
           "Export NFS mal configurati possono esporre file.", "Verificare gli export e filtrare."),
    2375: ("CRITICA", "Docker API non cifrata esposta",
           "L'API Docker su 2375 non ha autenticazione: equivale a root sull'host.",
           "Disabilitare l'esposizione TCP o usare TLS con certificati client."),
    3306: ("MEDIA", "MySQL/MariaDB esposto",
           "Database raggiungibile dalla rete.", "Limitare con firewall o bind su localhost."),
    3389: ("MEDIA", "RDP esposto",
           "RDP esposto è bersaglio frequente di brute force e di exploit (es. BlueKeep su sistemi non patchati).",
           "Usare VPN/RD Gateway, abilitare NLA e MFA."),
    5432: ("MEDIA", "PostgreSQL esposto",
           "Database raggiungibile dalla rete.", "Limitare con firewall e pg_hba.conf."),
    5900: ("MEDIA", "VNC esposto",
           "VNC spesso usa password deboli e cifratura assente.", "Tunnel via SSH/VPN."),
    5985: ("BASSA", "WinRM esposto",
           "Gestione remota Windows raggiungibile dalla rete.", "Limitare agli host di amministrazione."),
    6000: ("MEDIA", "X11 esposto",
           "Un server X aperto permette keylogging e cattura dello schermo.", "Filtrare la porta."),
    6379: ("MEDIA", "Redis esposto",
           "Redis non è pensato per essere esposto in rete.", "Bind su localhost, abilitare auth e firewall."),
    9200: ("MEDIA", "Elasticsearch esposto",
           "L'API HTTP di Elasticsearch è raggiungibile dalla rete.", "Abilitare sicurezza/auth e filtrare."),
    11211: ("MEDIA", "Memcached esposto",
            "Memcached esposto è abusabile per DDoS e data leak.", "Bind su localhost e filtrare."),
    27017: ("MEDIA", "MongoDB esposto",
            "Database raggiungibile dalla rete: verificare che l'autenticazione sia attiva.",
            "Abilitare auth e limitare con firewall."),
}

# porta -> (severità, titolo, descrizione, rimedio)   [UDP, scatta solo con risposta confermata]
UDP_PORT_RULES = {
    19: ("MEDIA", "Servizio chargen esposto (UDP)",
         "Chargen risponde a qualsiasi datagramma ed è abusabile per attacchi di amplificazione DDoS.",
         "Disabilitare il servizio."),
    53: ("INFO", "Servizio DNS esposto (UDP)",
         "Un server DNS risponde dalla rete: verificare che sia voluto e che la ricorsione sia limitata.",
         "Limitare la ricorsione ai soli client interni."),
    69: ("MEDIA", "TFTP esposto",
         "TFTP non ha autenticazione: file di configurazione e firmware possono essere letti o sovrascritti.",
         "Disabilitare TFTP o limitarlo alla rete di provisioning."),
    111: ("BASSA", "rpcbind esposto (UDP)",
          "Rivela servizi RPC/NFS ed è abusabile per amplificazione.", "Filtrare la porta."),
    123: ("BASSA", "NTP esposto",
          "Un NTP raggiungibile dall'esterno può essere abusato per amplificazione se vecchio o mal configurato.",
          "Aggiornare ntpd, disabilitare 'monlist' e limitare le query."),
    137: ("MEDIA", "NetBIOS Name Service esposto",
          "Rivela nome host, dominio/workgroup e utenti connessi.", "Filtrare UDP/137 e disabilitare NetBIOS su TCP/IP."),
    161: ("MEDIA", "SNMP esposto",
          "SNMP raggiungibile dalla rete: rischio di information disclosure.",
          "Usare SNMPv3, limitare le sorgenti con ACL/firewall."),
    177: ("MEDIA", "XDMCP esposto",
          "L'accesso grafico remoto via XDMCP non è cifrato e può permettere sessioni X non autorizzate.",
          "Disabilitare XDMCP o limitarlo a reti fidate/VPN."),
    389: ("MEDIA", "CLDAP esposto",
          "CLDAP riflette richieste verso Active Directory ed è abusabile per amplificazione DDoS.",
          "Filtrare UDP/389: il traffico LDAP verso i domain controller deve restare interno."),
    443: ("INFO", "Servizio QUIC/HTTP3 rilevato",
          "Un endpoint QUIC risponde su UDP/443: verificare che sia voluto.",
          "Nessuna azione se l'esposizione è intenzionale."),
    500: ("BASSA", "VPN IPsec (IKE) esposta",
          "Il concentratore IKE è raggiungibile; la modalità aggressiva può rivelare hash della PSK.",
          "Preferire IKEv2/main mode e certificati al posto di PSK, limitare i peer autorizzati."),
    623: ("ALTA", "IPMI esposto",
          "IPMI 2.0 espone hash delle password recuperabili da remoto (CVE-2013-4786).",
          "Isolare l'interfaccia BMC in una rete di gestione dedicata."),
    1194: ("BASSA", "OpenVPN esposto",
          "Un server OpenVPN risponde dalla rete.", "Verificare tls-auth/tls-crypt e mantenerlo aggiornato."),
    1434: ("MEDIA", "SQL Server Browser esposto",
           "Rivela istanze e porte di SQL Server ed è abusabile per amplificazione.",
           "Disabilitare il servizio se non necessario e filtrare UDP/1434."),
    1900: ("MEDIA", "SSDP/UPnP esposto",
           "UPnP raggiungibile dalla rete: rischio di abuso per amplificazione e di apertura non voluta di porte.",
           "Disabilitare UPnP sull'interfaccia esposta."),
    3478: ("BASSA", "STUN/TURN esposto",
           "Un server STUN/TURN è raggiungibile; TURN mal configurato può essere abusato come relay.",
           "Richiedere autenticazione TURN e limitare il relay di traffico."),
    4500: ("BASSA", "IPsec NAT-T esposto",
           "Traffico IPsec con incapsulamento NAT-T raggiungibile dalla rete.",
           "Come per IKE/500: IKEv2, certificati e filtro sui peer."),
    5060: ("MEDIA", "SIP esposto",
           "SIP esposto è bersaglio di enumerazione utenti, brute force e frodi telefoniche.",
           "Filtrare verso i peer noti, usare TLS+SRTP e strumenti anti-abuso (fail2ban/IDS)."),
    5353: ("BASSA", "mDNS esposto",
           "Il servizio mDNS rivela nomi host e servizi della rete locale.",
           "Disabilitare mDNS sulle interfacce non necessarie."),
    5683: ("MEDIA", "CoAP (IoT) esposto",
           "CoAP esposto è abusabile per amplificazione DDoS e data leak di dispositivi IoT.",
           "Limitare l'accesso e richiedere DTLS."),
    11211: ("ALTA", "Memcached accessibile via UDP",
            "Memcached su UDP è il vettore classico di attacchi DDoS ad amplificazione e di data leak.",
            "Disabilitare UDP (-U 0), bind su localhost e filtrare."),
    27015: ("INFO", "Game server (Source engine) raggiungibile",
            "Un server di gioco Source engine risponde alle query A2S.",
            "Nessuna azione se l'esposizione è intenzionale."),
}

NOTE_BANNER = " (Rilevamento basato sul banner: possibili falsi positivi per via del backporting.)"

# regex banner -> (severità, titolo, descrizione, rimedio)
VERSION_RULES = [
    (r"vsFTPd 2\.3\.4", "CRITICA", "vsFTPd 2.3.4 – backdoor (CVE-2011-2523)",
     "Questa versione contiene una backdoor nota.", "Aggiornare vsFTPd."),
    (r"ProFTPD 1\.3\.[0-5]", "ALTA", "ProFTPD 1.3.x datato (es. CVE-2015-3306 mod_copy)",
     "Versioni vecchie di ProFTPD hanno vulnerabilità note." + NOTE_BANNER, "Aggiornare ProFTPD."),
    (r"Apache/2\.4\.(49|50)\b", "CRITICA", "Apache 2.4.49/2.4.50 – path traversal/RCE (CVE-2021-41773/42013)",
     "Queste versioni sono vulnerabili a path traversal e possibile RCE.", "Aggiornare Apache ad almeno 2.4.51."),
    (r"Apache/2\.2\.", "MEDIA", "Apache 2.2 non più supportato",
     "Il ramo 2.2 è a fine vita e non riceve patch di sicurezza." + NOTE_BANNER, "Migrare ad Apache 2.4."),
    (r"Microsoft-IIS/([1-7])\.", "MEDIA", "IIS obsoleto",
     "Versioni IIS <= 7.x sono a fine supporto." + NOTE_BANNER, "Aggiornare Windows Server/IIS."),
    (r"PHP/(5\.|7\.[0-3])", "MEDIA", "PHP a fine vita",
     "Il ramo PHP rilevato non riceve più patch di sicurezza." + NOTE_BANNER, "Aggiornare PHP a una versione supportata."),
    (r"OpenSSL/(0\.|1\.0)", "MEDIA", "OpenSSL obsoleto",
     "Il ramo OpenSSL rilevato è a fine vita." + NOTE_BANNER, "Aggiornare OpenSSL."),
]


# --------------------------------------------------------------------------
# Gestione regole (predefinite + importate da JSON)
# --------------------------------------------------------------------------
def _norm_sev(value) -> str:
    s = str(value).strip()
    if s.lower() in SEV_ALIASES:
        return SEV_ALIASES[s.lower()]
    if s.upper() in SEV_RANK:
        return s.upper()
    raise ValueError(f"severità non valida: {value!r} (usa CRITICA, ALTA, MEDIA, BASSA, INFO)")


def make_rule(d, kind: str, origin: str) -> dict:
    """Valida un dizionario e lo trasforma in una regola interna. Solleva ValueError."""
    if not isinstance(d, dict):
        raise ValueError("la regola deve essere un oggetto JSON")
    title = str(d.get("title", "")).strip()
    if not title:
        raise ValueError("campo 'title' mancante")
    if "severity" not in d:
        raise ValueError("campo 'severity' mancante")
    rule = {
        "origin": origin, "kind": kind, "severity": _norm_sev(d["severity"]),
        "title": title[:200],
        "description": str(d.get("description", ""))[:1000],
        "remediation": str(d.get("remediation", ""))[:1000],
        "proto": "any", "port": None, "pattern": None, "regex": None,
    }
    proto = str(d.get("protocol", "tcp" if kind == "port" else "any")).strip().lower()
    if proto not in ("tcp", "udp", "any"):
        raise ValueError(f"protocol non valido: {proto!r} (tcp, udp, any)")
    rule["proto"] = proto
    if kind == "port":
        port = d.get("port")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("campo 'port' non valido (intero tra 1 e 65535)")
        rule["port"] = port
    else:
        pattern = d.get("pattern")
        if not isinstance(pattern, str) or not pattern.strip():
            raise ValueError("campo 'pattern' mancante")
        if len(pattern) > 300:
            raise ValueError("'pattern' troppo lungo (max 300 caratteri)")
        try:
            rule["regex"] = re.compile(pattern, re.IGNORECASE)
        except re.error as e:
            raise ValueError(f"regex non valida: {e}") from None
        rule["pattern"] = pattern
    return rule


def default_rules() -> list[dict]:
    rules = []
    for port, (sev, title, desc, fix) in PORT_RULES.items():
        rules.append(make_rule(dict(protocol="tcp", port=port, severity=sev, title=title,
                                    description=desc, remediation=fix), "port", "predefinita"))
    for port, (sev, title, desc, fix) in UDP_PORT_RULES.items():
        rules.append(make_rule(dict(protocol="udp", port=port, severity=sev, title=title,
                                    description=desc, remediation=fix), "port", "predefinita"))
    for rx, sev, title, desc, fix in VERSION_RULES:
        rules.append(make_rule(dict(protocol="any", pattern=rx, severity=sev, title=title,
                                    description=desc, remediation=fix), "version", "predefinita"))
    return rules


class RuleSet:
    def __init__(self):
        self.rules: list[dict] = default_rules()

    @staticmethod
    def _key(r):
        return (r["kind"], r["proto"], r["port"] if r["kind"] == "port" else r["pattern"], r["title"])

    def custom_count(self) -> int:
        return sum(1 for r in self.rules if r["origin"] == "personalizzata")

    def reset(self):
        self.rules = default_rules()

    def remove_custom(self) -> int:
        before = len(self.rules)
        self.rules = [r for r in self.rules if r["origin"] != "personalizzata"]
        return before - len(self.rules)

    def import_file(self, path: str, replace: bool = False):
        """Importa regole da JSON. Restituisce (aggiunte, duplicate_saltate, errori)."""
        if os.path.getsize(path) > 1_000_000:
            raise ValueError("File troppo grande (max 1 MB).")
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict) or not ("port_rules" in data or "version_rules" in data):
            raise ValueError("Formato non valido: servono le chiavi 'port_rules' e/o 'version_rules'.")
        new, errors = [], []
        for section, kind in (("port_rules", "port"), ("version_rules", "version")):
            items = data.get(section, [])
            if not isinstance(items, list):
                errors.append(f"{section}: deve essere una lista")
                continue
            if len(items) > 1000:
                errors.append(f"{section}: troppe regole, importate solo le prime 1000")
                items = items[:1000]
            for i, item in enumerate(items):
                try:
                    new.append(make_rule(item, kind, "personalizzata"))
                except ValueError as e:
                    errors.append(f"{section}[{i}]: {e}")
        if replace and new:
            self.rules = new
            return len(new), 0, errors
        existing = {self._key(r) for r in self.rules}
        added = skipped = 0
        for r in new:
            k = self._key(r)
            if k in existing:
                skipped += 1
                continue
            existing.add(k)
            self.rules.append(r)
            added += 1
        return added, skipped, errors

    def export_file(self, path: str):
        port_rules, version_rules = [], []
        for r in self.rules:
            base = dict(protocol=r["proto"], severity=r["severity"], title=r["title"],
                        description=r["description"], remediation=r["remediation"])
            if r["kind"] == "port":
                port_rules.append({"port": r["port"], **base})
            else:
                version_rules.append({"pattern": r["pattern"], **base})
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({
                "_comment": "Regole NetSweeper. severity: CRITICA|ALTA|MEDIA|BASSA|INFO; "
                            "protocol: tcp|udp|any; 'pattern' è una regex applicata al banner.",
                "port_rules": port_rules, "version_rules": version_rules,
            }, fh, indent=2, ensure_ascii=False)


# --------------------------------------------------------------------------
# Utilità di parsing
# --------------------------------------------------------------------------
def expand_targets(text: str) -> list[str]:
    """Accetta: IP (v4/v6), CIDR, range (a.b.c.1-50 o IP-IP), hostname,
    separati da virgola/spazio. Gli IPv6 letterali possono essere scritti
    anche tra parentesi quadre (es. [::1])."""
    hosts: list[str] = []
    for part in re.split(r"[,\s;]+", text.strip()):
        part = part.strip("[]")  # eventuali parentesi quadre degli IPv6 letterali
        if not part:
            continue
        if "/" in part:
            net = ipaddress.ip_network(part, strict=False)
            if net.num_addresses > MAX_HOSTS:
                raise ValueError(f"Rete troppo ampia ({net.num_addresses} indirizzi, max {MAX_HOSTS}).")
            it = net.hosts() if net.num_addresses > 2 else iter(net)
            hosts += [str(h) for h in it]
            continue
        m = re.fullmatch(r"(\d+\.\d+\.\d+\.)(\d+)-(\d+)", part)
        if m:
            a, b = int(m[2]), int(m[3])
            hosts += [f"{m[1]}{i}" for i in range(min(a, b), max(a, b) + 1)]
            continue
        m = re.fullmatch(r"(\d+\.\d+\.\d+\.\d+)-(\d+\.\d+\.\d+\.\d+)", part)
        if m:
            a, b = int(ipaddress.ip_address(m[1])), int(ipaddress.ip_address(m[2]))
            if abs(b - a) + 1 > MAX_HOSTS:
                raise ValueError("Range troppo ampio.")
            hosts += [str(ipaddress.ip_address(i)) for i in range(min(a, b), max(a, b) + 1)]
            continue
        try:
            ipaddress.ip_address(part)
            hosts.append(part)
        except ValueError:
            try:
                hosts.append(socket.gethostbyname(part))  # hostname (IPv4)
            except OSError:
                # hostname risolvibile solo in IPv6
                addr = socket.getaddrinfo(part, None, socket.AF_INET6)[0][4][0]
                hosts.append(addr.split("%")[0])
    seen, out = set(), []
    for h in hosts:
        if h not in seen:
            seen.add(h)
            out.append(h)
    if len(out) > MAX_HOSTS:
        raise ValueError("Troppi host.")
    return out


def parse_ports(text: str, default=None) -> list[int]:
    default = TOP_PORTS if default is None else default
    text = text.strip().lower()
    if text in ("", "top", "comuni"):
        return list(default)
    ports: set[int] = set()
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = (int(x) for x in part.split("-", 1))
            ports.update(range(min(a, b), max(a, b) + 1))
        else:
            ports.add(int(part))
    bad = [p for p in ports if not 1 <= p <= 65535]
    if bad:
        raise ValueError(f"Porte non valide: {bad[:5]}")
    return sorted(ports)


def host_key(h: str):
    try:
        return (0, int(ipaddress.ip_address(h)), h)
    except ValueError:
        return (1, 0, h)


# --------------------------------------------------------------------------
# Discovery host
# --------------------------------------------------------------------------
def ping_host(host, timeout):
    """Ping ICMP di un host. Restituisce ``(vivo, ttl_o_None)``.

    Su Windows usa ``ping -n/-w``, altrove ``ping -c/-W``; per gli IPv6
    aggiunge ``-6``. Il TTL viene letto dall'output del comando.
    """
    v6 = ":" in host
    if os.name == "nt":
        cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000))]
        if v6:
            cmd.append("-6")
        cmd.append(host)
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, int(timeout)))]
        if v6:
            cmd.append("-6")
        cmd.append(host)
        flags = 0
    try:
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           timeout=timeout + 2, creationflags=flags, text=True,
                           encoding="utf-8", errors="replace")
        if r.returncode != 0:
            return False, None
        m = re.search(r"ttl\s*=\s*(\d+)", r.stdout, re.IGNORECASE)
        return True, int(m.group(1)) if m else None
    except Exception:
        return False, None


def guess_os(ttl) -> str:
    """Stima euristica del sistema operativo dal TTL della risposta ping."""
    if ttl is None:
        return ""
    if ttl <= 64:
        return "Linux/Unix/macOS"
    if ttl <= 128:
        return "Windows"
    return "router/appliance"


def tcp_alive(host, timeout) -> bool:
    """Fallback di discovery TCP: True se una porta comune risponde (anche con RST)."""
    for p in DISCOVERY_PORTS:
        try:
            with socket.create_connection((host, p), min(timeout, 0.7)):
                return True
        except ConnectionRefusedError:
            return True  # l'host ha risposto con RST
        except Exception:
            continue
    return False


def check_host_alive(host, timeout):
    """Discovery di un singolo host.

    Restituisce ``(host, nome_dns, os_guess)`` se l'host risponde a ping o a
    una porta TCP comune, altrimenti None.
    """
    alive, ttl = ping_host(host, timeout)
    if not alive and not tcp_alive(host, timeout):
        return None
    try:
        name = socket.gethostbyaddr(host)[0]
    except Exception:
        name = ""
    return host, name, guess_os(ttl)


# --------------------------------------------------------------------------
# Probing TCP
# --------------------------------------------------------------------------
def _recv(sock, n=4096) -> bytes:
    try:
        return sock.recv(n)
    except Exception:
        return b""


def _der_tlv(data: bytes, i: int):
    """Legge un TLV DER dalla posizione ``i``.

    Restituisce ``(tag, contenuto, fine)``. Supporta solo length form
    corta e lunga definita (sufficiente per i certificati X.509).
    """
    tag = data[i]
    i += 1
    ln = data[i]
    i += 1
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(data[i:i + n], "big")
        i += n
    return tag, data[i:i + ln], i + ln


# OID -> nome attributo dei Distinguished Name usati dal report
_DN_OIDS = {b"\x55\x04\x03": "commonName", b"\x55\x04\x0a": "organizationName"}


def _der_name(content: bytes) -> tuple:
    """Decodifica un ``Name`` X.509 in una tupla di RDN ``((nome, val), ...)``."""
    rdns = []
    i = 0
    while i < len(content):
        _, rdn, i = _der_tlv(content, i)  # SET OF AttributeTypeAndValue
        atvs = []
        j = 0
        while j < len(rdn):
            _, atv, j = _der_tlv(rdn, j)  # SEQUENCE { OID, value }
            k = 0
            _, oid, k = _der_tlv(atv, k)
            _, val, k = _der_tlv(atv, k)
            atvs.append((_DN_OIDS.get(oid, oid.hex()),
                         val.decode("utf-8", "replace")))
        rdns.append(tuple(atvs))
    return tuple(rdns)


def _der_time(tag: int, content: bytes) -> datetime:
    """Converte UTCTime (0x17) o GeneralizedTime (0x18) in ``datetime``."""
    s = content.decode("ascii").rstrip("Z").split(".")[0]
    fmt = ("%y%m%d%H%M%S" if len(s) == 12 else "%y%m%d%H%M") if tag == 0x17 \
        else ("%Y%m%d%H%M%S" if len(s) == 14 else "%Y%m%d%H%M")
    return datetime.strptime(s, fmt)


def _decode_cert_der(der: bytes) -> dict:
    """Decodifica minima di un certificato X.509 DER.

    Restituisce ``{"subject": …, "issuer": …, "notAfter": datetime}``;
    subject/issuer nel formato di ``_der_name``.
    """
    _, cert, _ = _der_tlv(der, 0)       # Certificate SEQUENCE
    _, tbs, _ = _der_tlv(cert, 0)       # tbsCertificate SEQUENCE
    i = 0
    tag, _, i = _der_tlv(tbs, i)        # [0] version (opzionale) o serialNumber
    if tag == 0xA0:
        _, _, i = _der_tlv(tbs, i)      # serialNumber
    _, _, i = _der_tlv(tbs, i)          # signature (algoritmo)
    _, issuer_c, i = _der_tlv(tbs, i)   # issuer Name
    _, validity, i = _der_tlv(tbs, i)   # validity SEQUENCE
    _, subject_c, _ = _der_tlv(tbs, i)  # subject Name
    _, _, j = _der_tlv(validity, 0)     # notBefore
    tag, not_after, _ = _der_tlv(validity, j)
    return {"subject": _der_name(subject_c), "issuer": _der_name(issuer_c),
            "notAfter": _der_time(tag, not_after)}


def _cert_meta(tls_sock) -> dict:
    """Estrae dal certificato TLS del peer: CN, emittente, autofirma e giorni
    alla scadenza. Decodifica il DER con un parser ASN.1 interno."""
    try:
        der = tls_sock.getpeercert(binary_form=True)
        if not der:
            return {}
        cert = _decode_cert_der(der)

        def _first(rdns):
            return dict(r[0] for r in rdns)
        subj = _first(cert["subject"])
        iss = _first(cert["issuer"])
        out = {"cert_cn": subj.get("commonName", ""),
               "cert_issuer": iss.get("organizationName") or iss.get("commonName", ""),
               "cert_selfsigned": cert["subject"] == cert["issuer"]}
        exp = cert["notAfter"]
        out["cert_expiry"] = exp.strftime("%d/%m/%Y")
        out["cert_days"] = (exp - datetime.now()).days
        return out
    except Exception:
        return {}


def host_header(host: str) -> str:
    """Valore dell'header HTTP ``Host`` (parentesi quadre per IPv6 letterale)."""
    return f"[{host}]" if ":" in host else host


def http_probe(host, port, timeout, tls):
    raw = socket.create_connection((host, port), timeout)
    raw.settimeout(timeout)
    sock = raw
    meta = {}
    try:
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(raw, server_hostname=host)
            meta["tls"] = sock.version()
            ciph = sock.cipher()
            if ciph:
                meta["cipher"] = ciph[0]
            meta.update(_cert_meta(sock))
        method = "GET" if port in (9200, 2375, 5601) else "HEAD"
        path = "/version" if port == 2375 else "/"
        req = (f"{method} {path} HTTP/1.1\r\nHost: {host_header(host)}\r\n"
               f"User-Agent: NetSweeper/{VERSION}\r\n"
               f"Accept: */*\r\nConnection: close\r\n\r\n")
        sock.sendall(req.encode())
        data = b""
        while len(data) < 16384:
            chunk = _recv(sock, 4096)
            if not chunk:
                break
            data += chunk
    finally:
        try:
            sock.close()
        except Exception:
            pass
    text = data.decode("latin-1", "replace")
    head, _, body = text.partition("\r\n\r\n")
    lines = head.split("\r\n")
    status = lines[0] if lines else ""
    headers = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    meta.update(headers=headers, body=body[:2000], status=status, https=tls)
    banner = status
    if "server" in headers:
        banner += f" | Server: {headers['server']}"
    if "x-powered-by" in headers:
        banner += f" | X-Powered-By: {headers['x-powered-by']}"
    if tls:
        banner += f" | {meta['tls']}"
    return banner.strip(), meta


def probe_service(host, port, timeout):
    """TCP: restituisce (servizio, banner, meta)."""
    svc = SERVICES.get(port, "sconosciuto")
    meta: dict = {}
    banner = ""
    try:
        if port in TLS_PORTS or port in HTTP_PORTS:
            attempts = [True, False] if port in TLS_PORTS else [False]
            for tls in attempts:
                try:
                    banner, meta = http_probe(host, port, timeout, tls)
                except Exception:
                    continue
                if (not tls and port in HTTP_PORTS
                        and not meta.get("status", "").startswith("HTTP")):
                    # risposta non HTTP (es. alert TLS binario): la porta
                    # "http-alt" può servire HTTPS → riprova con TLS
                    try:
                        banner, meta = http_probe(host, port, timeout, True)
                    except Exception:
                        pass
                break
            return svc, banner, meta

        sock = socket.create_connection((host, port), timeout)
        sock.settimeout(min(timeout, 1.5))
        try:
            if port == 6379:
                sock.sendall(b"PING\r\n")
                r = _recv(sock).decode("latin-1", "replace").strip()
                banner = r
                meta["redis_noauth"] = r.startswith("+PONG")
            elif port == 11211:
                sock.sendall(b"version\r\n")
                banner = _recv(sock).decode("latin-1", "replace").strip()
                meta["memcached_open"] = banner.startswith("VERSION")
            elif port == 5900:
                # VNC: il server invia "RFB xxx.yyy"; il client risponde e il
                # server elenca i security type (1 = nessuna autenticazione)
                v = _recv(sock)
                banner = v.decode("latin-1", "replace").strip()
                if v.startswith(b"RFB "):
                    sock.sendall(b"RFB 003.008\n")
                    sec = _recv(sock, 64)
                    meta["vnc_noauth"] = (sec[:1] != b"\x00" and b"\x01" in sec) \
                        or int.from_bytes(sec[:4], "big") == 1
            elif port == 2181:
                # Zookeeper: comando four-letter 'srvr' (lettura di stato)
                sock.sendall(b"srvr")
                text = _recv(sock).decode("latin-1", "replace")
                if text.lower().startswith("zookeeper"):
                    banner = text.splitlines()[0].strip()
                    meta["zk_open"] = True
            elif port == 1883:
                # MQTT CONNECT con client id anonimo → CONNACK rc=0 se aperto
                client = b"netsweeper"
                vh = b"\x00\x04MQTT\x04\x02\x00\x3c"
                pl = struct.pack(">H", len(client)) + client
                sock.sendall(b"\x10" + bytes([len(vh) + len(pl)]) + vh + pl)
                r = _recv(sock, 4)
                if len(r) >= 4 and r[0] == 0x20:
                    meta["mqtt_anon"] = r[3] == 0
                    banner = f"MQTT CONNACK rc={r[3]}"
            elif port == 27017:
                # MongoDB OP_QUERY isMaster: se risponde non serve autenticazione
                doc = struct.pack("<i", 20) + b"\x10ismaster\x00\x01\x00\x00\x00\x00"
                body = (struct.pack("<i", 0) + b"admin.$cmd\x00"
                        + struct.pack("<ii", 0, -1) + doc)
                sock.sendall(struct.pack("<iiii", 16 + len(body), 1, 0, 2004) + body)
                r = _recv(sock)
                meta["mongo_noauth"] = b"ismaster" in r or b"maxWireVersion" in r
                if meta["mongo_noauth"]:
                    banner = "MongoDB: risposta isMaster senza autenticazione"
            else:
                banner = _recv(sock).decode("latin-1", "replace").strip()
                if port == 21 and banner.startswith("220"):
                    sock.sendall(b"USER anonymous\r\n")
                    _recv(sock)
                    sock.sendall(b"PASS anonymous@example.com\r\n")
                    meta["ftp_anon"] = _recv(sock).startswith(b"230")
        finally:
            sock.close()
    except Exception:
        pass
    banner = banner.replace("\r", " ").replace("\n", " ")[:200]
    return svc, banner, meta


# --------------------------------------------------------------------------
# Probing UDP
# --------------------------------------------------------------------------
# Probe innocui: richieste di sola lettura / "ping" dei rispettivi protocolli.
_DNS_QUERY = (struct.pack(">HHHHHH", 0x4E53, 0x0100, 1, 0, 0, 0)
              + b"\x07example\x03com\x00" + struct.pack(">HH", 1, 1))
_NBNS_QUERY = (struct.pack(">HHHHHH", 0x8094, 0, 1, 0, 0, 0)
               + b"\x20CK" + b"A" * 30 + b"\x00" + struct.pack(">HH", 0x0021, 0x0001))
_RPC_NULL = struct.pack(">10I", 0x4E53, 0, 2, 100000, 2, 0, 0, 0, 0, 0)
_SNMP_SYSDESCR_OID = bytes.fromhex("2b06010201010100")  # 1.3.6.1.2.1.1.1.0
_SNMP_GET = (  # SNMPv1 GetRequest per sysDescr.0, community "public"
    b"\x30\x26"                                  # SEQUENCE (38 byte)
    b"\x02\x01\x00"                              # versione: v1
    b"\x04\x06public"                            # community
    b"\xa0\x19"                                  # GetRequest-PDU (25 byte)
    b"\x02\x01\x01\x02\x01\x00\x02\x01\x00"      # request-id, error-status, error-index
    b"\x30\x0e\x30\x0c"                          # varbind list / varbind
    b"\x06\x08" + _SNMP_SYSDESCR_OID + b"\x05\x00"
)

# SIP OPTIONS request: provoca una risposta di stato da server PBX/proxy
_SIP_OPTIONS = (b"OPTIONS sip:probe SIP/2.0\r\n"
                b"Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-netsweeper;rport\r\n"
                b"From: <sip:netsweeper@127.0.0.1>;tag=nsprobe\r\n"
                b"To: <sip:probe@127.0.0.1>\r\n"
                b"Call-ID: netsweeper-probe@127.0.0.1\r\n"
                b"CSeq: 1 OPTIONS\r\nMax-Forwards: 70\r\n"
                b"Contact: <sip:netsweeper@127.0.0.1:5060>\r\n"
                b"Accept: application/sdp\r\nContent-Length: 0\r\n\r\n")

# IKEv1 main mode: ISAKMP SA con proposta 3DES/SHA1/PSK/DH2.
# La maggior parte dei gateway risponde con la propria SA o con una notify.
_IKE_ATTRS = b"".join(
    struct.pack(">HH", 0x8000 | t, v)
    for t, v in ((1, 5), (2, 2), (3, 1), (4, 2))  # enc=3DES, hash=SHA1, auth=PSK, gruppo DH 2
)
_IKE_TRANSFORM = (b"\x00\x00" + struct.pack(">H", 8 + len(_IKE_ATTRS))
                  + b"\x01\x01\x00\x00" + _IKE_ATTRS)
_IKE_PROPOSAL = (b"\x03\x00" + struct.pack(">H", 8 + len(_IKE_TRANSFORM))
                 + b"\x01\x01\x00\x01" + _IKE_TRANSFORM)
_IKE_SA = (b"\x00\x00" + struct.pack(">H", 12 + len(_IKE_PROPOSAL))
           + b"\x00\x00\x00\x01" + b"\x00\x00\x00\x01" + _IKE_PROPOSAL)
_IKE_PROBE = (b"\x53\x77\x65\x65\x70\x65\x72\x21" + b"\x00" * 8   # cookie init / resp
              + b"\x01\x10\x02\x00"                              # next=SA, v1.0, main mode
              + b"\x00\x00\x00\x00"                              # message id
              + struct.pack(">I", 28 + len(_IKE_SA)) + _IKE_SA)

# mDNS: query PTR per l'enumerazione dei servizi (_services._dns-sd._udp.local)
_MDNS_QUERY = (struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0)
               + b"\x09_services\x07_dns-sd\x04_udp\x05local\x00"
               + struct.pack(">HH", 12, 1))

# CLDAP searchRequest su rootDSE (netlogon/Active Directory)
_CLDAP_SEARCH = (b"\x30\x25\x02\x01\x01\x63\x20\x04\x00\x0a\x01\x00\x0a\x01\x00"
                 b"\x02\x01\x00\x02\x01\x00\x01\x01\x00\x87\x0bobjectClass\x30\x00")

# QUIC Initial con versione 0x00000000: i server rispondono con Version Negotiation.
# L'Initial deve essere almeno di 1200 byte (padding con zeri).
_QUIC_PROBE = (b"\xc0" + b"\x00" * 4                             # long header, versione 0
               + b"\x08" + b"\x53\x77\x65\x65\x70\x65\x72\x21"   # DCID len + DCID
               + b"\x00").ljust(1200, b"\x00")                   # SCID len 0, padding

# STUN Binding Request (magic cookie 0x2112A442)
_STUN_BIND = (b"\x00\x01\x00\x00" + b"\x21\x12\xa4\x42"
              + b"\x53\x77\x65\x65\x70\x65\x72\x21\x53\x74\x75\x6e")

# OpenVPN P_CONTROL_HARD_RESET_CLIENT_V2 (opcode 7 << 3)
_OPENVPN_PROBE = b"\x38" + b"\x01\x02\x03\x04\x05\x06\x07\x08" + b"\x00" * 5

# XDMCP QUERY (versione 1): i risponditori inviano WILLING o REFUSE
_XDMCP_QUERY = struct.pack(">HHH", 1, 2, 0)

# A2S_INFO dei server Source engine (Valve)
_A2S_INFO = b"\xff\xff\xff\xffTSource Engine Query\x00"

# CoAP GET /.well-known/core (CON, token vuoto)
_COAP_DISCOVER = b"\x40\x01\x00\x01" + b"\xbb.well-known" + b"\x04core"

UDP_PROBES = {
    19: b"x",
    53: _DNS_QUERY,
    69: b"\x00\x01netsweeper-probe.txt\x00octet\x00",
    111: _RPC_NULL,
    123: b"\x1b" + b"\x00" * 47,
    137: _NBNS_QUERY,
    161: _SNMP_GET,
    177: _XDMCP_QUERY,
    389: _CLDAP_SEARCH,
    443: _QUIC_PROBE,
    500: _IKE_PROBE,
    623: bytes.fromhex("0600ff06" "000011be" "80000000"),  # RMCP/ASF presence ping
    1194: _OPENVPN_PROBE,
    1434: b"\x02",
    1900: (b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
           b"MAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n"),
    3478: _STUN_BIND,
    4500: _IKE_PROBE,
    5060: _SIP_OPTIONS,
    5353: _MDNS_QUERY,
    5683: _COAP_DISCOVER,
    11211: b"\x00\x00\x00\x00\x00\x01\x00\x00version\r\n",
    27015: _A2S_INFO,
}


def udp_probe(host, port, timeout):
    """Invia un probe UDP. Restituisce i byte ricevuti, oppure None
    (porta chiusa via ICMP unreachable, filtrata o nessuna risposta)."""
    payload = UDP_PROBES.get(port, b"\x00")
    try:
        family, stype, proto, _, addr = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)[0]
    except OSError:
        return None
    for _ in range(2):  # UDP può perdere pacchetti: un secondo tentativo
        s = socket.socket(family, stype, proto)
        s.settimeout(timeout)
        try:
            s.connect(addr)
            s.send(payload)
            return s.recv(4096)
        except socket.timeout:
            continue
        except OSError:  # ConnectionRefused/Reset = ICMP port unreachable, o errore di rete
            return None
        finally:
            s.close()
    return None


def _snmp_sysdescr(data: bytes) -> str:
    i = data.find(_SNMP_SYSDESCR_OID)
    if i < 0:
        return ""
    j = i + len(_SNMP_SYSDESCR_OID)
    if j + 2 > len(data) or data[j] != 0x04:
        return ""
    ln, start = data[j + 1], j + 2
    if ln & 0x80:
        n = ln & 0x7F
        ln, start = int.from_bytes(data[j + 2:j + 2 + n], "big"), j + 2 + n
    return data[start:start + ln].decode("latin-1", "replace").replace("\r", " ").replace("\n", " ")[:150]


def udp_service_info(port, data: bytes):
    """Interpreta la risposta UDP. Restituisce (banner, meta)."""
    meta: dict = {}
    banner = ""
    try:
        if port == 53 and len(data) >= 12:
            flags = int.from_bytes(data[2:4], "big")
            answers = int.from_bytes(data[6:8], "big")
            ra, rcode = (flags >> 7) & 1, flags & 0xF
            banner = f"DNS: RA={ra} rcode={rcode} risposte={answers}"
            meta["dns_open_resolver"] = bool(flags >> 15) and ra == 1 and rcode == 0 and answers > 0
        elif port == 123 and len(data) >= 48:
            banner = f"NTP v{(data[0] >> 3) & 7} stratum {data[1]}"
        elif port == 161 and data[:1] == b"\x30":
            meta["snmp_public"] = b"\x04\x06public" in data
            descr = _snmp_sysdescr(data)
            banner = "SNMP" + (f": {descr}" if descr else " (risposta ricevuta)")
        elif port == 137 and len(data) > 57:
            names = []
            for k in range(min(data[56], 10)):
                raw = data[57 + 18 * k:57 + 18 * k + 15]
                if len(raw) == 15:
                    names.append(raw.decode("latin-1").strip())
            banner = "NetBIOS: " + ", ".join(dict.fromkeys(n for n in names if n))
        elif port == 1900:
            text = data.decode("latin-1", "replace")
            server = re.search(r"(?im)^server:\s*(.+)$", text)
            banner = "SSDP" + (f": {server.group(1).strip()}" if server else " (risposta ricevuta)")
        elif port == 69:
            banner = "TFTP: risposta ricevuta"
        elif port == 623:
            banner = "IPMI/RMCP: risposta ricevuta"
        elif port == 177 and len(data) >= 6:
            ops = {7: "WILLING", 8: "UNWILLING", 12: "MANAGE", 13: "REFUSE",
                   14: "FAILED", 15: "KEEPALIVE", 16: "ALIVE"}
            op = int.from_bytes(data[2:4], "big")
            banner = f"XDMCP: {ops.get(op, f'opcode {op}')}"
            meta["xdmcp"] = True
            if op == 7:  # WILLING: auth name, hostname, status string
                parts, i = [], 6
                for _ in range(3):
                    if i + 2 > len(data):
                        break
                    ln = int.from_bytes(data[i:i + 2], "big")
                    parts.append(data[i + 2:i + 2 + ln].decode("latin-1", "replace"))
                    i += 2 + ln
                if any(parts):
                    banner += " (" + ", ".join(p for p in parts if p) + ")"
        elif port == 389 and data[:1] == b"\x30":
            banner = "LDAP/CLDAP: risposta ricevuta (Active Directory / netlogon)"
            meta["cldap"] = True
        elif port == 443 and data[0] & 0x80 and len(data) >= 6:
            if data[1:5] == b"\x00" * 4:  # Version Negotiation
                i = 5 + 1 + data[5]
                if i < len(data):
                    i += 1 + data[i]
                vers = [int.from_bytes(data[j:j + 4], "big")
                        for j in range(i, len(data) - 3, 4)]
                banner = "QUIC: version negotiation" + (
                    " (versioni: " + ", ".join(f"0x{v:08x}" for v in vers) + ")"
                    if vers else "")
            else:
                v = int.from_bytes(data[1:5], "big")
                banner = f"QUIC: risposta long-header (versione 0x{v:08x})"
            meta["quic"] = True
        elif port in (500, 4500):
            d = data
            if len(d) >= 32 and d[:4] == b"\x00" * 4:
                d = d[4:]  # marcatore non-ESP dell'incapsulamento NAT-T
            if len(d) >= 28:
                banner = f"IKE/ISAKMP: risposta (next payload {d[16]}, exchange {d[18]})"
                meta["ike"] = True
        elif port == 1194:
            opcode = data[0] >> 3
            banner = ("OpenVPN: risposta hard reset del server" if opcode == 8
                      else f"OpenVPN: pacchetto opcode {opcode}")
            meta["openvpn"] = opcode == 8
        elif port == 3478 and len(data) >= 20 and data[4:8] == b"\x21\x12\xa4\x42":
            mtype = int.from_bytes(data[:2], "big")
            names = {0x0101: "Binding Response", 0x0111: "Binding Error",
                     0x0102: "Shared Secret Response"}
            banner = f"STUN/TURN: {names.get(mtype, f'message type 0x{mtype:04x}')}"
            i = 20
            while i + 4 <= len(data):  # attributo SOFTWARE (0x8022) = banner del server
                at, al = int.from_bytes(data[i:i + 2], "big"), int.from_bytes(data[i + 2:i + 4], "big")
                if at == 0x8022 and i + 4 + al <= len(data):
                    sw = data[i + 4:i + 4 + al].decode("latin-1", "replace").strip()
                    if sw:
                        banner += f" ({sw})"
                    break
                i += 4 + ((al + 3) & ~3)
            meta["stun"] = True
        elif port == 5060:
            text = data.decode("latin-1", "replace")
            banner = "SIP: " + text.split("\r\n", 1)[0].strip()
            m = re.search(r"(?im)^(?:server|user-agent):\s*(.+)$", text)
            if m:
                banner += f" | Server: {m.group(1).strip()}"
            meta["sip"] = True
        elif port == 5353 and len(data) >= 12:
            answers = int.from_bytes(data[6:8], "big")
            banner = f"mDNS: {answers} record in risposta"
            meta["mdns"] = True
        elif port == 5683 and len(data) >= 4:
            ver, code = data[0] >> 6, data[1]
            banner = f"CoAP v{ver}: code {code >> 5}.{code & 0x1f:02d}"
            if b"\xff" in data:  # payload marker
                payload = data[data.index(b"\xff") + 1:][:80]
                banner += f" | {payload.decode('latin-1', 'replace').strip()}"
            meta["coap"] = True
        elif port == 27015 and data[:4] == b"\xff" * 4 and len(data) > 5:
            if data[4] == 0x49:  # A2S_INFO reply
                name = data[6:].split(b"\x00", 1)[0].decode("latin-1", "replace")
                banner = f"Source engine: {name}" if name else "Source engine: risposta A2S"
            else:
                banner = f"Source engine: risposta tipo 0x{data[4]:02x}"
            meta["a2s"] = True
        elif port == 11211:
            # memcached UDP: risposta preceduta da un header binario di 8 byte
            # (request id, seq, num datagrammi, reserved)
            payload = data[8:] if len(data) > 8 else data
            banner = payload.decode("latin-1", "replace").strip()
    except Exception:
        pass
    if not banner:
        banner = "".join(chr(b) if 32 <= b < 127 else "." for b in data[:80])
    return banner[:200], meta


# --------------------------------------------------------------------------
# Analisi
# --------------------------------------------------------------------------
def analyze(host, port, svc, banner, meta, rules, proto="tcp") -> list[dict]:
    out = []

    def add(sev, title, desc, fix, origin="predefinita"):
        out.append(dict(host=host, port=port, protocol=proto, service=svc, severity=sev,
                        title=title, description=desc, remediation=fix, origin=origin))

    for r in rules:
        if r["proto"] not in ("any", proto):
            continue
        if r["kind"] == "port":
            if r["port"] == port:
                add(r["severity"], r["title"], r["description"], r["remediation"], r["origin"])
        elif banner and r["regex"].search(banner):
            add(r["severity"], r["title"], r["description"], r["remediation"], r["origin"])

    if proto == "udp":
        if meta.get("snmp_public"):
            add("ALTA", "SNMP: community 'public' accettata",
                "Chiunque può leggere informazioni di sistema e di rete; con una community di scrittura "
                "potrebbe anche modificarle.",
                "Disabilitare SNMP v1/v2c o usare SNMPv3, cambiare le community e filtrare le sorgenti.")
        if meta.get("dns_open_resolver"):
            add("MEDIA", "Resolver DNS aperto (ricorsione consentita)",
                "Il server risolve nomi per qualunque client: abusabile per attacchi di amplificazione DDoS.",
                "Limitare la ricorsione ai soli client autorizzati.")
        return out

    if meta.get("redis_noauth"):
        add("CRITICA", "Redis senza autenticazione",
            "Redis risponde a PING senza password: lettura/scrittura dati e potenziale RCE.",
            "Abilitare requirepass/ACL e filtrare la porta.")
    if meta.get("memcached_open"):
        add("ALTA", "Memcached accessibile senza autenticazione",
            "Il servizio risponde a comandi da rete.", "Bind su localhost e filtrare.")
    if meta.get("ftp_anon"):
        add("ALTA", "FTP: login anonimo consentito",
            "Il server accetta l'utente 'anonymous'.", "Disabilitare l'accesso anonimo.")
    if port == 9200 and '"cluster_name"' in meta.get("body", ""):
        add("ALTA", "Elasticsearch accessibile senza autenticazione",
            "L'API risponde senza credenziali.", "Abilitare security/auth e filtrare.")
    if meta.get("vnc_noauth"):
        add("ALTA", "VNC senza autenticazione",
            "Il server VNC accetta connessioni senza password (security type None).",
            "Abilitare l'autenticazione VNC e filtrare la porta.")
    if meta.get("zk_open"):
        add("MEDIA", "Zookeeper esposto (comandi four-letter)",
            "Zookeeper risponde a 'srvr' senza autenticazione: information disclosure.",
            "Filtrare la porta, disabilitare i 4lw o abilitare autenticazione/ACL.")
    if meta.get("mqtt_anon"):
        add("ALTA", "Broker MQTT senza autenticazione",
            "Il broker accetta connessioni anonime: lettura e pubblicazione dei topic.",
            "Abilitare autenticazione e ACL sul broker.")
    if meta.get("mongo_noauth"):
        add("ALTA", "MongoDB senza autenticazione",
            "Il server risponde a isMaster/hello senza credenziali.",
            "Abilitare l'autenticazione (--auth) e limitare con firewall.")
    if port == 5601 and meta.get("headers", {}).get("kbn-name"):
        add("INFO", "Console Kibana esposta",
            "La console Kibana risponde dalla rete: verificare che richieda autenticazione.",
            "Abilitare Elastic security e limitare l'accesso.")
    days = meta.get("cert_days")
    if days is not None:
        if days < 0:
            add("ALTA", "Certificato TLS scaduto",
                f"Il certificato è scaduto il {meta.get('cert_expiry')}.",
                "Rinnovare il certificato.")
        elif days <= 30:
            add("BASSA", f"Certificato TLS in scadenza ({days} giorni)",
                f"Il certificato scade il {meta.get('cert_expiry')}.",
                "Pianificare il rinnovo.")
        if meta.get("cert_selfsigned"):
            add("INFO", "Certificato TLS autofirmato",
                f"Emittente = soggetto ({meta.get('cert_cn')}).",
                "Usare un certificato di una CA riconosciuta se il servizio è pubblico.")
    ciph = meta.get("cipher", "")
    if re.search(r"RC4|3DES|DES-CBC|NULL|EXPORT|anon", ciph):
        add("MEDIA", f"Cipher TLS debole ({ciph})",
            "Il server ha negoziato un cipher deprecato o debole.",
            "Disabilitare i cipher deboli nella configurazione TLS.")

    m = re.search(r"OpenSSH[_ ](\d+)\.(\d+)", banner)
    if m and (int(m[1]), int(m[2])) < (8, 5):
        add("MEDIA", f"OpenSSH {m[1]}.{m[2]} obsoleto",
            "Versioni precedenti alla 8.5 hanno CVE note (es. user enumeration, bug nel forwarding)."
            + NOTE_BANNER, "Aggiornare OpenSSH.")

    headers = meta.get("headers")
    if headers is not None and meta.get("status", "").startswith("HTTP"):
        missing = []
        if "x-content-type-options" not in headers:
            missing.append("X-Content-Type-Options")
        if "x-frame-options" not in headers and "content-security-policy" not in headers:
            missing.append("X-Frame-Options/CSP")
        if meta.get("https") and "strict-transport-security" not in headers:
            missing.append("Strict-Transport-Security")
        if missing:
            add("BASSA", "Header di sicurezza HTTP mancanti",
                "Mancano: " + ", ".join(missing) + ".", "Configurare gli header sul server/applicazione.")
        srv = headers.get("server", "")
        if re.search(r"\d+\.\d+", srv):
            add("INFO", "Versione del server esposta",
                f"Header Server: {srv}", "Ridurre la verbosità dell'header Server.")
    if meta.get("tls") in ("TLSv1", "TLSv1.1"):
        add("MEDIA", f"Protocollo {meta['tls']} obsoleto",
            "Il server negozia un protocollo TLS deprecato.", "Abilitare solo TLS 1.2/1.3.")
    return out


# --------------------------------------------------------------------------
# Item di scansione condivisi (worker GUI e CLI headless)
# --------------------------------------------------------------------------
def tcp_probe_item(host, port, timeout, rules):
    """Sonda una porta TCP già confermata aperta. Restituisce (open_dict, findings)."""
    svc, banner, meta = probe_service(host, port, max(timeout, 1.5))
    findings = analyze(host, port, svc, banner, meta, rules, "tcp")
    return dict(host=host, protocol="tcp", port=port, service=svc, banner=banner), findings


def tcp_scan_item(host, port, timeout, rules):
    """Verifica e sonda una porta TCP. Restituisce (open_dict, findings) o None."""
    try:
        with socket.create_connection((host, port), timeout):
            pass
    except Exception:
        return None
    return tcp_probe_item(host, port, timeout, rules)


def udp_scan_item(host, port, timeout, rules):
    """Probe UDP su una porta. Restituisce (open_dict, findings) o None."""
    data = udp_probe(host, port, max(timeout, 1.5))
    if data is None:
        return None
    svc = UDP_SERVICES.get(port, "sconosciuto")
    banner, meta = udp_service_info(port, data)
    findings = analyze(host, port, svc, banner, meta, rules, "udp")
    return dict(host=host, protocol="udp", port=port, service=svc, banner=banner), findings


# --------------------------------------------------------------------------
# Scansione SYN (raw socket) — sperimentale
# --------------------------------------------------------------------------
def _checksum(data: bytes) -> int:
    """Checksum Internet (RFC 1071) per header IP/TCP."""
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack(f">{len(data) // 2}H", data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def npcap_available() -> bool:
    """True se il driver Npcap è installato (Windows)."""
    if os.name != "nt":
        return False
    return any(os.path.exists(p) for p in (
        r"C:\Windows\System32\Npcap\wpcap.dll",
        r"C:\Windows\SysWOW64\Npcap\wpcap.dll"))


def _syn_scapy(host, port, timeout, source_port: int = 0) -> bool:
    """SYN scan tramite Scapy/Npcap (percorso consigliato su Windows).

    Richiede ``pip install scapy`` e il driver Npcap installato.
    """
    try:
        from scapy.all import IP, TCP, conf, sr1  # type: ignore
    except ImportError as e:
        raise PermissionError(
            "SYN scan su Windows richiede scapy + driver Npcap "
            "(pip install scapy, https://npcap.com)") from e
    conf.verb = 0
    sport = source_port or random.randint(40000, 60000)
    ans = sr1(IP(dst=host) / TCP(sport=sport, dport=port, flags="S"),
              timeout=timeout, verbose=0)
    if ans is None or not ans.haslayer(TCP):
        return False
    flags = int(ans[TCP].flags)
    if flags & 0x12 == 0x12:
        return True   # SYN-ACK
    if flags & 0x04:
        return False  # RST
    return False


def syn_scan_port(host, port, timeout, source_port: int = 0) -> bool:
    """Scansione SYN (solo IPv4, sperimentale).

    Restituisce True su SYN-ACK, False su RST o timeout. Su Windows usa
    Scapy/Npcap (i raw socket TCP sono bloccati dal sistema), altrove un
    raw socket costruito a mano. Solleva ``PermissionError`` se il mezzo
    non è disponibile e ``ValueError`` per bersagli IPv6.
    """
    if ":" in host:
        raise ValueError("SYN scan supporta solo bersagli IPv4")
    dst = socket.gethostbyname(host)  # IPv4
    if os.name == "nt":
        return _syn_scapy(host, port, timeout, source_port)
    src_port = source_port or random.randint(40000, 60000)
    # header TCP: SYN, data offset 5
    tcp = struct.pack(">HHIIHHHH", src_port, port, 0, 0, (5 << 12) | 0x02,
                      64240, 0, 0)
    try:
        src_ip = socket.gethostbyname(socket.gethostname())
    except OSError:
        src_ip = "127.0.0.1"
    pseudo = (socket.inet_aton(src_ip) + socket.inet_aton(dst)
              + struct.pack(">BBH", 0, socket.IPPROTO_TCP, len(tcp)))
    tcp = tcp[:16] + struct.pack(">H", _checksum(pseudo + tcp)) + tcp[18:]
    iph = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0xABCD, 0x4000,
                      64, socket.IPPROTO_TCP, 0,
                      socket.inet_aton(src_ip), socket.inet_aton(dst))
    iph = iph[:10] + struct.pack(">H", _checksum(iph)) + iph[12:]
    try:
        send_s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
        send_s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        recv_s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        recv_s.settimeout(timeout)
    except (OSError, PermissionError) as e:
        raise PermissionError(
            "raw socket non disponibile (privilegi o driver Npcap richiesti)") from e
    try:
        send_s.sendto(iph + tcp, (dst, port))
        end = time.time() + timeout
        while time.time() < end:
            data = recv_s.recv(1024)
            if len(data) < 40 or socket.inet_ntoa(data[12:16]) != dst:
                continue
            seg = data[(data[0] & 0x0F) * 4:]
            sp, dp = struct.unpack(">HH", seg[:4])
            if sp != port or dp != src_port:
                continue
            flags = seg[13]
            if flags & 0x12 == 0x12:
                return True   # SYN-ACK
            if flags & 0x04:
                return False  # RST
        return False
    except socket.timeout:
        return False
    finally:
        send_s.close()
        recv_s.close()


# --------------------------------------------------------------------------
# Diff tra scansioni
# --------------------------------------------------------------------------
def diff_scans(old: dict, new_ports: list, new_findings: list) -> dict:
    """Confronta un export precedente (dict con open_ports/findings) con i
    risultati attuali. Restituisce le liste ``*_added`` e ``*_removed``."""
    def pk(p):
        return (p.get("host"), p.get("protocol"), p.get("port"))

    def fk(f):
        return (f.get("host"), f.get("protocol"), f.get("port"), f.get("title"))

    op = {pk(p): p for p in old.get("open_ports", [])}
    np = {pk(p): p for p in new_ports}
    of = {fk(f): f for f in old.get("findings", [])}
    nf = {fk(f): f for f in new_findings}
    return {
        "ports_added": [np[k] for k in sorted(np.keys() - op.keys())],
        "ports_removed": [op[k] for k in sorted(op.keys() - np.keys())],
        "findings_added": [nf[k] for k in sorted(nf.keys() - of.keys())],
        "findings_removed": [of[k] for k in sorted(of.keys() - nf.keys())],
    }


# --------------------------------------------------------------------------
# Download regole da remoto
# --------------------------------------------------------------------------
def fetch_rules(url: str, timeout: float = 15) -> bytes:
    """Scarica un file di regole da URL (solo https, max 1 MB)."""
    if not url.lower().startswith("https://"):
        raise ValueError("Per sicurezza sono consentiti solo URL https://")
    req = urllib.request.Request(url,
                                 headers={"User-Agent": f"NetSweeper/{VERSION}"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read(1_000_001)
    if len(data) > 1_000_000:
        raise ValueError("File troppo grande (max 1 MB).")
    return data


def sha256_hex(data: bytes) -> str:
    """Digest SHA-256 esadecimale dei dati."""
    return hashlib.sha256(data).hexdigest()


# --------------------------------------------------------------------------
# Export XML (stile nmap) e Markdown
# --------------------------------------------------------------------------
def export_xml(path: str, meta: dict, open_ports: list, findings: list):
    """Esporta i risultati in XML con struttura ispirata a ``<nmaprun>``."""
    import xml.etree.ElementTree as ET
    started = meta.get("started")
    root = ET.Element("nmaprun", {
        "scanner": "netsweeper", "version": VERSION,
        "startstr": started.strftime("%d/%m/%Y %H:%M:%S")
        if isinstance(started, datetime) else str(started or "")})
    by_host: dict = {}
    for p in open_ports:
        by_host.setdefault(p["host"], []).append(p)
    for host in sorted(by_host, key=host_key):
        h = ET.SubElement(root, "host")
        ET.SubElement(h, "address", {"addr": host})
        ports_el = ET.SubElement(h, "ports")
        for p in sorted(by_host[host], key=lambda x: (x["protocol"], x["port"])):
            pe = ET.SubElement(ports_el, "port", {"protocol": p["protocol"],
                                                  "portid": str(p["port"])})
            ET.SubElement(pe, "state", {"state": "open"})
            svc = {"name": p.get("service", "")}
            if p.get("banner"):
                svc["product"] = p["banner"][:80]
            ET.SubElement(pe, "service", svc)
        fs = [f for f in findings if f["host"] == host]
        if fs:
            hs = ET.SubElement(h, "hostscript")
            for f in fs:
                ET.SubElement(hs, "script", {
                    "id": f"{f['severity']}:{f['title']}",
                    "output": f"{f['description']} | {f['remediation']}"})
    ET.ElementTree(root).write(path, encoding="utf-8", xml_declaration=True)


def _md_cell(s) -> str:
    return str(s).replace("|", "\\|")


def export_markdown(path: str, meta: dict, open_ports: list, findings: list):
    """Esporta i risultati come report Markdown con tabelle."""
    counts = {s: 0 for s in SEV_RANK}
    for f in findings:
        counts[f["severity"]] += 1
    started = meta.get("started")
    L = ["# Report NetSweeper", "", "| Campo | Valore |", "|---|---|"]
    for k, v in (("Data", started.strftime("%d/%m/%Y %H:%M:%S")
                  if isinstance(started, datetime) else started),
                 ("Bersagli", meta.get("targets", "—")),
                 ("Host scansionati", meta.get("n_hosts", "—")),
                 ("Porte TCP", meta.get("tcp_count", 0)),
                 ("Porte UDP", meta.get("udp_count", 0)),
                 ("Stato", "interrotta" if meta.get("stopped") else "completata")):
        L.append(f"| {k} | {_md_cell(v)} |")
    L += ["", "## Riepilogo severità", "",
          "| " + " | ".join(SEV_RANK) + " |",
          "|" + "---|" * len(SEV_RANK),
          "| " + " | ".join(str(counts[s]) for s in SEV_RANK) + " |",
          "", "## Problemi", "",
          "| Severità | Host | Porta | Problema | Rimedio |", "|---|---|---|---|---|"]
    for f in sorted(findings, key=lambda x: (-SEV_RANK[x["severity"]],
                                             host_key(x["host"]), x["port"])):
        L.append(f"| {f['severity']} | {f['host']} | {f['port']}/{f['protocol']} "
                 f"| {_md_cell(f['title'])} | {_md_cell(f['remediation'])} |")
    L += ["", "## Servizi rilevati", "",
          "| Host | Porta | Servizio | Banner |", "|---|---|---|---|"]
    for p in sorted(open_ports, key=lambda x: (host_key(x["host"]), x["protocol"],
                                               x["port"])):
        L.append(f"| {p['host']} | {p['port']}/{p['protocol']} "
                 f"| {_md_cell(p['service'])} | {_md_cell(p['banner'])[:80]} |")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(L) + "\n")


def write_output(path: str, meta: dict, open_ports: list, findings: list):
    """Scrive i risultati nel formato dedotto dall'estensione del file:
    .json, .csv, .xml, .md, .html (default: JSON)."""
    low = path.lower()
    meta_out = {k: (v.isoformat(timespec="seconds") if isinstance(v, datetime) else v)
                for k, v in meta.items()}
    if low.endswith(".csv"):
        with open(path, "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=["severity", "host", "protocol", "port",
                                               "service", "title", "description",
                                               "remediation", "origin"])
            w.writeheader()
            for f in sorted(findings, key=lambda x: -SEV_RANK[x["severity"]]):
                w.writerow(f)
    elif low.endswith(".xml"):
        export_xml(path, meta, open_ports, findings)
    elif low.endswith((".md", ".markdown")):
        export_markdown(path, meta, open_ports, findings)
    elif low.endswith((".html", ".htm")):
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(build_report_html(meta, open_ports, findings))
    else:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"scan": meta_out, "open_ports": open_ports,
                       "findings": findings}, fh, indent=2, ensure_ascii=False)


# --------------------------------------------------------------------------
# Modalità CLI headless
# --------------------------------------------------------------------------
def run_headless(opts) -> int:
    """Esegue la scansione senza GUI (argparse ``opts``) e scrive gli output."""
    try:
        hosts = expand_targets(opts.targets)
        tcp_ports = parse_ports(opts.ports, TOP_PORTS) if opts.tcp else []
        udp_ports = parse_ports(opts.udp_ports, UDP_PORTS) if opts.udp_ports else []
    except Exception as e:
        print(f"{tr('Input non valido')}: {e}", file=sys.stderr)
        return 2
    if not hosts or not (tcp_ports or udp_ports):
        print(tr("Nessun bersaglio o nessuna porta."), file=sys.stderr)
        return 2
    rules = RuleSet()
    for rf in opts.rules or []:
        try:
            added, skipped, errs = rules.import_file(rf, opts.replace_rules)
            print(tr("Regole da {f}: +{a} (dup {s}, errori {e})")
                  .format(f=rf, a=added, s=skipped, e=len(errs)))
        except (OSError, ValueError) as e:
            print(tr("Regole non importate da {f}: {e}").format(f=rf, e=e),
                  file=sys.stderr)
            return 2
    started = datetime.now()
    alive = hosts
    if opts.discovery:
        with ThreadPoolExecutor(max_workers=opts.threads) as ex:
            res = [r for r in ex.map(lambda h: check_host_alive(h, opts.timeout),
                                     hosts) if r]
        alive = [r[0] for r in res]
        print(tr("Host attivi: {a}/{n}").format(a=len(alive), n=len(hosts)))
    if not alive:
        print(tr("Nessun host attivo."))
        return 1

    syn_failed = syn_v6_warned = False

    def tcp_item(h, p, timeout, rules_list):
        """Item TCP: SYN scan se richiesto, altrimenti connect scan."""
        nonlocal syn_failed, syn_v6_warned
        if getattr(opts, "syn", False):
            if ":" in h:
                if not syn_v6_warned:
                    syn_v6_warned = True
                    print(tr("SYN scan non supportata su IPv6: uso la connect scan"),
                          file=sys.stderr)
            else:
                try:
                    if syn_scan_port(h, p, timeout):
                        return tcp_probe_item(h, p, timeout, rules_list)
                    return None
                except (OSError, PermissionError):
                    if not syn_failed:
                        syn_failed = True
                        print(tr("SYN scan non disponibile su questo sistema "
                                 "(privilegi/driver richiesti): uso la connect scan"),
                              file=sys.stderr)
        return tcp_scan_item(h, p, timeout, rules_list)

    items = ([(h, p, tcp_item) for h in alive for p in tcp_ports]
             + [(h, p, udp_scan_item) for h in alive for p in udp_ports])
    open_ports, findings = [], []
    with ThreadPoolExecutor(max_workers=opts.threads) as ex:
        for r in ex.map(lambda it: it[2](it[0], it[1], opts.timeout, rules.rules),
                        items):
            if r:
                op, fs = r
                open_ports.append(op)
                findings.extend(fs)
    meta = dict(started=started, ended=datetime.now(), stopped=False,
                targets=opts.targets, n_hosts=len(hosts),
                tcp_count=len(tcp_ports), udp_count=len(udp_ports),
                discovery=opts.discovery)
    print(tr("Servizi aperti: {op} — problemi: {f}")
          .format(op=len(open_ports), f=len(findings)))
    for out in opts.out or []:
        try:
            write_output(out, meta, open_ports, findings)
            print(tr("Scritto {out}").format(out=out))
        except OSError as e:
            print(tr("Impossibile scrivere {out}: {e}").format(out=out, e=e),
                  file=sys.stderr)
    if opts.db:
        sid = db.save_scan(meta, open_ports, findings)
        print(tr("Scansione salvata nello storico (id={sid})").format(sid=sid))
    return 0


# --------------------------------------------------------------------------
# Report HTML / PDF
# --------------------------------------------------------------------------
def build_report_html(meta: dict, open_ports: list, findings: list, rules_summary: str = "") -> str:
    """HTML compatibile sia con i browser sia con il motore di rich text di Qt (per il PDF)."""
    esc = html.escape
    counts = {s: 0 for s in SEV_RANK}
    for f in findings:
        counts[f["severity"]] += 1
    ordered = sorted(findings, key=lambda f: (-SEV_RANK[f["severity"]], host_key(f["host"]), f["port"]))

    started, ended = db.parse_dt(meta.get("started")), db.parse_dt(meta.get("ended"))
    duration = ""
    if started and ended:
        secs = int((ended - started).total_seconds())
        duration = f"{secs // 60} min {secs % 60} s"

    def th(text, width=""):
        w = f' width="{width}"' if width else ""
        return (f'<th{w} align="left" style="background-color:#37474f; color:#ffffff;">'
                f'{esc(text)}</th>')

    def sev_cell(sev):
        return (f'<td align="center" style="background-color:{SEV_COLOR[sev]}; color:#000000;">'
                f'<b>{esc(sev)}</b></td>')

    table_open = '<table width="100%" border="1" cellspacing="0" cellpadding="4">'

    # riepilogo per host
    per_host: dict = {}
    for p in open_ports:
        per_host.setdefault(p["host"], dict(ports=0, worst=-1, n=0))["ports"] += 1
    for f in findings:
        h = per_host.setdefault(f["host"], dict(ports=0, worst=-1, n=0))
        h["n"] += 1
        h["worst"] = max(h["worst"], SEV_RANK[f["severity"]])

    p = []
    p.append('<html><head><meta charset="utf-8"><title>Report NetSweeper</title>'
             '<style>body{font-family:Helvetica,Arial,sans-serif;font-size:9pt;color:#212121;}'
             'h1{font-size:20pt;color:#263238;}h2{font-size:13pt;color:#37474f;}'
             'td,th{font-size:8.5pt;}</style></head><body>')
    p.append("<h1>Report di scansione di rete</h1>")
    p.append(table_open)
    rows = [
        ("Data", started.strftime("%d/%m/%Y %H:%M:%S")
         if started else str(meta.get("started") or "—")),
        ("Durata", duration or "—"),
        ("Bersagli", meta.get("targets", "—")),
        ("Host scansionati", str(meta.get("n_hosts", "—"))),
        ("Host con servizi aperti", str(len({x["host"] for x in open_ports}))),
        ("Porte TCP scansionate", str(meta.get("tcp_count", 0))),
        ("Porte UDP scansionate", str(meta.get("udp_count", 0))),
        ("Discovery host", "sì" if meta.get("discovery") else "no"),
        ("Stato", "INTERROTTA dall'utente (risultati parziali)" if meta.get("stopped") else "completata"),
    ]
    if rules_summary:
        rows.append(("Regole di rilevamento", rules_summary))
    for k, v in rows:
        p.append(f'<tr><td width="30%" style="background-color:#eceff1;"><b>{esc(k)}</b></td>'
                 f'<td>{esc(str(v))}</td></tr>')
    p.append("</table>")

    p.append("<h2>1. Riepilogo dei problemi</h2>")
    p.append(table_open + "<tr>")
    for s in sorted(SEV_RANK, key=lambda x: -SEV_RANK[x]):
        p.append(f'<td align="center" style="background-color:{SEV_COLOR[s]}; color:#000000;">'
                 f'<b>{s}</b><br><span style="font-size:16pt;"><b>{counts[s]}</b></span></td>')
    p.append("</tr></table>")

    p.append("<h2>2. Riepilogo per host</h2>")
    if per_host:
        p.append(table_open + "<tr>" + th("Host", "30%") + th("Servizi aperti", "20%")
                 + th("Problemi", "20%") + th("Severità massima", "30%") + "</tr>")
        for host in sorted(per_host, key=lambda h: (-per_host[h]["worst"], host_key(h))):
            d = per_host[host]
            worst = RANK_SEV.get(d["worst"])
            cell = sev_cell(worst) if worst else '<td align="center">—</td>'
            p.append(f"<tr><td>{esc(host)}</td><td>{d['ports']}</td><td>{d['n']}</td>{cell}</tr>")
        p.append("</table>")
    else:
        p.append("<p>Nessun host con servizi aperti.</p>")

    p.append("<h2>3. Dettaglio dei problemi</h2>")
    if ordered:
        p.append(table_open + "<tr>" + th("Severità", "9%") + th("Host", "11%") + th("Porta", "8%")
                 + th("Problema", "20%") + th("Descrizione", "32%") + th("Rimedio", "20%") + "</tr>")
        for f in ordered:
            star = " *" if f.get("origin") == "personalizzata" else ""
            p.append(
                f"<tr>{sev_cell(f['severity'])}<td>{esc(f['host'])}</td>"
                f"<td>{f['port']}/{esc(f['protocol'])}<br>{esc(f['service'])}</td>"
                f"<td><b>{esc(f['title'])}</b>{star}</td>"
                f"<td>{esc(f['description'])}</td><td>{esc(f['remediation'])}</td></tr>")
        p.append("</table>")
        if any(f.get("origin") == "personalizzata" for f in ordered):
            p.append('<p style="color:#616161; font-size:8pt;">* rilevato da una regola personalizzata.</p>')
    else:
        p.append("<p>Nessun problema rilevato dalle regole attive.</p>")

    p.append("<h2>4. Servizi rilevati</h2>")
    if open_ports:
        p.append(table_open + "<tr>" + th("Host", "18%") + th("Porta", "10%") + th("Servizio", "14%")
                 + th("Banner / risposta", "58%") + "</tr>")
        for x in sorted(open_ports, key=lambda x: (host_key(x["host"]), x["protocol"], x["port"])):
            p.append(f"<tr><td>{esc(x['host'])}</td><td>{x['port']}/{esc(x['protocol'])}</td>"
                     f"<td>{esc(x['service'])}</td><td>{esc(x['banner'])}</td></tr>")
        p.append("</table>")
    else:
        p.append("<p>Nessun servizio rilevato.</p>")

    p.append('<p style="color:#616161; font-size:8pt;"><b>Note.</b> I rilevamenti basati sui banner sono '
             "euristici e possono generare falsi positivi o negativi (es. patch retroportate senza cambio di "
             "versione). Per UDP vengono riportate solo le porte che hanno risposto al probe: l'assenza di "
             "risposta può indicare porta chiusa, filtrata o servizio che ignora il probe. "
             "Verificare manualmente ogni risultato prima di intervenire. "
             f"Generato da NetSweeper il {datetime.now():%d/%m/%Y %H:%M}.</p>")
    p.append("</body></html>")
    return "".join(p)

# --------------------------------------------------------------------------
# Configurazione della scansione
# --------------------------------------------------------------------------
@dataclass
class ScanConfig:
    hosts: list = field(default_factory=list)
    ports: list = field(default_factory=list)       # TCP
    udp_ports: list = field(default_factory=list)   # UDP
    threads: int = 100
    timeout: float = 1.0
    discovery: bool = True
    rules: list = field(default_factory=list)
    syn: bool = False                               # SYN scan (raw socket)
