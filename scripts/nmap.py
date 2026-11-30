#!/usr/bin/env python3
"""Harmony: Nmap discovery, service inventory, weakness checks, and NSE scanning."""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import ipaddress
import datetime
import math
import os
import re
import shlex
import shutil
import subprocess
import sys
import threading
import xml.etree.ElementTree as ET

from pathlib import Path


#---------- Initialized later env variables ----------#

LOG_FILENAME = Path("./harmony.log")
LOG_LOCK = threading.Lock()
NMAP_LOCATION = ""

# CVSS v3.x/v4.0 severity labels classify scores from 9.0 through 10.0 as
# Critical. Keep the threshold in one place so it can be changed consistently.
CRITICAL_CVSS_THRESHOLD = 9.9

# Limit simultaneous host-specific script scans. Each Nmap process can create
# substantial network traffic, so avoid launching an unbounded number.
MAX_SCRIPT_SCAN_WORKERS = 5

# This phase runs many small NSE checks per host. Keep concurrency lower than
# the discovery phase to avoid an unnecessary burst of connections.
MAX_WEAKNESS_SCAN_WORKERS = 3

#---------- Initialized later env variables ----------#


#---------- Logger ----------#

def write_to_log_file(message: str, write_timestamp: bool = True) -> None:
    """Write a message to the log file and the console, safely across threads."""

    if write_timestamp:
        now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        message = f"[{now_str}] {message}"

    with LOG_LOCK:
        with LOG_FILENAME.open("a", encoding="utf-8") as log_file:
            log_file.write(f"{message}\n")

        print(message, flush=True)


def init_log_file() -> None:
    """Write the startup banner and initial log entry."""

    write_to_log_file("", write_timestamp=False)
    write_to_log_file("", write_timestamp=False)
    write_to_log_file("-- Harmony scanner --", write_timestamp=False)
    write_to_log_file("Starting scanner")


def end_log_file() -> None:
    """Write the shutdown message."""

    write_to_log_file("Shutting down scanner")


#---------- Logger ----------#


#---------- Environment checks ----------#

def check_root_privileges() -> None:
    """Ensure the scanner is running with root privileges."""

    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise PermissionError(
            "This scanner must be executed with root privileges. Run it using sudo."
        )


def check_nmap_availability() -> str:
    """Return the executable path for Nmap, or raise if it is unavailable."""

    nmap_path = shutil.which("nmap")

    if nmap_path is None:
        raise FileNotFoundError(
            "Nmap was not found. Please install Nmap before proceeding."
        )

    write_to_log_file(f"Nmap executable found: {nmap_path}")
    return nmap_path


#---------- Environment checks ----------#


#---------- Target handling ----------#

def resolve_targets(targets: list[str]) -> list[str]:
    """Use Nmap's -iL option when exactly one target argument is a file."""

    if len(targets) != 1:
        return targets

    target_path = Path(targets[0])

    if not target_path.exists():
        return targets

    if not target_path.is_file():
        raise ValueError(f"Target path is not a regular file: {target_path}")

    if not os.access(target_path, os.R_OK):
        raise PermissionError(f"Target file is not readable: {target_path}")

    return ["-iL", str(target_path)]


def get_target_description(targets: list[str]) -> str:
    """Return a readable description of the requested targets."""

    if len(targets) != 1:
        return ", ".join(targets)

    target_path = Path(targets[0])

    if target_path.is_file():
        return f"target file: {target_path}"

    return targets[0]


def format_host_port(host: str, port: int) -> str:
    """Format host:port pairs without making IPv6 addresses ambiguous."""

    if ":" in host and not host.startswith("["):
        return f"[{host}]:{port}"

    return f"{host}:{port}"


#---------- Target handling ----------#


#---------- XML parsing and service summaries ----------#

def parse_addresses_from_host(host: ET.Element) -> list[str]:
    """Return the IPv4 and IPv6 addresses recorded for an Nmap host."""

    addresses = []

    for address in host.findall("address"):
        address_type = address.get("addrtype")
        address_value = address.get("addr")

        if address_value and address_type in {"ipv4", "ipv6"}:
            addresses.append(address_value)

    return list(dict.fromkeys(addresses))


def parse_hostnames_from_host(host: ET.Element) -> list[str]:
    """Return hostnames recorded in the Nmap XML hostnames element."""

    hostnames = []

    for hostname in host.findall("./hostnames/hostname"):
        hostname_value = hostname.get("name")

        if hostname_value:
            hostnames.append(hostname_value)

    return list(dict.fromkeys(hostnames))


def parse_ports_from_host(host: ET.Element, protocol: str) -> list[int]:
    """Return confirmed open ports for one protocol from an Nmap host node."""

    ports = []

    for port in host.findall("./ports/port"):
        if port.get("protocol") != protocol:
            continue

        state = port.find("state")
        if state is None or state.get("state") != "open":
            continue

        port_id = port.get("portid")
        if port_id is None:
            continue

        try:
            ports.append(int(port_id))
        except ValueError:
            # Ignore malformed port identifiers rather than failing the scan.
            continue

    return sorted(set(ports))


def parse_discovery_xml(
    xml_file: Path,
    protocol: str
) -> tuple[dict[str, list[int]], dict[str, list[str]]]:
    """Parse one discovery XML file into open ports and host aliases.

    The first IP address is used as the canonical scan target. Remaining IP
    addresses and DNS names are retained as aliases for the text summaries.
    """

    protocol = protocol.lower()
    if protocol not in {"tcp", "udp"}:
        raise ValueError(f"Unsupported protocol: {protocol}")

    if not xml_file.is_file():
        raise FileNotFoundError(f"Nmap XML output was not found: {xml_file}")

    try:
        root = ET.parse(xml_file).getroot()
    except ET.ParseError as error:
        raise ValueError(f"Invalid Nmap XML in {xml_file}: {error}") from error
    except OSError as error:
        raise OSError(f"Unable to read Nmap XML file {xml_file}: {error}") from error

    discovered_ports: dict[str, list[int]] = {}
    host_aliases: dict[str, list[str]] = {}

    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") != "up":
            continue

        addresses = parse_addresses_from_host(host)
        hostnames = parse_hostnames_from_host(host)

        if not addresses and not hostnames:
            continue

        ports = parse_ports_from_host(host, protocol)
        if not ports:
            continue

        # Prefer an IP address for follow-up scans. Fall back to a hostname
        # only if the XML contains no IP address for this host.
        canonical_host = addresses[0] if addresses else hostnames[0]

        discovered_ports.setdefault(canonical_host, [])
        discovered_ports[canonical_host].extend(ports)

        aliases = [
            value
            for value in addresses[1:] + hostnames
            if value != canonical_host
        ]
        host_aliases.setdefault(canonical_host, [])
        host_aliases[canonical_host].extend(aliases)

    discovered_ports = {
        host_name: sorted(set(ports))
        for host_name, ports in sorted(discovered_ports.items())
    }
    host_aliases = {
        host_name: sorted(set(aliases))
        for host_name, aliases in sorted(host_aliases.items())
    }

    return discovered_ports, host_aliases


def parse_discovered_ports(xml_file: Path, protocol: str) -> dict[str, list[int]]:
    """Return confirmed open ports for each host in one discovery XML file."""

    discovered_ports, _ = parse_discovery_xml(xml_file, protocol)
    return discovered_ports


def write_service_summary(
    discovered_ports: dict[str, list[int]],
    output_file: Path,
    host_aliases: dict[str, list[str]] | None = None
) -> None:
    """Write IP:port and hostname:port pairs to a protocol summary file."""

    host_aliases = host_aliases or {}
    entries = set()

    for host, ports in discovered_ports.items():
        host_labels = [host, *host_aliases.get(host, [])]

        for label in host_labels:
            for port in ports:
                entries.add(format_host_port(label, port))

    with output_file.open("w", encoding="utf-8") as summary_file:
        for entry in sorted(entries):
            summary_file.write(f"{entry}\n")

    write_to_log_file(
        f"Wrote {len(entries)} service entries to {output_file}"
    )


def generate_service_summaries(
    output_dir: Path
) -> dict[str, dict[str, list[int]]]:
    """Parse discovery results and write separate TCP and UDP summaries."""

    udp_ports, udp_aliases = parse_discovery_xml(
        output_dir / "discovery_udp.xml",
        "udp"
    )
    tcp_ports, tcp_aliases = parse_discovery_xml(
        output_dir / "discovery_tcp.xml",
        "tcp"
    )

    write_service_summary(
        udp_ports,
        output_dir / "services_UDP.txt",
        udp_aliases
    )
    write_service_summary(
        tcp_ports,
        output_dir / "services_TCP.txt",
        tcp_aliases
    )

    return {"udp": udp_ports, "tcp": tcp_ports}


#---------- XML parsing and service summaries ----------#


#---------- Nmap command execution ----------#

def run_nmap_scan(
    scan_name: str,
    scan_options: list[str],
    target_arguments: list[str],
    output_prefix: Path,
    skip_host_discovery: bool
) -> None:
    """Execute a general Nmap scan and validate that its XML output exists."""

    command = [NMAP_LOCATION]

    if skip_host_discovery:
        command.append("-Pn")

    command.extend(scan_options)
    command.extend(["-oA", str(output_prefix)])
    command.extend(resolve_targets(target_arguments))

    write_to_log_file(
        f"Starting {scan_name} scan with command {shlex.join(command)}"
    )

    try:
        subprocess.run(command, check=True)
    except (OSError, subprocess.CalledProcessError) as error:
        write_to_log_file(f"{scan_name} scan failed: {error}")
        raise

    xml_output_file = Path(f"{output_prefix}.xml")
    if not xml_output_file.is_file():
        error_message = (
            f"{scan_name} scan completed but XML output was not found: "
            f"{xml_output_file}"
        )
        write_to_log_file(error_message)
        raise RuntimeError(error_message)

    write_to_log_file(f"{scan_name} scan completed successfully")
    write_to_log_file(f"XML output: {xml_output_file}")


def run_discovery_scans(args: argparse.Namespace) -> None:
    """Execute full TCP and top-1000 UDP discovery scans concurrently."""

    output_dir = args.output_dir
    output_dir.mkdir(parents=True, exist_ok=True)

    target_description = get_target_description(args.target)
    write_to_log_file(
        f"Starting parallel TCP and UDP discovery scans on {target_description}"
    )
    write_to_log_file(f"Output directory: {output_dir}")

    if args.s:
        scans = {
            "UDP discovery": {
                "scan_options": [
                    "-sU", "--top-ports", "1000",
                    "-T2", "--open", "--reason"
                ],
                "output_prefix": output_dir / "discovery_udp"
            },
            "TCP discovery": {
                "scan_options": [
                    "-sS", "-p-",
                    "-T2", "--open", "--reason"
                ],
                "output_prefix": output_dir / "discovery_tcp"
            }
        }
    else:
        scans = {
            "UDP discovery": {
                "scan_options": [
                    "-sU", "--top-ports", "1000",
                    "--min-rate", "4000", "--open", "--reason"
                ],
                "output_prefix": output_dir / "discovery_udp"
            },
            "TCP discovery": {
                "scan_options": [
                    "-sS", "-p-",
                    "--min-rate", "6000", "--open", "--reason"
                ],
                "output_prefix": output_dir / "discovery_tcp"
            }
        }

    failures = []

    with concurrent.futures.ThreadPoolExecutor(
        max_workers=len(scans)
    ) as executor:
        futures = {
            executor.submit(
                run_nmap_scan,
                scan_name,
                scan["scan_options"],
                args.target,
                scan["output_prefix"],
                args.pn
            ): scan_name
            for scan_name, scan in scans.items()
        }

        for future in concurrent.futures.as_completed(futures):
            scan_name = futures[future]
            try:
                future.result()
            except Exception as error:
                failures.append(f"{scan_name}: {error}")

    if failures:
        raise RuntimeError(
            "One or more discovery scans failed:\n" + "\n".join(failures)
        )

    write_to_log_file("All discovery scans completed successfully")


def get_hosts_to_scan_from_discovered_services(
    discovered_services: dict[str, list[int]]
) -> dict[str, list[int]]:
    """Return only hosts that have at least one discovered open port."""

    return {
        host: sorted(set(ports))
        for host, ports in sorted(discovered_services.items())
        if ports
    }


def sanitize_filename_component(value: str) -> str:
    """Replace characters unsuitable for a portable output filename."""

    return re.sub(r"[^A-Za-z0-9_.-]", "_", value)


def run_script_scan(
    host: str,
    ports: list[int],
    args: argparse.Namespace,
    protocol: str
) -> None:
    """Run version detection and NSE scripts on one host's discovered ports."""

    protocol = protocol.lower()
    if protocol not in {"tcp", "udp"}:
        raise ValueError(f"Unsupported protocol: {protocol}")

    unique_ports = sorted(set(ports))
    if not unique_ports:
        write_to_log_file(
            f"Skipping {protocol.upper()} script scan for {host}: no open ports"
        )
        return

    port_list = ",".join(str(port) for port in unique_ports)
    scan_type = "-sT" if protocol == "tcp" else "-sU"

    if args.s:
        script_categories = "default,safe"
        timing_options = ["-T2"]
    else:
        script_categories = "default,discovery,safe,auth,vuln"
        timing_options = ["--min-rate", "2000"]

    safe_host = sanitize_filename_component(host)
    output_prefix = args.output_dir / f"scripts_{protocol}_{safe_host}"

    command = [
        NMAP_LOCATION,
        "-Pn",
        scan_type,
        "-sV",
        "-p", port_list,
        *timing_options,
        "--script", script_categories,
        "-oA", str(output_prefix),
        host
    ]

    write_to_log_file(
        f"Starting {protocol.upper()} script scan for {host} on ports "
        f"{port_list} with scripts {script_categories}"
    )
    write_to_log_file(f"Command: {shlex.join(command)}")

    try:
        subprocess.run(command, check=True)
    except (OSError, subprocess.CalledProcessError) as error:
        write_to_log_file(
            f"{protocol.upper()} script scan failed for {host}: {error}"
        )
        raise

    xml_output_file = Path(f"{output_prefix}.xml")
    if not xml_output_file.is_file():
        error_message = (
            f"{protocol.upper()} script scan for {host} completed but XML "
            f"output was not found: {xml_output_file}"
        )
        write_to_log_file(error_message)
        raise RuntimeError(error_message)

    write_to_log_file(
        f"{protocol.upper()} script scan completed successfully for {host}"
    )
    write_to_log_file(f"XML output: {xml_output_file}")


def run_script_scans(
    discovered_services: dict[str, list[int]],
    args: argparse.Namespace,
    protocol: str
) -> None:
    """Run bounded, concurrent host-specific script scans for one protocol."""

    protocol = protocol.lower()
    if protocol not in {"tcp", "udp"}:
        raise ValueError(f"Unsupported protocol: {protocol}")

    hosts_to_scan = get_hosts_to_scan_from_discovered_services(
        discovered_services
    )

    if not hosts_to_scan:
        write_to_log_file(
            f"No confirmed open {protocol.upper()} ports found; "
            f"skipping {protocol.upper()} script scans"
        )
        return

    failures = []
    worker_count = min(len(hosts_to_scan), MAX_SCRIPT_SCAN_WORKERS)

    with concurrent.futures.ThreadPoolExecutor(
        max_workers=worker_count
    ) as executor:
        futures = {
            executor.submit(
                run_script_scan,
                host,
                ports,
                args,
                protocol
            ): host
            for host, ports in hosts_to_scan.items()
        }

        for future in concurrent.futures.as_completed(futures):
            host = futures[future]
            try:
                future.result()
            except Exception as error:
                failures.append(f"{host}: {error}")

    if failures:
        raise RuntimeError(
            f"One or more {protocol.upper()} script scans failed:\n" +
            "\n".join(failures)
        )

    write_to_log_file(
        f"All {protocol.upper()} script scans completed successfully"
    )


#---------- Nmap command execution ----------#


#---------- Service and weakness assessment ----------#

# Keep the NSE selection explicit. This avoids accidentally running every script
# in broad categories such as vuln, intrusive, or brute.
TCP_WEAKNESS_SCRIPTS = [
    "http-security-headers",
    "http-cookie-flags",
    "http-headers",
    "http-server-header",
    "ssl-cert",
    "ssl-enum-ciphers",
    "sslv2",
    "ssh2-enum-algos",
    "smb-protocols",
    "smb-security-mode",
    "smb2-security-mode",
    "rdp-enum-encryption",
]

UDP_WEAKNESS_SCRIPTS = [
    "snmp-info",
]

SERVICE_REPORT_COLUMNS = [
    "host",
    "hostnames",
    "protocol",
    "port",
    "state",
    "service",
    "product",
    "version",
    "tunnel",
    "service_method",
    "service_confidence",
]

WEAKNESS_REPORT_COLUMNS = [
    "host",
    "hostnames",
    "protocol",
    "port",
    "service",
    "product",
    "version",
    "severity",
    "finding",
    "evidence",
    "nse_script",
]

# This is an intentionally conservative legacy-algorithm baseline. It is a
# starting point for an organization-specific SSH policy, not a universal
# statement that every listed algorithm is equally exploitable.
MEDIUM_SSH_ALGORITHMS = [
    "diffie-hellman-group1-sha1",
    "ssh-dss",
    "ssh-rsa",
    "3des-cbc",
    "blowfish-cbc",
    "arcfour",
    "arcfour128",
    "arcfour256",
    "hmac-md5",
    "hmac-md5-96",
    "hmac-sha1-96",
]

LOW_SSH_ALGORITHMS = [
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group-exchange-sha1",
    "aes128-cbc",
    "aes192-cbc",
    "aes256-cbc",
    "cast128-cbc",
    "hmac-sha1",
]


def is_ip_address(value: str) -> bool:
    """Return True when value is an IPv4 or IPv6 literal."""

    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def get_dns_hostname(aliases: list[str]) -> str | None:
    """Return the first hostname-like alias safe for Nmap HTTP/TLS script args."""

    for alias in aliases:
        if is_ip_address(alias):
            continue

        # A DNS hostname cannot contain commas or spaces. Restricting the value
        # also keeps it a single, well-formed NSE argument.
        if re.fullmatch(r"[A-Za-z0-9.-]+", alias):
            return alias

    return None


def get_service_details(port: ET.Element) -> dict[str, str]:
    """Extract the service identification fields from one Nmap port node."""

    service = port.find("service")
    if service is None:
        return {
            "service": "unknown",
            "product": "",
            "version": "",
            "tunnel": "",
            "service_method": "",
            "service_confidence": "",
        }

    return {
        "service": service.get("name") or "unknown",
        "product": service.get("product") or "",
        "version": service.get("version") or "",
        "tunnel": service.get("tunnel") or "",
        "service_method": service.get("method") or "",
        "service_confidence": service.get("conf") or "",
    }


def get_script_text(script: ET.Element) -> str:
    """Return a searchable text view of an NSE XML script result."""

    parts = [script.get("output", "")]

    for element in script.iter():
        if element.text and element.text.strip():
            parts.append(element.text.strip())

        # NSE XML often stores useful names in table/elem key attributes.
        key = element.get("key")
        if key:
            parts.append(key)

    return "\n".join(part for part in parts if part)


def get_named_table_text(script: ET.Element, table_name: str) -> str:
    """Return text and keys below a named nested NSE table, if present."""

    for table in script.findall(".//table"):
        if table.get("key", "").lower() != table_name.lower():
            continue

        parts = []
        for element in table.iter():
            # Do not include the table's own key (e.g. "subject") in the
            # distinguished-name value being compared with the issuer.
            if element is not table and element.get("key"):
                parts.append(element.get("key", ""))
            if element.text and element.text.strip():
                parts.append(element.text.strip())

        return " ".join(parts)

    return ""


def is_secure_web_service(context: dict[str, str]) -> bool:
    """Determine whether the identified application endpoint is HTTPS-like."""

    service_name = context.get("service", "").lower()
    tunnel = context.get("tunnel", "").lower()

    return tunnel == "ssl" or service_name.startswith("https")


def create_weakness_finding(
    context: dict[str, str],
    severity: str,
    finding: str,
    evidence: str,
    nse_script: str,
) -> dict[str, str]:
    """Create a report row with stable field names and trimmed evidence."""

    return {
        "host": context["host"],
        "hostnames": context["hostnames"],
        "protocol": context["protocol"],
        "port": context["port"],
        "service": context["service"],
        "product": context["product"],
        "version": context["version"],
        "severity": severity,
        "finding": finding,
        "evidence": re.sub(r"\s+", " ", evidence).strip()[:1000],
        "nse_script": nse_script,
    }


def extract_certificate_date(script_text: str, label: str) -> datetime.datetime | None:
    """Parse an ISO-like date printed by the Nmap ssl-cert script."""

    match = re.search(
        rf"{re.escape(label)}\s*:\s*(\d{{4}}-\d{{2}}-\d{{2}}T\d{{2}}:\d{{2}}:\d{{2}})",
        script_text,
        flags=re.IGNORECASE,
    )
    if not match:
        return None

    try:
        parsed = datetime.datetime.fromisoformat(match.group(1))
    except ValueError:
        return None

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.timezone.utc)

    return parsed


def analyze_nse_script(
    script: ET.Element,
    context: dict[str, str],
) -> list[dict[str, str]]:
    """Convert selected NSE output into actionable low/medium findings."""

    script_id = script.get("id", "unknown")
    script_text = get_script_text(script)
    normalized_text = script_text.lower()
    findings = []

    if not script_text:
        return findings

    if "error:" in normalized_text or "script execution failed" in normalized_text:
        return findings

    if script_id == "ssl-enum-ciphers":
        # Sweet32 is relevant to 64-bit block ciphers, not only 3DES. Capture
        # supported 3DES, DES, Blowfish, IDEA, and CAST cipher lines when found.
        sweet32_markers = (
            "sweet32", "3des", "des-cbc", "blowfish", "idea-cbc", "cast128",
            "cast5-cbc",
        )
        sweet32_evidence = [
            line.strip()
            for line in script_text.splitlines()
            if any(marker in line.lower() for marker in sweet32_markers)
        ]
        if sweet32_evidence:
            findings.append(create_weakness_finding(
                context,
                "Medium",
                "TLS supports 64-bit block cipher(s) susceptible to Sweet32-class attacks",
                "; ".join(dict.fromkeys(sweet32_evidence)),
                script_id,
            ))

        for version in ("TLSv1.0", "TLSv1.1", "SSLv3"):
            if re.search(re.escape(version.lower()), normalized_text):
                findings.append(create_weakness_finding(
                    context,
                    "Medium",
                    f"Deprecated transport security protocol enabled: {version}",
                    f"{version} appears in the list of protocols accepted by ssl-enum-ciphers.",
                    script_id,
                ))

        weak_cipher_markers = (
            "rc4",
            "null",
            "export",
            "des-cbc",
            "adh_",
            "aNULL",
            "anonymous",
        )
        weak_cipher_evidence = []
        for line in script_text.splitlines():
            line_lower = line.lower()
            if any(marker.lower() in line_lower for marker in weak_cipher_markers):
                weak_cipher_evidence.append(line.strip())

        if weak_cipher_evidence:
            findings.append(create_weakness_finding(
                context,
                "Medium",
                "Weak or anonymous TLS cipher suites enabled",
                "; ".join(dict.fromkeys(weak_cipher_evidence)),
                script_id,
            ))

    elif script_id == "sslv2":
        if "sslv2 supported" in normalized_text:
            findings.append(create_weakness_finding(
                context,
                "Medium",
                "Obsolete SSLv2 protocol enabled",
                "Nmap confirmed that the endpoint accepts SSLv2.",
                script_id,
            ))

    elif script_id == "ssl-cert":
        subject = get_named_table_text(script, "subject")
        issuer = get_named_table_text(script, "issuer")

        if not subject:
            match = re.search(r"(?im)^\s*Subject:\s*(.+)$", script_text)
            subject = match.group(1).strip() if match else ""

        if not issuer:
            match = re.search(r"(?im)^\s*Issuer:\s*(.+)$", script_text)
            issuer = match.group(1).strip() if match else ""

        normalize_dn = lambda value: re.sub(r"[\s/]", "", value).casefold()
        if subject and issuer and normalize_dn(subject) == normalize_dn(issuer):
            findings.append(create_weakness_finding(
                context,
                "Medium",
                "TLS certificate appears to be self-signed",
                f"Certificate subject and issuer are identical: {subject}",
                script_id,
            ))

        not_after = extract_certificate_date(script_text, "Not valid after")
        if not_after is not None:
            now_utc = datetime.datetime.now(datetime.timezone.utc)
            if not_after < now_utc:
                findings.append(create_weakness_finding(
                    context,
                    "Medium",
                    "TLS certificate is expired",
                    f"Certificate Not valid after: {not_after.isoformat()}",
                    script_id,
                ))

    elif script_id == "http-security-headers":
        # Missing-header checks are performed after collecting all HTTP script
        # results, so an empty script response is not mistaken for a missing
        # header when the HTTP request itself may have failed.
        pass

    elif script_id == "http-cookie-flags":
        if "httponly flag not set" in normalized_text:
            findings.append(create_weakness_finding(
                context,
                "Medium",
                "Session cookie missing HttpOnly flag",
                "Nmap reported at least one session cookie without the HttpOnly attribute.",
                script_id,
            ))

        if "secure flag not set" in normalized_text:
            findings.append(create_weakness_finding(
                context,
                "Medium",
                "Session cookie missing Secure flag",
                "Nmap reported a cookie without the Secure attribute on an HTTPS endpoint.",
                script_id,
            ))

    elif script_id in {"http-headers", "http-server-header"}:
        if script_id == "http-server-header":
            # This NSE script returns the Server banner itself, not a raw
            # ``Server:`` header line.
            server_banner = script_text.strip()
        else:
            # Nmap XML may preserve individual header lines as <elem> values,
            # or flatten line breaks in the script's output attribute.
            server_match = re.search(
                r"(?:^|\s)Server\s*:\s*(.+?)(?=\s+[A-Za-z0-9-]+\s*:|$)",
                script_text,
                re.I,
            )
            server_banner = server_match.group(1).strip() if server_match else ""

        if server_banner and re.search(r"\d+(?:\.\d+){1,}", server_banner):
            findings.append(create_weakness_finding(
                context,
                "Low",
                "Web server version disclosed in HTTP Server header",
                f"Server: {server_banner}",
                script_id,
            ))

    elif script_id == "ssh2-enum-algos":
        for severity, algorithms, finding_name in (
            ("Medium", MEDIUM_SSH_ALGORITHMS, "Weak SSH algorithms advertised"),
            ("Low", LOW_SSH_ALGORITHMS, "Legacy SSH algorithms advertised"),
        ):
            advertised_algorithms = [
                algorithm
                for algorithm in algorithms
                if re.search(
                    rf"(?<![A-Za-z0-9@._+-]){re.escape(algorithm)}(?![A-Za-z0-9@._+-])",
                    script_text,
                    re.I,
                )
            ]

            if advertised_algorithms:
                findings.append(create_weakness_finding(
                    context,
                    severity,
                    finding_name,
                    "Algorithms: " + ", ".join(advertised_algorithms),
                    script_id,
                ))

    elif script_id == "smb-protocols":
        if "smbv1" in normalized_text or "nt lm 0.12" in normalized_text:
            findings.append(create_weakness_finding(
                context,
                "Medium",
                "SMBv1 protocol enabled",
                "Nmap identified the SMBv1 dialect (NT LM 0.12) as supported.",
                script_id,
            ))

    elif script_id in {"smb-security-mode", "smb2-security-mode"}:
        signing_not_required = bool(
            re.search(r"message[_ ]signing[^\n]*(?:disabled|not required)", normalized_text)
            or re.search(r"message signing enabled but not required", normalized_text)
        )
        if signing_not_required:
            findings.append(create_weakness_finding(
                context,
                "Medium",
                "SMB message signing is disabled or not required",
                re.sub(r"\s+", " ", script_text).strip(),
                script_id,
            ))

    elif script_id == "rdp-enum-encryption":
        weak_rdp = re.findall(r"(?:40|56|128)-bit RC4:\s*SUCCESS", script_text, re.I)
        if weak_rdp:
            findings.append(create_weakness_finding(
                context,
                "Medium",
                "RDP accepts weak RC4 encryption levels",
                "; ".join(weak_rdp),
                script_id,
            ))

        nla_match = re.search(r"CredSSP\s*\(NLA\):\s*(SUCCESS|FAIL(?:URE)?)", script_text, re.I)
        if nla_match and nla_match.group(1).upper() != "SUCCESS":
            findings.append(create_weakness_finding(
                context,
                "Medium",
                "RDP Network Level Authentication (NLA) was not accepted",
                nla_match.group(0),
                script_id,
            ))

    elif script_id == "snmp-brute":
        valid_lines = [
            line.strip()
            for line in script_text.splitlines()
            if "valid credentials" in line.lower()
        ]
        if valid_lines:
            findings.append(create_weakness_finding(
                context,
                "Medium",
                "SNMP community string accepted by the service",
                f"{len(valid_lines)} valid community string(s) found; values are omitted from this CSV. Restrict access to raw Nmap XML because it may contain the strings.",
                script_id,
            ))

    return findings


def analyze_http_response_headers(
    scripts: list[ET.Element],
    context: dict[str, str],
) -> list[dict[str, str]]:
    """Check selected HTTP headers only when an HTTP response was observed."""

    script_map = {script.get("id", ""): script for script in scripts}
    headers_script = script_map.get("http-headers")
    security_script = script_map.get("http-security-headers")

    raw_headers_text = get_script_text(headers_script) if headers_script is not None else ""
    raw_security_text = get_script_text(security_script) if security_script is not None else ""

    def is_script_error(value: str) -> bool:
        normalized = value.lower()
        return any(
            error_text in normalized
            for error_text in (
                "request failed",
                "response didn't include",
                "script execution failed",
            )
        )

    # An error from one script must not discard a valid response from the other.
    headers_text = "" if is_script_error(raw_headers_text) else raw_headers_text
    security_text = "" if is_script_error(raw_security_text) else raw_security_text
    combined_text = "\n".join(value for value in (headers_text, security_text) if value)
    normalized_text = combined_text.lower()

    if not combined_text:
        return []

    response_observed = bool(
        re.search(
            r"\b(?:date|server|content-type|content-length|connection|set-cookie|location|cache-control)\s*:",
            combined_text,
            re.I,
        )
        or "hsts not configured in https server" in normalized_text
    )
    if not response_observed:
        return []

    findings = []
    has_hsts_header = bool(
        re.search(r"header\s*:\s*strict-transport-security\s*:", combined_text, re.I)
        or re.search(r"(?im)^\s*strict-transport-security\s*:", combined_text)
    )
    hsts_explicitly_missing = "hsts not configured in https server" in normalized_text

    if is_secure_web_service(context) and (not has_hsts_header or hsts_explicitly_missing):
        findings.append(create_weakness_finding(
            context,
            "Low",
            "HSTS header missing",
            "Strict-Transport-Security was not configured in the inspected HTTPS response.",
            "http-security-headers/http-headers",
        ))

    has_x_frame_options = bool(
        re.search(r"x[_-]frame[_-]options", combined_text, re.I)
    )
    has_csp_frame_ancestors = bool(
        re.search(r"frame-ancestors\s+[^;\r\n]+", combined_text, re.I)
    )
    if not has_x_frame_options and not has_csp_frame_ancestors:
        findings.append(create_weakness_finding(
            context,
            "Low",
            "No detected anti-clickjacking response header",
            "Neither X-Frame-Options nor a Content-Security-Policy frame-ancestors directive was present in the inspected response.",
            "http-security-headers/http-headers",
        ))

    has_x_content_type_options = bool(
        re.search(r"x[_-]content[_-]type[_-]options", combined_text, re.I)
    )
    if not has_x_content_type_options:
        findings.append(create_weakness_finding(
            context,
            "Low",
            "X-Content-Type-Options header missing",
            "X-Content-Type-Options was not present in the inspected HTTP response.",
            "http-security-headers/http-headers",
        ))

    return findings


def detect_legacy_service_weakness(
    context: dict[str, str]
) -> list[dict[str, str]]:
    """Flag clearly plaintext or obsolete services from Nmap service detection."""

    service_name = context.get("service", "").lower()
    tunnel = context.get("tunnel", "").lower()

    if tunnel == "ssl":
        return []

    service_findings = {
        "telnet": (
            "Medium",
            "Telnet service exposed",
            "Telnet transmits session traffic without transport encryption.",
        ),
        "rlogin": (
            "Medium",
            "Legacy rlogin service exposed",
            "rlogin is an obsolete remote-login protocol without modern transport protection.",
        ),
        "rsh": (
            "Medium",
            "Legacy rsh service exposed",
            "rsh is an obsolete remote-shell protocol without modern transport protection.",
        ),
        "rexec": (
            "Medium",
            "Legacy rexec service exposed",
            "rexec is an obsolete remote-execution protocol and should be disabled.",
        ),
        "tftp": (
            "Low",
            "TFTP service exposed",
            "TFTP has no transport encryption or built-in user authentication.",
        ),
        "ftp": (
            "Low",
            "FTP service exposed",
            "FTP can transmit credentials and data in cleartext unless TLS is explicitly negotiated and enforced.",
        ),
    }

    if service_name not in service_findings:
        return []

    severity, finding, evidence = service_findings[service_name]
    return [create_weakness_finding(
        context,
        severity,
        finding,
        evidence,
        "service-detection",
    )]


def run_weakness_scan(
    host: str,
    ports: list[int],
    aliases: list[str],
    args: argparse.Namespace,
    protocol: str,
) -> Path:
    """Run targeted service detection and selected NSE checks on one host."""

    protocol = protocol.lower()
    if protocol not in {"tcp", "udp"}:
        raise ValueError(f"Unsupported protocol: {protocol}")

    unique_ports = sorted(set(ports))
    if not unique_ports:
        raise ValueError(f"No ports supplied for {host}/{protocol}")

    port_list = ",".join(str(port) for port in unique_ports)
    scan_type = "-sT" if protocol == "tcp" else "-sU"

    if protocol == "tcp":
        scripts = list(TCP_WEAKNESS_SCRIPTS)
        if args.skip_tls_enum:
            scripts.remove("ssl-enum-ciphers")
    else:
        scripts = list(UDP_WEAKNESS_SCRIPTS)
        if args.snmp_brute:
            # The NSE portrule limits execution to ports Nmap identifies as SNMP,
            # including SNMP services detected on non-standard UDP ports.
            scripts.append("snmp-brute")

    timing_options = ["-T2"] if args.s else ["-T3"]
    safe_host = sanitize_filename_component(host)
    output_prefix = args.output_dir / f"weakness_{protocol}_{safe_host}"

    command = [
        NMAP_LOCATION,
        "-Pn",
        scan_type,
        "-sV",
        "-p", port_list,
        *timing_options,
        "-v",
        "--script", ",".join(scripts),
    ]

    dns_hostname = get_dns_hostname(aliases)
    if dns_hostname:
        command.extend([
            "--script-args",
            f"http.host={dns_hostname},tls.servername={dns_hostname}",
        ])

    command.extend(["-oA", str(output_prefix), host])

    write_to_log_file(
        f"Starting {protocol.upper()} service/weakness scan for {host} "
        f"on ports {port_list}"
    )
    write_to_log_file(f"NSE scripts: {','.join(scripts)}")
    write_to_log_file(f"Command: {shlex.join(command)}")

    try:
        subprocess.run(command, check=True)
    except (OSError, subprocess.CalledProcessError) as error:
        write_to_log_file(
            f"{protocol.upper()} service/weakness scan failed for {host}: {error}"
        )
        raise

    xml_output_file = Path(f"{output_prefix}.xml")
    if not xml_output_file.is_file():
        error_message = (
            f"{protocol.upper()} service/weakness scan for {host} completed "
            f"but XML output was not found: {xml_output_file}"
        )
        write_to_log_file(error_message)
        raise RuntimeError(error_message)

    write_to_log_file(
        f"{protocol.upper()} service/weakness scan completed for {host}"
    )
    return xml_output_file


def run_weakness_scans(
    discovered_services: dict[str, dict[str, list[int]]],
    host_aliases: dict[str, list[str]],
    args: argparse.Namespace,
) -> list[Path]:
    """Run bounded service/weakness scans for all discovered TCP and UDP ports."""

    tasks = []
    for protocol in ("tcp", "udp"):
        for host, ports in discovered_services.get(protocol, {}).items():
            if ports:
                tasks.append((host, ports, host_aliases.get(host, []), protocol))

    if not tasks:
        write_to_log_file("No discovered ports available for service/weakness scans")
        return []

    if not args.skip_tls_enum:
        write_to_log_file(
            "TLS cipher enumeration is enabled; ssl-enum-ciphers sends repeated "
            "TLS handshakes and may be noisy."
        )
    else:
        write_to_log_file("TLS cipher enumeration was disabled by --skip-tls-enum")
    if args.snmp_brute:
        write_to_log_file(
            "SNMP brute-force check enabled by request; it will try the "
            "community list bundled with Nmap."
        )

    failures = []
    xml_files = []
    worker_count = min(len(tasks), MAX_WEAKNESS_SCAN_WORKERS)

    with concurrent.futures.ThreadPoolExecutor(max_workers=worker_count) as executor:
        futures = {
            executor.submit(
                run_weakness_scan,
                host,
                ports,
                aliases,
                args,
                protocol,
            ): (host, protocol)
            for host, ports, aliases, protocol in tasks
        }

        for future in concurrent.futures.as_completed(futures):
            host, protocol = futures[future]
            try:
                xml_files.append(future.result())
            except Exception as error:
                failures.append(f"{host}/{protocol}: {error}")

    if failures:
        raise RuntimeError(
            "One or more service/weakness scans failed:\n" + "\n".join(failures)
        )

    return sorted(xml_files)


def analyze_weakness_scan_xml(
    xml_files: list[Path],
    output_dir: Path,
) -> tuple[int, int]:
    """Write service inventory and rule-based weakness findings to CSV files."""

    service_rows = []
    weakness_rows = []
    seen_services = set()
    seen_findings = set()

    for xml_file in sorted(xml_files):
        if not xml_file.is_file():
            raise FileNotFoundError(f"Weakness scan XML was not found: {xml_file}")

        try:
            root = ET.parse(xml_file).getroot()
        except ET.ParseError as error:
            raise ValueError(f"Invalid Nmap XML in {xml_file}: {error}") from error
        except OSError as error:
            raise OSError(f"Unable to read Nmap XML file {xml_file}: {error}") from error

        for host_node in root.findall("host"):
            addresses = parse_addresses_from_host(host_node)
            hostnames = parse_hostnames_from_host(host_node)
            host = addresses[0] if addresses else (hostnames[0] if hostnames else "unknown")
            hostname_text = ", ".join(hostnames)

            port_contexts = []
            for port_node in host_node.findall("./ports/port"):
                state_node = port_node.find("state")
                state = state_node.get("state", "unknown") if state_node is not None else "unknown"
                if state != "open":
                    continue

                port_id = port_node.get("portid") or "unknown"
                protocol = port_node.get("protocol") or "unknown"
                service_details = get_service_details(port_node)
                context = {
                    "host": host,
                    "hostnames": hostname_text,
                    "protocol": protocol,
                    "port": port_id,
                    **service_details,
                }
                port_contexts.append((port_node, context))

                service_key = (host, protocol, port_id)
                if service_key not in seen_services:
                    seen_services.add(service_key)
                    service_rows.append({
                        "host": host,
                        "hostnames": hostname_text,
                        "protocol": protocol,
                        "port": port_id,
                        "state": state,
                        **service_details,
                    })

                for finding in detect_legacy_service_weakness(context):
                    finding_key = (
                        finding["host"], finding["protocol"], finding["port"],
                        finding["finding"], finding["evidence"],
                    )
                    if finding_key not in seen_findings:
                        seen_findings.add(finding_key)
                        weakness_rows.append(finding)

                port_scripts = port_node.findall("script")
                for script in port_scripts:
                    for finding in analyze_nse_script(script, context):
                        finding_key = (
                            finding["host"], finding["protocol"], finding["port"],
                            finding["finding"], finding["evidence"],
                        )
                        if finding_key not in seen_findings:
                            seen_findings.add(finding_key)
                            weakness_rows.append(finding)

                if context["protocol"] == "udp" and context["service"].lower() == "snmp":
                    snmp_evidence = " ".join(
                        [context.get("product", ""), context.get("version", "")]
                        + [get_script_text(script) for script in port_scripts]
                    )
                    default_communities = list(dict.fromkeys(
                        match.group(1).lower()
                        for match in re.finditer(
                            r"(?:\(|\[|\bcommunity(?:\s+string)?\s*[=:]\s*)"
                            r"(public|private)(?:\)|\]|\b)",
                            snmp_evidence,
                            re.I,
                        )
                    ))
                    if default_communities:
                        finding = create_weakness_finding(
                            context,
                            "Medium",
                            "Default SNMP community string appears to be accepted",
                            "Nmap service/script output referenced default community value(s): "
                            + ", ".join(default_communities),
                            "snmp-info/service-detection",
                        )
                        finding_key = (
                            finding["host"], finding["protocol"], finding["port"],
                            finding["finding"], finding["evidence"],
                        )
                        if finding_key not in seen_findings:
                            seen_findings.add(finding_key)
                            weakness_rows.append(finding)

                for finding in analyze_http_response_headers(port_scripts, context):
                    finding_key = (
                        finding["host"], finding["protocol"], finding["port"],
                        finding["finding"], finding["evidence"],
                    )
                    if finding_key not in seen_findings:
                        seen_findings.add(finding_key)
                        weakness_rows.append(finding)

            # SMB protocol/signing NSE scripts are hostrule scripts. Nmap writes
            # those under <hostscript>, not under an individual <port>.
            smb_contexts = [
                context
                for _, context in port_contexts
                if context["protocol"] == "tcp"
                and (
                    context["port"] in {"139", "445"}
                    or "smb" in context["service"].lower()
                    or "microsoft-ds" in context["service"].lower()
                )
            ]
            for script in host_node.findall("./hostscript/script"):
                if script.get("id") not in {
                    "smb-protocols", "smb-security-mode", "smb2-security-mode"
                }:
                    continue

                for context in smb_contexts:
                    for finding in analyze_nse_script(script, context):
                        finding_key = (
                            finding["host"], finding["protocol"], finding["port"],
                            finding["finding"], finding["evidence"],
                        )
                        if finding_key not in seen_findings:
                            seen_findings.add(finding_key)
                            weakness_rows.append(finding)

    service_file = output_dir / "services_detected.csv"
    weakness_file = output_dir / "weaknesses.csv"

    with service_file.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=SERVICE_REPORT_COLUMNS)
        writer.writeheader()
        writer.writerows(sorted(
            service_rows,
            key=lambda row: (row["host"], row["protocol"], int(row["port"])),
        ))

    with weakness_file.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=WEAKNESS_REPORT_COLUMNS)
        writer.writeheader()
        writer.writerows(sorted(
            weakness_rows,
            key=lambda row: (
                row["host"], row["protocol"], row["port"],
                row["severity"], row["finding"],
            ),
        ))

    write_to_log_file(
        f"Wrote {len(service_rows)} identified services to {service_file}"
    )
    write_to_log_file(
        f"Wrote {len(weakness_rows)} weakness findings to {weakness_file}"
    )

    return len(service_rows), len(weakness_rows)


#---------- Service and weakness assessment ----------#


#---------- Critical CVE detection ----------#

def get_host_description_from_xml(host: ET.Element) -> str:
    """Return a readable list of IP addresses and DNS names for an XML host."""

    addresses = parse_addresses_from_host(host)
    hostnames = parse_hostnames_from_host(host)
    labels = list(dict.fromkeys(addresses + hostnames))

    return ", ".join(labels) if labels else "Unknown host"


def parse_critical_cves(
    xml_file: Path,
    minimum_cvss: float = CRITICAL_CVSS_THRESHOLD
) -> list[dict[str, str]]:
    """Return Vulners CVE findings whose CVSS score meets the critical threshold.

    The Vulners XML data used here stores CVEs and exploit references as
    separate records. The is_exploit flag on a separate exploit record does
    not prove that the exploit belongs to a particular CVE, so this function
    deliberately does not infer that relationship.
    """

    if not 0.0 <= minimum_cvss <= 10.0:
        raise ValueError("The minimum CVSS threshold must be between 0.0 and 10.0")

    if not xml_file.is_file():
        raise FileNotFoundError(f"Nmap XML output was not found: {xml_file}")

    try:
        root = ET.parse(xml_file).getroot()
    except ET.ParseError as error:
        raise ValueError(f"Invalid Nmap XML in {xml_file}: {error}") from error
    except OSError as error:
        raise OSError(f"Unable to read Nmap XML file {xml_file}: {error}") from error

    critical_cves = []

    for host in root.findall("host"):
        host_description = get_host_description_from_xml(host)

        for port in host.findall("./ports/port"):
            port_id = port.get("portid") or "Unknown port"
            protocol = port.get("protocol") or "Unknown protocol"
            service = port.find("service")

            service_description = ""
            if service is not None:
                service_parts = [
                    service.get("name"),
                    service.get("product"),
                    service.get("version")
                ]
                service_description = " ".join(
                    part for part in service_parts if part
                )

            for script in port.findall("script"):
                if script.get("id", "").lower() != "vulners":
                    continue

                # The Vulners script contains a parent table and nested tables.
                # Each actual finding has its own direct <elem> children.
                for vulnerability in script.findall(".//table"):
                    vulnerability_data = {
                        element.get("key"): (element.text or "").strip()
                        for element in vulnerability.findall("elem")
                        if element.get("key")
                    }

                    if vulnerability_data.get("type", "").lower() != "cve":
                        continue

                    cve_id = vulnerability_data.get("id", "").upper()
                    if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):
                        continue

                    try:
                        cvss_score = float(vulnerability_data.get("cvss", ""))
                    except ValueError:
                        continue

                    if not math.isfinite(cvss_score):
                        continue

                    if cvss_score < minimum_cvss or cvss_score > 10.0:
                        continue

                    finding = {
                        "cve": cve_id,
                        "cvss": f"{cvss_score:.1f}",
                        "host": host_description,
                        "port": port_id,
                        "protocol": protocol,
                        "script": script.get("id", "vulners")
                    }

                    if service_description:
                        finding["service"] = service_description

                    critical_cves.append(finding)

    return critical_cves


def alert_critical_cves(
    xml_files: list[Path],
    minimum_cvss: float = CRITICAL_CVSS_THRESHOLD
) -> int:
    """Print each critical CVE finding once and return the number of alerts."""

    reported_findings = set()
    alert_count = 0

    for xml_file in sorted(xml_files):
        findings = parse_critical_cves(xml_file, minimum_cvss)

        for finding in findings:
            finding_key = (
                finding["host"],
                finding["port"],
                finding["protocol"],
                finding["cve"]
            )

            if finding_key in reported_findings:
                continue

            reported_findings.add(finding_key)
            alert_count += 1

            write_to_log_file(
                f"[CRITICAL] {finding['cve']} | CVSS: {finding['cvss']}"
            )
            write_to_log_file(f"  Target:   {finding['host']}")
            write_to_log_file(
                f"  Port:     {finding['port']}/{finding['protocol']}"
            )

            if finding.get("service"):
                write_to_log_file(f"  Service:  {finding['service']}")

            write_to_log_file(f"  Source:   {finding['script']}")

    if alert_count == 0:
        write_to_log_file(
            f"No CVEs with CVSS >= {minimum_cvss:.1f} were found in script-scan XML"
        )
    else:
        write_to_log_file(f"Total critical CVE findings: {alert_count}")

    return alert_count


#---------- Critical CVE detection ----------#


#---------- Main ----------#

def main(args: argparse.Namespace) -> int:
    """Run the complete Harmony workflow."""

    global LOG_FILENAME, NMAP_LOCATION

    LOG_FILENAME = args.log
    log_initialized = False

    try:
        LOG_FILENAME.parent.mkdir(parents=True, exist_ok=True)
        init_log_file()
        log_initialized = True

        check_root_privileges()
        NMAP_LOCATION = check_nmap_availability()

        now_str = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        args.output_dir = Path(f"{args.output_dir}_{now_str}")
        args.output_dir.mkdir(parents=True, exist_ok=True)

        run_discovery_scans(args)

        # Discovery XML is the source of truth for both service summaries and
        # the hosts/ports used by the follow-up script scans.
        discovered_services = generate_service_summaries(args.output_dir)

        # Keep the host aliases found during discovery so HTTP Host and TLS SNI
        # can use a DNS name when one is available for the target IP.
        host_aliases = {}
        for discovery_file, protocol in (
            (args.output_dir / "discovery_tcp.xml", "tcp"),
            (args.output_dir / "discovery_udp.xml", "udp"),
        ):
            _, aliases = parse_discovery_xml(discovery_file, protocol)
            for host, names in aliases.items():
                host_aliases.setdefault(host, [])
                host_aliases[host].extend(names)
        host_aliases = {
            host: list(dict.fromkeys(names))
            for host, names in host_aliases.items()
        }

        # This inventory/weakness phase deliberately runs before broad NSE and
        # Vulners checks so these configuration findings are available early.
        weakness_xml_files = run_weakness_scans(
            discovered_services,
            host_aliases,
            args,
        )
        analyze_weakness_scan_xml(weakness_xml_files, args.output_dir)

        run_script_scans(discovered_services["tcp"], args, "tcp")
        run_script_scans(discovered_services["udp"], args, "udp")

        # Read only the host-specific script-scan XML files. Discovery XML files
        # do not contain the follow-up Vulners results.
        script_xml_files = list(args.output_dir.glob("scripts_*.xml"))
        alert_critical_cves(script_xml_files, args.critical_cvss)

        write_to_log_file("Harmony scan completed successfully")
        return 0

    except (OSError, ValueError, RuntimeError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1

    finally:
        if log_initialized:
            try:
                end_log_file()
            except OSError as error:
                print(f"Error while closing the log: {error}", file=sys.stderr)


#---------- Main ----------#


#---------- Main call and argparse init ----------#

def parse_arguments() -> argparse.Namespace:
    """Define and parse command-line arguments."""

    parser = argparse.ArgumentParser(
        description="Harmony network scanner."
    )

    parser.add_argument(
        "-l",
        "--log",
        type=Path,
        default=Path("./harmony.log"),
        help="Path to the log file (default: ./harmony.log)."
    )

    parser.add_argument(
        "-t",
        "--target",
        nargs="+",
        required=True,
        help="Target IP, hostname, network, or one file containing targets."
    )

    parser.add_argument(
        "-o",
        "--output-dir",
        type=Path,
        default=Path("./output"),
        help="Base directory for Nmap output files (default: ./output)."
    )

    parser.add_argument(
        "-Pn",
        dest="pn",
        action="store_true",
        help="Skip host discovery during the initial discovery scans."
    )

    parser.add_argument(
        "-s",
        "--stealth",
        dest="s",
        action="store_true",
        help="Use a slower, more conservative scan profile."
    )

    parser.add_argument(
        "--snmp-brute",
        action="store_true",
        help=(
            "Opt in to Nmap snmp-brute on discovered UDP ports. This performs "
            "community-string guessing and should only be used with explicit authorization."
        ),
    )

    parser.add_argument(
        "--skip-tls-enum",
        action="store_true",
        help=(
            "Skip ssl-enum-ciphers during the service/weakness phase. "
            "TLS version and weak-cipher findings will then be incomplete."
        ),
    )

    parser.add_argument(
        "--critical-cvss",
        type=float,
        default=CRITICAL_CVSS_THRESHOLD,
        metavar="SCORE",
        help=(
            "Minimum CVSS score that triggers a critical-CVE alert "
            f"(default: {CRITICAL_CVSS_THRESHOLD:.1f})."
        )
    )

    args = parser.parse_args()

    if not 0.0 <= args.critical_cvss <= 10.0:
        parser.error("--critical-cvss must be between 0.0 and 10.0")

    return args


if __name__ == "__main__":
    sys.exit(main(parse_arguments()))

#---------- Main call and argparse init ----------#
