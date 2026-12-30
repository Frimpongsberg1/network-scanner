import argparse
import csv
import html
import ipaddress
import platform
import re
import shutil
import socket
import subprocess
import time
import os
import statistics
import traceback
from datetime import datetime
from collections import defaultdict

VERSION = "3.4"

# ============================================================
# CONFIGURATION
# ============================================================

MONITOR_DURATION = 60
MONITOR_INTERVAL = 5
PING_COUNT = 5
PING_TIMEOUT = 2
INTERNET_HOST = "google.com"
CHART_WIDTH = 40
HISTORY_CHART_POINTS = 20

LOCAL_PORTS = {
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    443: "HTTPS"
}

PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16")
]

REPORT_FILES = {
    "network": "network_report.csv",
    "ports": "port_report.csv",
    "interfaces": "interface_report.csv",
    "configuration": "network_configuration_report.csv",
    "performance": "performance_history.csv",
    "monitoring": "continuous_monitoring.csv",
    "analytics": "performance_analytics.csv",
    "daily": "daily_performance_summary.csv"
}

HTML_REPORT = "network_dashboard.html"

scan_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

network_records = []
port_records = []
interface_records = []
configuration_records = []
performance_records = []
monitoring_records = []
analytics_records = []
daily_records = []

active_gateway = None
active_adapter = None
active_dns = None
active_network = None
skip_prompts = False


# ============================================================
# GENERAL HELPERS
# ============================================================

def heading(number, title):
    print("\n" + "=" * 68)
    print(f"[{number}] {title}")
    print("-" * 68)


def run_command(command, timeout=20):
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=isinstance(command, str),
            errors="replace"
        )
        return result.stdout + result.stderr
    except subprocess.TimeoutExpired:
        return "Command timed out."
    except Exception as error:
        return f"Command error: {error}"


def save_csv(filename, records, append=False):
    if not records:
        print(f"Skipped {filename}: no new records.")
        return

    has_content = os.path.exists(filename) and os.path.getsize(filename) > 0
    mode = "a" if append else "w"
    fields = list(records[0].keys())
    new_count = len(records)

    try:
        # If an existing file has a different column layout, back it up and
        # rewrite it so that values cannot land under the wrong headings.
        if append and has_content:
            with open(filename, newline="", encoding="utf-8-sig") as file:
                reader = csv.DictReader(file)
                old_rows, old_fields = list(reader), list(reader.fieldnames or [])
            missing = [k for k in fields if k not in old_fields]
            if not missing:
                fields = old_fields
            else:
                backup = f"{filename}.{datetime.now():%Y%m%d_%H%M%S}.bak"
                shutil.copy(filename, backup)
                print(f"Column layout changed. Backup saved: {backup}")
                records = old_rows + records
                fields = old_fields + missing
                mode, append = "w", False

        with open(filename, mode, newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(
                file,
                fieldnames=fields,
                extrasaction="ignore"
            )
            if not append or not has_content:
                writer.writeheader()
            writer.writerows(records)

        print(f"Exported: {filename} ({new_count} new records)")
    except Exception as error:
        print(f"Could not export {filename}: {error}")


def read_csv(filename):
    if not os.path.exists(filename):
        return []
    try:
        with open(filename, "r", newline="", encoding="utf-8-sig") as file:
            return list(csv.DictReader(file))
    except Exception as error:
        print(f"Could not read {filename}: {error}")
        return []


def safe_float(value):
    try:
        if value in (None, "", "None", "N/A"):
            return None
        return float(value)
    except (ValueError, TypeError):
        return None


def parse_timestamp(value):
    if not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except (ValueError, TypeError):
        for pattern in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
            try:
                return datetime.strptime(value, pattern)
            except ValueError:
                pass
    return None


def normalized_key_map(record):
    """Return a case-insensitive map with punctuation removed from CSV headers."""
    result = {}
    for key, value in (record or {}).items():
        clean = re.sub(r"[^a-z0-9]", "", str(key).lower())
        if clean:
            result[clean] = value
    return result


def first_value(values, aliases):
    for alias in aliases:
        value = values.get(alias)
        if value not in (None, "", "N/A", "None", "null"):
            return value
    return None


def infer_target_name(record, gateway_hint=None):
    """Identify a historical target from explicit labels or its host/address."""
    values = normalized_key_map(record)

    explicit = first_value(values, (
        "targetname", "targetlabel", "measurementtarget",
        "connectionname", "destinationname", "testname", "category"
    ))
    target = first_value(values, (
        "target", "host", "hostname", "destination",
        "ipaddress", "address", "destinationip", "server"
    ))

    text = " ".join(
        str(value).lower()
        for value in (explicit, target)
        if value is not None
    )

    if "gateway" in text or "router" in text:
        return "Gateway"
    if any(term in text for term in (
        "internet", "google", "8.8.8.8", "cloudflare", "external"
    )):
        return "Internet"

    if target and gateway_hint:
        try:
            if str(ipaddress.ip_address(str(target).strip())) == str(gateway_hint):
                return "Gateway"
        except ValueError:
            pass

    # Older versions sometimes stored only the target host. A private IPv4
    # address is treated as a gateway candidate; a domain/public host is Internet.
    if target:
        try:
            ip = ipaddress.ip_address(str(target).strip())
            if ip.version == 4 and (ip.is_private or ip.is_link_local):
                return "Gateway"
            if ip.version == 4 and ip.is_global:
                return "Internet"
        except ValueError:
            if "." in str(target):
                return "Internet"

    return "Unknown"


def normalize_performance_record(record, gateway_hint=None):
    """Convert old and current performance CSV schemas to one canonical shape."""
    values = normalized_key_map(record)

    timestamp = first_value(values, (
        "timestamp", "scantime", "scandate", "datetime",
        "date", "measurementtime", "createdat"
    ))
    target_name = infer_target_name(record, gateway_hint)

    average = first_value(values, (
        "averagems", "averageresponsems", "averageresponsetime",
        "avgms", "averagelatencyms", "latencyms",
        "responsetimems", "averageresponse", "average", "latency"
    ))
    minimum = first_value(values, (
        "minimumms", "minms", "minimummilliseconds",
        "minimumlatencyms", "minlatencyms", "minimum"
    ))
    maximum = first_value(values, (
        "maximumms", "maxms", "maximummilliseconds",
        "maximumlatencyms", "maxlatencyms", "maximum"
    ))
    packet_loss = first_value(values, (
        "packetloss", "packetlosspercent", "losspercent",
        "losspct", "loss"
    ))
    sent = first_value(values, ("sent", "packetssent", "packetsent"))
    received = first_value(values, (
        "received", "packetsreceived", "packetreceived"
    ))
    status = first_value(values, ("status", "connectionstatus", "result"))

    return {
        "timestamp": str(timestamp or ""),
        "target_name": target_name,
        "target": str(first_value(values, (
            "target", "host", "hostname", "destination",
            "ipaddress", "address", "server"
        )) or ""),
        "average_ms": safe_float(average),
        "minimum_ms": safe_float(minimum),
        "maximum_ms": safe_float(maximum),
        "packet_loss": safe_float(packet_loss),
        "sent": safe_float(sent),
        "received": safe_float(received),
        "status": str(status or "").upper()
    }


def normalize_monitoring_record(record, gateway_hint=None):
    """Convert old and current monitoring CSV schemas to one canonical shape."""
    values = normalized_key_map(record)
    target_name = infer_target_name(record, gateway_hint)

    timestamp = first_value(values, (
        "timestamp", "scantime", "scandate", "datetime",
        "date", "measurementtime", "createdat"
    ))
    status = first_value(values, (
        "status", "connectionstatus", "result", "availability"
    ))
    response = first_value(values, (
        "responsems", "responsetimems", "latencyms",
        "pingms", "averagems", "response", "latency"
    ))
    packet_loss = first_value(values, (
        "packetloss", "packetlosspercent", "losspercent", "loss"
    ))

    status_text = str(status or "").strip().upper()
    if status_text in ("TRUE", "1", "YES", "SUCCESS", "UP"):
        status_text = "ONLINE"
    elif status_text in ("FALSE", "0", "NO", "FAIL", "DOWN"):
        status_text = "OFFLINE"

    return {
        "timestamp": str(timestamp or ""),
        "target_name": target_name,
        "target": str(first_value(values, (
            "target", "host", "hostname", "destination",
            "ipaddress", "address", "server"
        )) or ""),
        "status": status_text,
        "response_ms": safe_float(response),
        "packet_loss": safe_float(packet_loss)
    }


def print_table(headers, rows):
    if not rows:
        print("No records to display.")
        return

    widths = [
        min(32, max(len(str(headers[i])),
                    max(len(str(row[i])) for row in rows)))
        for i in range(len(headers))
    ]

    print(" | ".join(str(h)[:widths[i]].ljust(widths[i])
                     for i, h in enumerate(headers)))
    print("-+-".join("-" * width for width in widths))

    for row in rows:
        print(" | ".join(str(value)[:widths[i]].ljust(widths[i])
                         for i, value in enumerate(row)))


def usable_host_count(network):
    if network.prefixlen == 32:
        return 1
    if network.prefixlen == 31:
        return 2
    return max(0, network.num_addresses - 2)


def scan_gateway_line(line, reading):
    """Read one ipconfig line, following multi-line Default Gateway entries.

    Returns (still_reading_gateway, ipv4_address_or_None).
    """
    stripped = line.strip()
    if "Default Gateway" in stripped:
        reading = True
        value = stripped.split(":", 1)[-1].strip()
    elif reading and " :" not in line:  # continuation line
        value = stripped
    else:
        return False, None

    if re.fullmatch(r"\d+(\.\d+){3}", value) and value != "0.0.0.0":
        return reading, value
    return reading, None


# ============================================================
# SYSTEM INFORMATION
# ============================================================

def system_information():
    heading(1, "SYSTEM INFORMATION")
    information = {
        "Computer Name": platform.node(),
        "Operating System": platform.system(),
        "OS Version": platform.version(),
        "Processor": platform.processor(),
        "Architecture": platform.machine(),
        "Python Version": platform.python_version()
    }
    for key, value in information.items():
        print(f"{key}: {value}")
    return information


# ============================================================
# IP ADDRESS CLASSIFICATION
# ============================================================

def classify_ipv4(address):
    try:
        ip = ipaddress.ip_address(address)

        if ip.is_loopback:
            return "LOOPBACK", "Special"
        if ip.is_link_local:
            return "LINK-LOCAL", "Special"
        if ip.is_multicast:
            return "MULTICAST", "Special"
        if ip.is_reserved:
            return "RESERVED", "Special"
        if ip.is_unspecified:
            return "UNSPECIFIED", "Special"

        if any(ip in network for network in PRIVATE_NETWORKS):
            if address.startswith("10."):
                return "PRIVATE", "Class A (legacy)"
            if address.startswith("172."):
                return "PRIVATE", "Class B (legacy)"
            return "PRIVATE", "Class C (legacy)"

        if ip.is_global:
            return "PUBLIC", "Public"
        return "SPECIAL", "Special"
    except ValueError:
        return "INVALID", "Unknown"


# ============================================================
# NETWORK INFORMATION
# ============================================================

def get_network_details():
    heading(2, "NETWORK INFORMATION")
    hostname = socket.gethostname()
    print(f"Hostname: {hostname}")

    try:
        addresses = socket.getaddrinfo(hostname, None, socket.AF_INET)
        unique_addresses = sorted({item[4][0] for item in addresses})

        for address in unique_addresses:
            print(f"IPv4 Address: {address}")
            network_records.append({
                "hostname": hostname,
                "ipv4": address,
                "address_type": classify_ipv4(address)[0],
                "scan_time": scan_time
            })
    except Exception as error:
        print(f"Could not obtain IP addresses: {error}")


# ============================================================
# DNS LOOKUP
# ============================================================

def dns_lookup():
    heading(3, "DNS LOOKUP")
    domain = INTERNET_HOST
    if not skip_prompts:
        domain = input(
            f"Enter a domain to resolve (default {INTERNET_HOST}): "
        ).strip() or INTERNET_HOST

    try:
        addresses = socket.getaddrinfo(domain, None, socket.AF_INET)
        results = sorted({item[4][0] for item in addresses})
        print(f"Domain: {domain}")
        for address in results:
            print(f"Resolved IP: {address}")
    except socket.gaierror:
        print("DNS RESOLUTION FAILED")


# ============================================================
# PING AND PERFORMANCE MEASUREMENTS
# ============================================================

def ping_host(host, count=PING_COUNT):
    if platform.system().lower() == "windows":
        command = [
            "ping", "-n", str(count),
            "-w", str(PING_TIMEOUT * 1000), host
        ]
    else:
        command = [
            "ping", "-c", str(count),
            "-W", str(PING_TIMEOUT), host
        ]

    output = run_command(command, timeout=max(30, count * 5))

    times = re.findall(
        r"time[=<]\s*([\d.]+)\s*ms", output, re.IGNORECASE
    )
    response_times = [float(value) for value in times]

    # Count only timed replies. Windows also counts "Destination host
    # unreachable" messages as received, which is misleading.
    received = len(response_times)
    sent = count
    lost = max(0, sent - received)

    if response_times:
        average = round(statistics.mean(response_times), 2)
        minimum = round(min(response_times), 2)
        maximum = round(max(response_times), 2)
    else:
        average = minimum = maximum = None

    return {
        "host": host,
        "sent": sent,
        "received": received,
        "lost": lost,
        "packet_loss": round((lost / sent) * 100, 2) if sent else 0,
        "average": average,
        "minimum": minimum,
        "maximum": maximum,
        "response_times": response_times,
        "status": "ONLINE" if received > 0 else "OFFLINE"
    }


def display_ping_result(result):
    print(f"Target: {result['host']}")
    print(f"Packets Sent: {result['sent']}")
    print(f"Packets Received: {result['received']}")
    print(f"Packets Lost: {result['lost']}")
    print(f"Packet Loss: {result['packet_loss']}%")

    if result["average"] is not None:
        print(f"Average: {result['average']} ms")
        print(f"Minimum: {result['minimum']} ms")
        print(f"Maximum: {result['maximum']} ms")
    else:
        print("Response Time: Not available")

    print(f"Status: {result['status']}")


# ============================================================
# SUBNET CALCULATOR
# ============================================================

def subnet_calculator():
    heading(4, "IPV4 SUBNET CALCULATOR")
    if skip_prompts:
        print("Skipped (--no-prompt).")
        return

    value = input(
        "Enter IPv4 address with prefix (example 192.168.1.10/24): "
    ).strip()

    try:
        interface = ipaddress.IPv4Interface(value)
        network = interface.network

        print(f"IP Address: {interface.ip}")
        print(f"Subnet Mask: {network.netmask}")
        print(f"Prefix Length: /{network.prefixlen}")
        print(f"Network Address: {network.network_address}")
        print(f"Broadcast Address: {network.broadcast_address}")
        print(f"Total Addresses: {network.num_addresses}")
        print(f"Usable Addresses: {usable_host_count(network)}")
    except ValueError:
        print("Invalid IPv4 address or prefix.")


# ============================================================
# DEFAULT GATEWAY
# ============================================================

def get_default_gateway():
    global active_gateway
    heading(5, "DEFAULT GATEWAY DETECTION")

    gateways = []
    reading = False
    for line in run_command("ipconfig").splitlines():
        reading, gateway = scan_gateway_line(line, reading)
        if gateway:
            gateways.append(gateway)

    if gateways:
        active_gateway = gateways[0]
        print(f"Default Gateway: {active_gateway}")
        print("Gateway detection successful.")
    else:
        print("No default gateway detected.")
    return gateways


# ============================================================
# ARP CACHE INSPECTOR
# ============================================================

def arp_inspector():
    heading(8, "ARP CACHE INSPECTOR")
    output = run_command("arp -a")

    unicast = multicast = broadcast = entries = 0

    for line in output.splitlines():
        match = re.search(
            r"(\d+\.\d+\.\d+\.\d+)\s+"
            r"([0-9a-fA-F-]{17})\s+(\w+)",
            line
        )
        if not match:
            continue

        address, mac, entry_type = match.groups()
        entries += 1

        try:
            ip = ipaddress.ip_address(address)
            is_subnet_broadcast = (
                active_network is not None
                and ip == active_network.broadcast_address
                and active_network.prefixlen <= 30
            )

            if (
                mac.lower() == "ff-ff-ff-ff-ff-ff"
                or address == "255.255.255.255"
                or is_subnet_broadcast
            ):
                category = "BROADCAST"
                broadcast += 1
            elif ip.is_multicast:
                category = "MULTICAST"
                multicast += 1
            else:
                category = "UNICAST"
                unicast += 1
        except ValueError:
            category = "UNKNOWN"

        print(f"{address:<18} {mac:<20} {entry_type:<10} {category}")

    print("\nARP SUMMARY")
    print(f"Total Entries: {entries}")
    print(f"Unicast: {unicast}")
    print(f"Multicast: {multicast}")
    print(f"Broadcast: {broadcast}")
    return entries


# ============================================================
# LOCALHOST TCP PORT CHECKER
# ============================================================

def local_port_checker():
    heading(9, "LOCAL PORT CHECKER")
    print("Target: 127.0.0.1")
    print("Checking selected TCP ports on this computer.\n")

    rows = []
    for port, service in LOCAL_PORTS.items():
        status = "CLOSED / NOT LISTENING"
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(1)
                if sock.connect_ex(("127.0.0.1", port)) == 0:
                    status = "OPEN / LISTENING"
        except OSError:
            status = "CHECK FAILED"

        print(f"{port:<12}{service:<15}{status}")
        port_records.append({
            "port": port,
            "service": service,
            "status": status,
            "scan_time": scan_time
        })
        rows.append((port, service, status))

    print("\nLocal port check completed.")
    return rows


# ============================================================
# NETWORK INTERFACE INSPECTOR
# ============================================================

def network_interface_inspector():
    heading(6, "NETWORK INTERFACE INSPECTOR")
    output = run_command("ipconfig /all")

    adapters = []
    current = None
    reading_dns = False
    reading_gateway = False

    for line in output.splitlines():
        if line and not line.startswith(" ") and ":" in line:
            name = line.split(":", 1)[0].strip()
            if "adapter" in name.lower():
                if current:
                    adapters.append(current)
                current = {
                    "adapter": name,
                    "ipv4": "N/A",
                    "subnet_mask": "N/A",
                    "gateway": "N/A",
                    "dns": "N/A",
                    "status": "UNKNOWN"
                }
                reading_dns = False
                reading_gateway = False
                continue

        if not current:
            continue

        stripped = line.strip()

        reading_gateway, gateway = scan_gateway_line(line, reading_gateway)
        if gateway:
            current["gateway"] = gateway

        if "DNS Servers" in stripped:
            reading_dns = True
            match = re.search(r"(\d+\.\d+\.\d+\.\d+)", stripped)
            if match:
                current["dns"] = match.group(1)
            continue

        if reading_dns:
            if " :" in line:  # next labelled setting
                reading_dns = False
            else:
                match = re.match(r"(\d+\.\d+\.\d+\.\d+)", stripped)
                if match and current["dns"] == "N/A":
                    current["dns"] = match.group(1)

        if "IPv4 Address" in stripped:
            match = re.search(r"(\d+\.\d+\.\d+\.\d+)", stripped)
            if match:
                current["ipv4"] = match.group(1)
        elif "Subnet Mask" in stripped:
            match = re.search(r"(\d+\.\d+\.\d+\.\d+)", stripped)
            if match:
                current["subnet_mask"] = match.group(1)
        elif "Media disconnected" in stripped:
            current["status"] = "DISCONNECTED"

    if current:
        adapters.append(current)

    for adapter in adapters:
        address = adapter["ipv4"]

        if address != "N/A" and adapter["subnet_mask"] != "N/A":
            try:
                interface = ipaddress.IPv4Interface(
                    f"{address}/{adapter['subnet_mask']}"
                )
                network = interface.network
                prefix = network.prefixlen
                network_address = str(network.network_address)
                broadcast = str(network.broadcast_address)
                total_addresses = network.num_addresses
                usable_addresses = usable_host_count(network)
                address_type, address_class = classify_ipv4(address)

                if adapter["status"] != "DISCONNECTED":
                    adapter["status"] = "CONNECTED / IPv4 AVAILABLE"
            except ValueError:
                prefix = network_address = broadcast = "N/A"
                total_addresses = usable_addresses = "N/A"
                address_type, address_class = classify_ipv4(address)
        else:
            prefix = network_address = broadcast = "N/A"
            total_addresses = usable_addresses = "N/A"
            address_type = address_class = "N/A"
            if adapter["status"] != "DISCONNECTED":
                adapter["status"] = "NO IPv4 ADDRESS"

        print(f"\nADAPTER: {adapter['adapter']}")
        print(f"IPv4 Address: {address}")
        print(f"Subnet Mask: {adapter['subnet_mask']}")
        print(f"Prefix: {prefix}")
        print(f"Network: {network_address}")
        print(f"Broadcast: {broadcast}")
        print(f"Total Addresses: {total_addresses}")
        print(f"Usable Addresses: {usable_addresses}")
        print(f"Address Type: {address_type}")
        print(f"IPv4 Class: {address_class}")
        print(f"Gateway: {adapter['gateway']}")
        print(f"DNS: {adapter['dns']}")
        print(f"Status: {adapter['status']}")

        interface_records.append({
            **adapter,
            "prefix": prefix,
            "network": network_address,
            "broadcast": broadcast,
            "total_addresses": total_addresses,
            "usable_addresses": usable_addresses,
            "scan_time": scan_time
        })

        configuration_records.append({
            "adapter": adapter["adapter"],
            "ipv4": address,
            "address_type": address_type,
            "ipv4_class": address_class,
            "gateway": adapter["gateway"],
            "dns": adapter["dns"],
            "scan_time": scan_time
        })

    return adapters


# ============================================================
# ACTIVE INTERFACE DETECTION
# ============================================================

def detect_active_interface(adapters):
    global active_gateway, active_adapter, active_dns, active_network

    heading(7, "ACTIVE NETWORK INTERFACE")

    candidates = [
        adapter for adapter in adapters
        if adapter["gateway"] != "N/A"
        and adapter["ipv4"] != "N/A"
    ]

    if not candidates:
        print("No active gateway-based interface detected.")
        return

    selected = candidates[0]
    active_adapter = selected["adapter"]
    active_gateway = selected["gateway"]
    active_dns = selected["dns"]

    try:
        active_network = ipaddress.IPv4Interface(
            f"{selected['ipv4']}/{selected['subnet_mask']}"
        ).network
    except ValueError:
        active_network = None

    print(f"Active Adapter: {active_adapter}")
    print(f"IPv4 Address: {selected['ipv4']}")
    print(f"Gateway: {active_gateway}")
    print(f"DNS Server: {active_dns}")


# ============================================================
# NETWORK DIAGNOSTICS
# ============================================================

def network_diagnostics():
    heading(10, "NETWORK DIAGNOSTICS")
    passed = 0
    total = 3

    print("\nTEST 1: DEFAULT GATEWAY")
    if active_gateway:
        result = ping_host(active_gateway, 1)
        if result["received"]:
            print("RESULT: GATEWAY RESPONDING")
            passed += 1
        else:
            print("RESULT: GATEWAY NOT RESPONDING")
    else:
        print("RESULT: NO GATEWAY DETECTED")

    print("\nTEST 2: DNS RESOLUTION")
    try:
        address = socket.gethostbyname(INTERNET_HOST)
        print(f"Resolved IP: {address}")
        print("RESULT: DNS RESOLUTION SUCCESSFUL")
        passed += 1
    except socket.gaierror:
        print("RESULT: DNS RESOLUTION FAILED")

    print("\nTEST 3: INTERNET CONNECTIVITY")
    result = ping_host(INTERNET_HOST, 1)
    if result["received"]:
        print("RESULT: INTERNET HOST RESPONDED")
        passed += 1
    else:
        print("RESULT: INTERNET HOST DID NOT RESPOND")

    print(f"\nDIAGNOSTIC RESULTS: {passed}/{total} PASSED")
    return passed


# ============================================================
# NETWORK PERFORMANCE MONITOR
# ============================================================

def network_performance_monitor():
    heading(11, "NETWORK PERFORMANCE MONITOR")
    targets = [("Gateway", active_gateway), ("Internet", INTERNET_HOST)]
    results = {}

    for name, host in targets:
        if not host:
            print(f"{name}: No target available.")
            continue

        print(f"\nMeasuring {name} performance...")
        result = ping_host(host, PING_COUNT)
        display_ping_result(result)
        results[name] = result

        performance_records.append({
            "timestamp": datetime.now().isoformat(timespec="seconds"),
            "target_name": name,
            "target": host,
            "sent": result["sent"],
            "received": result["received"],
            "packet_loss": result["packet_loss"],
            "average_ms": result["average"],
            "minimum_ms": result["minimum"],
            "maximum_ms": result["maximum"],
            "status": result["status"]
        })

    return results


# ============================================================
# CONTINUOUS NETWORK MONITOR
# ============================================================

def continuous_network_monitor():
    heading(12, "CONTINUOUS NETWORK MONITOR")
    print(f"Monitoring Duration: {MONITOR_DURATION} seconds")
    print(f"Monitoring Interval: {MONITOR_INTERVAL} seconds")
    print("Press Ctrl+C to stop early.\n")

    targets = [("Gateway", active_gateway), ("Internet", INTERNET_HOST)]
    start_time = time.monotonic()
    end_time = start_time + MONITOR_DURATION
    cycle = 0

    availability = {
        "Gateway": {"online": 0, "offline": 0},
        "Internet": {"online": 0, "offline": 0}
    }
    previous_status = {}

    try:
        while time.monotonic() < end_time:
            cycle += 1
            print(f"\nMONITORING CYCLE {cycle}")
            print("-" * 45)

            for name, host in targets:
                if not host:
                    continue

                result = ping_host(host, 1)
                status = result["status"]
                availability[name][
                    "online" if status == "ONLINE" else "offline"
                ] += 1

                if name in previous_status and previous_status[name] != status:
                    print(
                        f"STATUS CHANGE: {name} "
                        f"{previous_status[name]} -> {status}"
                    )
                previous_status[name] = status

                response_time = result["average"]
                shown = "n/a" if response_time is None else f"{response_time} ms"
                print(f"{name}: {status} | Response: {shown}")

                monitoring_records.append({
                    "timestamp": datetime.now().isoformat(timespec="seconds"),
                    "cycle": cycle,
                    "target_name": name,
                    "target": host,
                    "status": status,
                    "response_ms": response_time,
                    "packet_loss": result["packet_loss"]
                })

            remaining = end_time - time.monotonic()
            if remaining > 0:
                time.sleep(min(MONITOR_INTERVAL, remaining))

    except KeyboardInterrupt:
        print("\nMonitoring stopped by user.")

    elapsed = round(time.monotonic() - start_time, 2)
    print("\nCONTINUOUS MONITOR SUMMARY")
    print(f"Cycles Completed: {cycle}")
    print(f"Time Monitored: {elapsed} seconds")

    for name, values in availability.items():
        total = values["online"] + values["offline"]
        percentage = values["online"] / total * 100 if total else 0
        print(
            f"{name}: {percentage:.2f}% availability "
            f"({values['online']} online, {values['offline']} offline)"
        )

    return availability


# ============================================================
# TERMINAL CHARTS
# ============================================================

def draw_bar_chart(title, values, unit="ms"):
    print(f"\n{title}")
    print("-" * len(title))

    valid = [(label, value) for label, value in values if value is not None]
    if not valid:
        print("No response-time measurements available.")
        return

    maximum = max(value for _, value in valid)
    scale_max = maximum if maximum > 0 else 1

    for label, value in valid:
        bar_length = int((value / scale_max) * CHART_WIDTH)
        bar = "#" * max(1, bar_length)
        print(f"{label:<13} | {bar:<{CHART_WIDTH}} {value:.2f} {unit}")


def draw_history_chart(title, records, target_name):
    print(f"\n{title}")
    print("-" * len(title))

    points = []
    for record in records:
        if record.get("target_name", "").lower() != target_name.lower():
            continue
        value = safe_float(record.get("average_ms"))
        stamp = parse_timestamp(record.get("timestamp") or record.get("scan_time"))
        if value is not None:
            points.append((stamp, value))

    points.sort(key=lambda item: item[0] or datetime.min)
    points = points[-HISTORY_CHART_POINTS:]

    if not points:
        print("No historical data available.")
        return

    maximum = max(value for _, value in points)
    scale_max = maximum if maximum > 0 else 1

    for index, (stamp, value) in enumerate(points, start=1):
        bar_length = int((value / scale_max) * CHART_WIDTH)
        label = stamp.strftime("%m-%d %H:%M") if stamp else f"Sample {index}"
        print(f"{label:<13} | {'#' * max(1, bar_length):<{CHART_WIDTH}} {value:.2f} ms")


# ============================================================
# HISTORICAL ANALYTICS
# ============================================================

def is_plausible(row):
    """A real ping average is above zero and not below its own minimum."""
    average, minimum = row["average_ms"], row["minimum_ms"]
    if average is None or average <= 0:
        return False
    return minimum is None or average >= minimum - 0.01


def lowest_and_highest(records):
    """True ping extremes, falling back to the average for older rows."""
    lows = [
        r["minimum_ms"] if r["minimum_ms"] is not None else r["average_ms"]
        for r in records
    ]
    highs = [
        r["maximum_ms"] if r["maximum_ms"] is not None else r["average_ms"]
        for r in records
    ]
    return round(min(lows), 2), round(max(highs), 2)


def historical_analytics():
    heading(13, "NETWORK PERFORMANCE ANALYTICS")

    old_performance_raw = read_csv(REPORT_FILES["performance"])
    old_monitoring_raw = read_csv(REPORT_FILES["monitoring"])

    # Normalize every historical row before analysis. Current records are
    # normalized through the same path so old and new schemas are comparable.
    all_performance = [
        normalize_performance_record(row, active_gateway)
        for row in old_performance_raw
    ]
    all_performance.extend(
        normalize_performance_record(row, active_gateway)
        for row in performance_records
    )

    all_monitoring = [
        normalize_monitoring_record(row, active_gateway)
        for row in old_monitoring_raw
    ]
    all_monitoring.extend(
        normalize_monitoring_record(row, active_gateway)
        for row in monitoring_records
    )

    # Exclude rows that cannot be interpreted rather than inventing a target.
    valid_performance = [
        row for row in all_performance
        if row["target_name"] in ("Gateway", "Internet")
        and is_plausible(row)
    ]
    valid_monitoring = [
        row for row in all_monitoring
        if row["target_name"] in ("Gateway", "Internet")
        and row["status"] in ("ONLINE", "OFFLINE")
    ]

    print(f"\nPrevious performance records: {len(old_performance_raw)}")
    print(f"Current performance records: {len(performance_records)}")
    print(f"Usable historical performance samples: {len(valid_performance)}")
    print(f"Previous monitoring records: {len(old_monitoring_raw)}")
    print(f"Current monitoring records: {len(monitoring_records)}")
    print(f"Usable monitoring checks: {len(valid_monitoring)}")

    # Report any rows that could not be used.
    unknown_performance = len(all_performance) - len(valid_performance)
    unknown_monitoring = len(all_monitoring) - len(valid_monitoring)
    if unknown_performance or unknown_monitoring:
        print(
            "Rows not included in calculations: "
            f"{unknown_performance} performance, "
            f"{unknown_monitoring} monitoring"
        )

    stats_by_target = {}
    for name in ("Gateway", "Internet"):
        rows = [r for r in valid_performance if r["target_name"] == name]
        if rows:
            low, high = lowest_and_highest(rows)
            stats_by_target[name] = {
                "average": round(statistics.mean(r["average_ms"] for r in rows), 2),
                "minimum": low,
                "maximum": high,
                "samples": len(rows)
            }
        else:
            stats_by_target[name] = None

    for name in ("Gateway", "Internet"):
        print(f"\n{name.upper()} HISTORICAL PERFORMANCE")
        stats = stats_by_target[name]
        if stats:
            print(f"Average: {stats['average']} ms")
            print(f"Minimum: {stats['minimum']} ms")
            print(f"Maximum: {stats['maximum']} ms")
            print(f"Samples: {stats['samples']}")
        else:
            print("No valid historical measurements.")

    availability_counts = {
        "Gateway": {"online": 0, "offline": 0},
        "Internet": {"online": 0, "offline": 0}
    }

    for record in valid_monitoring:
        name = record["target_name"]
        availability_counts[name][record["status"].lower()] += 1

    percentages = {}
    print("\nHISTORICAL NETWORK AVAILABILITY")
    for name, counts in availability_counts.items():
        total = counts["online"] + counts["offline"]
        percentage = counts["online"] / total * 100 if total else None
        percentages[name] = (
            round(percentage, 2) if percentage is not None else None
        )
        if percentage is None:
            print(f"{name}: No valid monitoring history.")
        else:
            print(
                f"{name}: {percentage:.2f}% "
                f"({counts['online']} online / {counts['offline']} offline)"
            )

    # Daily summaries are rebuilt from normalized valid performance samples.
    grouped = defaultdict(list)
    for record in valid_performance:
        stamp = parse_timestamp(record["timestamp"])
        if stamp:
            grouped[(stamp.date().isoformat(), record["target_name"])].append(record)

    daily_records.clear()
    print("\nDAILY PERFORMANCE SUMMARY")
    daily_rows = []
    for (day, name), rows in sorted(grouped.items()):
        average = round(statistics.mean(r["average_ms"] for r in rows), 2)
        low, high = lowest_and_highest(rows)
        daily_rows.append((day, name, average, low, high, len(rows)))
        daily_records.append({
            "date": day,
            "target_name": name,
            "average_ms": average,
            "minimum_ms": low,
            "maximum_ms": high,
            "samples": len(rows)
        })

    print_table(
        ["Date", "Target", "Average ms", "Min ms", "Max ms", "Samples"],
        daily_rows[-14:]
    )

    # Trend compares the earlier and latest halves of chronologically ordered
    # valid samples. It is intentionally based on samples, not CSV row order.
    trends = {}
    print("\nLATENCY TREND")
    for name in ("Gateway", "Internet"):
        ordered = []
        for record in valid_performance:
            if record["target_name"] != name:
                continue
            stamp = parse_timestamp(record["timestamp"])
            if stamp and record["average_ms"] is not None:
                ordered.append((stamp, record["average_ms"]))
        ordered.sort(key=lambda item: item[0])

        if len(ordered) < 2:
            trends[name] = "INSUFFICIENT DATA"
            print(f"{name}: Not enough dated samples to calculate a trend.")
            continue

        split = len(ordered) // 2
        earlier = statistics.mean(value for _, value in ordered[:split])
        recent = statistics.mean(value for _, value in ordered[split:])

        if recent < earlier * 0.95:
            trend = "IMPROVING"
        elif recent > earlier * 1.05:
            trend = "SLOWING"
        else:
            trend = "STABLE"

        trends[name] = trend
        print(
            f"{name}: {trend} "
            f"(earlier avg {earlier:.2f} ms; recent avg {recent:.2f} ms)"
        )

    warnings = []
    thresholds = {"Gateway": 100, "Internet": 250}

    print("\nHIGH LATENCY AND PACKET-LOSS DETECTION")
    for name, threshold in thresholds.items():
        stats = stats_by_target[name]
        if stats and stats["average"] > threshold:
            warning = (
                f"{name} historical average latency "
                f"{stats['average']} ms exceeds {threshold} ms"
            )
            warnings.append(warning)
            print(f"WARNING: {warning}")
        elif stats:
            print(f"{name}: Average latency within {threshold} ms threshold.")
        else:
            print(f"{name}: No valid latency data available.")

    for name in ("Gateway", "Internet"):
        result = next(
            (row for row in performance_records
             if row.get("target_name") == name),
            None
        )
        loss = safe_float(result.get("packet_loss")) if result else None
        if loss is not None and loss > 0:
            warning = f"{name} current packet loss is {loss}%"
            warnings.append(warning)
            print(f"WARNING: {warning}")

    chart_values = []
    for name in ("Gateway", "Internet"):
        result = next(
            (row for row in performance_records
             if row.get("target_name") == name),
            None
        )
        chart_values.append((
            name,
            safe_float(result.get("average_ms")) if result else None
        ))

    draw_bar_chart("CURRENT AVERAGE RESPONSE TIME", chart_values)
    draw_history_chart(
        "GATEWAY HISTORICAL LATENCY TREND",
        valid_performance,
        "Gateway"
    )
    draw_history_chart(
        "INTERNET HISTORICAL LATENCY TREND",
        valid_performance,
        "Internet"
    )

    return {
        "gateway_stats": stats_by_target["Gateway"],
        "internet_stats": stats_by_target["Internet"],
        "availability": percentages,
        "warnings": warnings,
        "trends": trends,
        "all_performance": valid_performance
    }


def gateway_ignores_ping():
    """True if the gateway never replied although internet pings succeeded."""
    records = performance_records + monitoring_records
    gateway = [r for r in records if r["target_name"] == "Gateway"]
    internet = [r for r in records if r["target_name"] == "Internet"]
    return (
        bool(gateway)
        and all(r["status"] == "OFFLINE" for r in gateway)
        and any(r["status"] == "ONLINE" for r in internet)
    )


# ============================================================
# PERFORMANCE GRADE (CURRENT SESSION ONLY)
# ============================================================

def performance_grade():
    heading(14, "NETWORK PERFORMANCE GRADE (THIS SESSION)")

    if not performance_records and not monitoring_records:
        print("No measurements in this session; no grade given.")
        return "N/A", "N/A", "UNKNOWN"

    score = 100
    reasons = []
    current = {r["target_name"]: r for r in performance_records}

    # Latency
    gateway = current.get("Gateway", {}).get("average_ms")
    if gateway is not None:
        if gateway > 100:
            score -= 25
            reasons.append("High gateway latency")
        elif gateway > 50:
            score -= 10
            reasons.append("Moderate gateway latency")

    internet = current.get("Internet", {}).get("average_ms")
    if internet is not None:
        if internet > 500:
            score -= 25
            reasons.append("Very high internet latency")
        elif internet > 250:
            score -= 15
            reasons.append("High internet latency")
        elif internet > 150:
            score -= 5
            reasons.append("Moderate internet latency")

    names = ("Gateway", "Internet")
    if gateway_ignores_ping():
        names = ("Internet",)
        print(
            "Note: The gateway did not reply to ping, but the internet host "
            "did.\nThe gateway is left out of the score."
        )

    for name in names:
        # Availability from this session's continuous monitor
        checks = [r for r in monitoring_records if r["target_name"] == name]
        if checks:
            online = sum(r["status"] == "ONLINE" for r in checks)
            percentage = online / len(checks) * 100
            if percentage < 90:
                score -= 25
                reasons.append(f"Low {name.lower()} availability")
            elif percentage < 98:
                score -= 10
                reasons.append(f"Reduced {name.lower()} availability")

        # Packet loss from this session's performance test
        loss = safe_float(current.get(name, {}).get("packet_loss"))
        if loss is not None:
            if loss >= 50:
                score -= 20
                reasons.append(f"Severe {name.lower()} packet loss")
            elif loss > 0:
                score -= 10
                reasons.append(f"{name} packet loss detected")

    score = max(0, min(100, score))

    if score >= 90:
        grade, health = "A", "EXCELLENT"
    elif score >= 80:
        grade, health = "B", "GOOD"
    elif score >= 70:
        grade, health = "C", "FAIR"
    elif score >= 60:
        grade, health = "D", "POOR"
    else:
        grade, health = "F", "CRITICAL"

    if "Gateway" not in current:
        print("Note: No gateway was tested; score is provisional.")

    print(f"Performance Score: {score}/100")
    print(f"Performance Grade: {grade}")
    print(f"Network Health: {health}")

    if reasons:
        print("\nFactors affecting the score:")
        for reason in reasons:
            print(f"- {reason}")
    else:
        print("No significant performance issues detected.")

    return score, grade, health


# ============================================================
# DIAGNOSIS (CURRENT SESSION)
# ============================================================

def monitoring_times(name):
    return [
        r["response_ms"] for r in monitoring_records
        if r["target_name"] == name and r["response_ms"] is not None
    ]


def jitter(times):
    """Average change between one reply time and the next."""
    if len(times) < 2:
        return None
    return round(statistics.mean(
        abs(b - a) for a, b in zip(times, times[1:])
    ), 1)


def failed_checks(name):
    """Return (failed, total) monitoring checks for one target."""
    checks = [r for r in monitoring_records if r["target_name"] == name]
    return sum(r["status"] == "OFFLINE" for r in checks), len(checks)


def diagnose():
    findings = []
    average = {}

    for name in ("Gateway", "Internet"):
        times = monitoring_times(name)
        average[name] = statistics.median(times) if times else None
        variation = jitter(times)
        if times:
            findings.append(
                f"{name}: typical (median) {average[name]:.1f} ms, average "
                f"{statistics.mean(times):.1f} ms over {len(times)} checks"
                + (f", jitter {variation} ms" if variation is not None else "")
            )

    gateway, internet = average["Gateway"], average["Internet"]
    if internet is None:
        if gateway is None:
            findings.append(
                "No replies from either target. Check the Wi-Fi or cable "
                "connection first."
            )
        else:
            findings.append(
                "The router replies but the internet host does not. Look "
                "beyond your local network."
            )
    elif gateway is not None and gateway > 50:
        findings.append(
            "The link to your router is slow. Check signal strength or "
            "move closer."
        )
    elif internet > 250:
        findings.append(
            "Internet replies are slow"
            + (" although the router responds quickly. The delay is likely "
               "beyond your local network." if gateway is not None else ".")
        )
    elif not failed_checks("Internet")[0]:
        findings.append("No significant delay detected.")

    failed, total = failed_checks("Internet")
    if failed:
        findings.append(
            f"{failed} of {total} internet checks got no reply, which points "
            "to brief drops or replies slower than the ping timeout."
        )

    spikes = sum(t > 100 for t in monitoring_times("Gateway"))
    if spikes:
        findings.append(
            f"The router reply took over 100 ms in {spikes} check(s), so the "
            "local Wi-Fi link also stalled at times."
        )

    variation = jitter(monitoring_times("Internet"))
    if variation is not None and variation > 50:
        findings.append(
            "Internet response times vary widely, which can disrupt calls "
            "and video meetings."
        )
    return findings


# ============================================================
# NETWORK HEALTH ASSESSMENT
# ============================================================

def network_health_assessment(performance_results):
    heading(15, "NETWORK HEALTH ASSESSMENT")

    for name in ("Gateway", "Internet"):
        result = performance_results.get(name)

        if not result:
            print(f"{name}: Measurement unavailable.")
        elif name == "Gateway" and gateway_ignores_ping():
            print("Gateway: does not reply to ping (internet host is reachable).")
        elif result["received"] == 0:
            print(f"WARNING: {name} is not responding.")
        elif result["packet_loss"] > 0:
            print(f"WARNING: {name} packet loss detected.")
        elif failed_checks(name)[0]:
            failed, total = failed_checks(name)
            print(f"WARNING: {name} missed {failed} of {total} monitoring checks.")
        else:
            print(f"{name} connection: HEALTHY")

    print("\nDIAGNOSIS")
    for finding in diagnose():
        print(f"- {finding}")


# ============================================================
# REPORT EXPORT
# ============================================================

def export_reports():
    heading(16, "EXPORTING REPORTS")

    save_csv(REPORT_FILES["network"], network_records)
    save_csv(REPORT_FILES["ports"], port_records)
    save_csv(REPORT_FILES["interfaces"], interface_records)
    save_csv(REPORT_FILES["configuration"], configuration_records)

    # Historical reports append the current session after analytics reads
    # the previous file, preventing the current session being counted twice.
    save_csv(REPORT_FILES["performance"], performance_records, append=True)
    save_csv(REPORT_FILES["monitoring"], monitoring_records, append=True)
    save_csv(REPORT_FILES["analytics"], analytics_records, append=True)

    # The daily summary is rebuilt from all history, so replace it.
    save_csv(REPORT_FILES["daily"], daily_records)


# ============================================================
# HTML DASHBOARD
# ============================================================

def svg_chart(records, name):
    """Line chart of the most recent average latencies for one target."""
    dated = sorted(
        (
            (parse_timestamp(r["timestamp"]), r["average_ms"])
            for r in records if r["target_name"] == name
        ),
        key=lambda p: p[0] or datetime.min
    )[-HISTORY_CHART_POINTS:]

    if not dated:
        return "<p>No data yet.</p>"

    top = max(value for _, value in dated) or 1
    step = 560 / max(1, len(dated) - 1)
    points, dots = [], []
    for i, (stamp, value) in enumerate(dated):
        x, y = 30 + i * step, 170 - (value / top) * 140
        label = stamp.strftime("%d %b %H:%M") if stamp else f"Sample {i + 1}"
        points.append(f"{x:.1f},{y:.1f}")
        dots.append(
            f'<circle cx="{x:.1f}" cy="{y:.1f}" r="4">'
            f"<title>{label}: {value:.2f} ms</title></circle>"
        )

    return (
        '<svg viewBox="0 0 620 190" role="img">'
        f'<text x="30" y="16">Peak: {top:.1f} ms (oldest to newest)</text>'
        '<line x1="30" y1="170" x2="590" y2="170" stroke="gray"/>'
        f'<polyline points="{" ".join(points)}"/>{"".join(dots)}</svg>'
    )


def write_html_report(analytics, score, grade, health):
    e = lambda value: html.escape(str(value))

    facts = [
        ("Scan date", scan_time),
        ("Grade", f"{grade} ({health})"),
        ("Score", f"{score}/100"),
        ("Adapter", active_adapter or "Not detected"),
        ("Gateway", active_gateway or "Not detected"),
        ("DNS server", active_dns or "Not detected"),
    ]
    fact_rows = "".join(
        f"<tr><th>{e(k)}</th><td>{e(v)}</td></tr>" for k, v in facts
    )
    warnings = "".join(
        f"<li>{e(w)}</li>" for w in analytics["warnings"]
    ) or "<li>None</li>"
    daily = "".join(
        "<tr>" + "".join(
            f"<td>{e(r[k])}</td>" for k in
            ("date", "target_name", "average_ms",
             "minimum_ms", "maximum_ms", "samples")
        ) + "</tr>"
        for r in daily_records[-14:]
    )
    findings = "".join(f"<li>{e(f)}</li>" for f in diagnose())
    charts = "".join(
        f"<h2>{name} latency</h2>"
        + svg_chart(analytics["all_performance"], name)
        for name in ("Gateway", "Internet")
    )

    page = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Network Dashboard</title>
<style>
:root {{ color-scheme: light dark; }}
body {{ font-family: system-ui, sans-serif; max-width: 700px; margin: auto; padding: 16px; }}
table {{ border-collapse: collapse; width: 100%; }}
th, td {{ border-bottom: 1px solid gray; padding: 6px; text-align: left; }}
svg {{ width: 100%; }} text {{ fill: currentColor; font-size: 12px; }}
polyline {{ fill: none; stroke: #2f81f7; stroke-width: 2; }} circle {{ fill: #2f81f7; }}
.scroll {{ overflow-x: auto; }}
</style></head><body>
<h1>Network Dashboard</h1>
<table>{fact_rows}</table>
<h2>Diagnosis</h2><ul>{findings}</ul>
<h2>Warnings</h2><ul>{warnings}</ul>
{charts}
<h2>Daily summary</h2>
<div class="scroll"><table><tr><th>Date</th><th>Target</th><th>Average ms</th>
<th>Min ms</th><th>Max ms</th><th>Samples</th></tr>{daily}</table></div>
</body></html>"""

    try:
        with open(HTML_REPORT, "w", encoding="utf-8") as file:
            file.write(page)
        print(f"Dashboard saved: {os.path.abspath(HTML_REPORT)}")
    except OSError as error:
        print(f"Could not save dashboard: {error}")


# ============================================================
# NETWORK SCAN SUMMARY
# ============================================================

def network_scan_summary(
    adapters, arp_entries, diagnostics_passed,
    port_rows, score, grade, health
):
    heading(17, "NETWORK SCAN SUMMARY")

    with_ipv4 = [a for a in adapters if a["ipv4"] != "N/A"]
    private_count = public_count = 0

    for adapter in with_ipv4:
        address_type, _ = classify_ipv4(adapter["ipv4"])
        if address_type == "PRIVATE":
            private_count += 1
        elif address_type == "PUBLIC":
            public_count += 1

    open_ports = sum(1 for row in port_rows if row[2] == "OPEN / LISTENING")
    closed_ports = sum(1 for row in port_rows if row[2] == "CLOSED / NOT LISTENING")

    print(f"Computer Name: {platform.node()}")
    print(f"Scanner Version: {VERSION}")
    print(f"Scan Date: {scan_time}")

    print("\nNETWORK INFORMATION")
    print(f"Total Adapters: {len(adapters)}")
    print(f"Adapters with IPv4: {len(with_ipv4)}")
    print(f"Adapters without IPv4: {len(adapters) - len(with_ipv4)}")
    print(f"Private IPv4 Addresses: {private_count}")
    print(f"Public IPv4 Addresses: {public_count}")

    print("\nNETWORK SECURITY AND CONNECTIVITY")
    print(f"ARP Entries: {arp_entries}")
    print(f"Open Local Ports: {open_ports}")
    print(f"Closed Local Ports: {closed_ports}")
    print(f"Diagnostic Tests Passed: {diagnostics_passed}/3")

    print("\nPERFORMANCE")
    print(f"Performance Score: {score}/100")
    print(f"Performance Grade: {grade}")
    print(f"Network Health: {health}")

    print("\nACTIVE CONNECTION")
    print(f"Active Adapter: {active_adapter}")
    print(f"IPv4 Gateway: {active_gateway}")
    print(f"DNS Server: {active_dns}")

    print("\nREPORT FILES")
    for filename in REPORT_FILES.values():
        print(f"- {filename}")

    print("\nSCAN COMPLETED SUCCESSFULLY.")


# ============================================================
# MAIN PROGRAM
# ============================================================

def positive_int(text):
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return value


def parse_arguments():
    parser = argparse.ArgumentParser(description="Python Network Scanner")
    parser.add_argument("--duration", type=positive_int, default=MONITOR_DURATION,
                        help="continuous monitoring time in seconds")
    parser.add_argument("--interval", type=positive_int, default=MONITOR_INTERVAL,
                        help="pause between monitoring cycles in seconds")
    parser.add_argument("--host", default=INTERNET_HOST,
                        help="internet host used for tests")
    parser.add_argument("--no-prompt", action="store_true",
                        help="run without asking questions")
    return parser.parse_args()


def main():
    global active_gateway, skip_prompts
    global MONITOR_DURATION, MONITOR_INTERVAL, INTERNET_HOST

    args = parse_arguments()
    MONITOR_DURATION = args.duration
    MONITOR_INTERVAL = args.interval
    INTERNET_HOST = args.host
    skip_prompts = args.no_prompt

    print("=" * 68)
    print("                 PYTHON NETWORK SCANNER")
    print(f"                       VERSION {VERSION}")
    print("=" * 68)
    print(f"Scan Date: {scan_time}")
    print("Historical CSV compatibility: enabled")
    if platform.system() != "Windows":
        print(
            "WARNING: Adapter, gateway and ARP detection are designed for "
            "Windows and may not work on this system."
        )

    system_information()
    get_network_details()
    dns_lookup()
    subnet_calculator()
    get_default_gateway()

    # Parse adapters and select the active interface before ARP analysis.
    adapters = network_interface_inspector()
    detect_active_interface(adapters)

    if not active_gateway:
        gateways = [
            adapter["gateway"] for adapter in adapters
            if adapter["gateway"] != "N/A"
        ]
        if gateways:
            active_gateway = gateways[0]

    arp_entries = arp_inspector()
    port_rows = local_port_checker()

    # Diagnostics run once, after the active gateway has been identified.
    diagnostics_passed = network_diagnostics()

    performance_results = network_performance_monitor()
    continuous_network_monitor()

    analytics = historical_analytics()
    score, grade, health = performance_grade()
    network_health_assessment(performance_results)

    analytics_records.append({
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "gateway_average_ms": (
            analytics["gateway_stats"]["average"]
            if analytics["gateway_stats"] else None
        ),
        "internet_average_ms": (
            analytics["internet_stats"]["average"]
            if analytics["internet_stats"] else None
        ),
        "gateway_availability": analytics["availability"]["Gateway"],
        "internet_availability": analytics["availability"]["Internet"],
        "gateway_trend": analytics["trends"]["Gateway"],
        "internet_trend": analytics["trends"]["Internet"],
        "performance_score": score,
        "performance_grade": grade,
        "network_health": health,
        "latency_warnings": len(analytics["warnings"])
    })

    export_reports()
    write_html_report(analytics, score, grade, health)

    network_scan_summary(
        adapters, arp_entries, diagnostics_passed,
        port_rows, score, grade, health
    )


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nScanner interrupted by user.")
    except Exception as error:
        print(f"\nUNEXPECTED ERROR: {error}")
        traceback.print_exc()
        print("Check the error message and try running the scanner again.")
