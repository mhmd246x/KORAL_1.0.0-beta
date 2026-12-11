"""Passive local network-interface inventory and DNS resolution."""
import json
import platform
import shutil
import socket
import subprocess


def _linux_interface_addresses():
    ip = shutil.which("ip")
    if not ip:
        return None
    proc = subprocess.run([ip, "-j", "address", "show"], capture_output=True,
                           text=True, timeout=5, check=False)
    if proc.returncode:
        return None
    try:
        rows = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return None
    output = []
    for row in rows:
        addresses = []
        for item in row.get("addr_info", []):
            local = item.get("local")
            if local:
                addresses.append({"family": item.get("family"), "address": local,
                                  "prefixlen": item.get("prefixlen"), "scope": item.get("scope")})
        output.append({"name": row.get("ifname"), "index": row.get("ifindex"),
                       "state": row.get("operstate"), "mtu": row.get("mtu"),
                       "mac": row.get("address"), "addresses": addresses})
    return output


def _psutil_interface_addresses():
    try:
        import psutil
    except ImportError:
        return None
    stats = psutil.net_if_stats()
    output = []
    for name, entries in psutil.net_if_addrs().items():
        addresses = []
        for item in entries:
            family = getattr(item.family, "name", str(item.family))
            if family in ("AF_INET", "AF_INET6"):
                addresses.append({"family": family, "address": item.address,
                                  "netmask": item.netmask, "broadcast": item.broadcast})
        stat = stats.get(name)
        output.append({"name": name, "is_up": bool(stat.isup) if stat else None,
                       "speed_mbps": stat.speed if stat else None,
                       "mtu": stat.mtu if stat else None, "addresses": addresses})
    return output


def interfaces():
    result = {"hostname": socket.gethostname(), "platform": platform.platform(),
              "interface_names": [], "interfaces": [], "host_addresses": [],
              "address_source": "unavailable"}
    try:
        result["interface_names"] = [name for _, name in socket.if_nameindex()]
    except (AttributeError, OSError) as exc:
        result["interface_error"] = str(exc)
    details = _psutil_interface_addresses()
    if details is not None:
        result["interfaces"], result["address_source"] = details, "psutil"
    elif platform.system().lower() == "linux":
        try:
            details = _linux_interface_addresses()
            if details is not None:
                result["interfaces"], result["address_source"] = details, "iproute2"
        except (OSError, subprocess.TimeoutExpired) as exc:
            result["detail_error"] = str(exc)
    try:
        for item in socket.getaddrinfo(socket.gethostname(), None):
            address = item[4][0]
            if address not in result["host_addresses"]:
                result["host_addresses"].append(address)
    except OSError as exc:
        result["address_error"] = str(exc)
    result["per_interface_addresses_available"] = result["address_source"] != "unavailable"
    if not result["per_interface_addresses_available"]:
        result["note"] = "Install psutil or use Linux iproute2 to enumerate per-interface addresses on this platform."
    return result


def resolve(host):
    if not isinstance(host, str) or not host.strip() or len(host) > 253:
        raise ValueError("Invalid hostname")
    rows = socket.getaddrinfo(host.strip(), None)
    return sorted({row[4][0] for row in rows})
