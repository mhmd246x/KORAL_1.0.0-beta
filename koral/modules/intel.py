"""Local indicator management with type-specific input validation."""
import ipaddress
import re
from koral.core.db import add_ioc, find_ioc

VALID_KINDS = {"sha256", "ip", "domain"}
_DOMAIN_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.IGNORECASE)

def _validate_value(kind, value):
    if not isinstance(value, str) or not value.strip() or len(value) > 253:
        raise ValueError("IOC value is empty or too long")
    value = value.strip()
    if kind == "sha256" and not re.fullmatch(r"[0-9a-fA-F]{64}", value):
        raise ValueError("sha256 IOC must contain exactly 64 hexadecimal characters")
    if kind == "ip":
        try: ipaddress.ip_address(value)
        except ValueError as exc: raise ValueError("ip IOC must be a valid IPv4 or IPv6 address") from exc
    if kind == "domain":
        try: ascii_domain = value.rstrip(".").encode("idna").decode("ascii")
        except UnicodeError as exc: raise ValueError("domain IOC is invalid") from exc
        labels = ascii_domain.split(".")
        if len(labels) < 2 or any(not _DOMAIN_LABEL.fullmatch(label) for label in labels):
            raise ValueError("domain IOC must be a valid fully qualified domain name")
        value = ascii_domain
    return value.lower()

def add(kind, value, label=""):
    if not isinstance(kind, str) or kind.lower() not in VALID_KINDS:
        raise ValueError(f"kind must be one of: {', '.join(sorted(VALID_KINDS))}")
    kind = kind.lower()
    return add_ioc(kind, _validate_value(kind, value), label)

def check(kind, value):
    if not isinstance(kind, str) or kind.lower() not in VALID_KINDS:
        raise ValueError("Unsupported IOC kind")
    kind = kind.lower()
    return find_ioc(kind, _validate_value(kind, value))
