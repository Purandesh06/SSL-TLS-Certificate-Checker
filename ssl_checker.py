#!/usr/bin/env python3

import argparse
import json
import socket
import ssl
import sys
from datetime import datetime, timezone
from pathlib import Path


def _name_to_dict(name):

    result = {}
    for rdn in name or ():
        for key, value in rdn:
            result[key] = value
    return result


def analyze_certificate(cert, now=None, warning_days=30):

    now = now or datetime.now(timezone.utc)
    not_after_raw = cert.get("notAfter")
    not_before_raw = cert.get("notBefore")

    if not_after_raw:
        expiry = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after_raw), timezone.utc)
        days_left = (expiry - now).total_seconds() / 86400
        if days_left < 0:
            status = "EXPIRED"
        elif days_left <= warning_days:
            status = "EXPIRING_SOON"
        else:
            status = "VALID"
    else:
        expiry, days_left, status = None, None, "UNKNOWN"

    if not_before_raw:
        start = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_before_raw), timezone.utc)
        if now < start and status not in ("EXPIRED", "UNKNOWN"):
            status = "NOT_YET_VALID"

    sans = []
    for kind, value in cert.get("subjectAltName", ()):
        if kind in ("DNS", "IP Address"):
            sans.append({"type": kind, "value": value})

    return {
        "status": status,
        "subject": _name_to_dict(cert.get("subject")),
        "issuer": _name_to_dict(cert.get("issuer")),
        "not_before": not_before_raw,
        "not_after": not_after_raw,
        "days_until_expiry": round(days_left, 2) if days_left is not None else None,
        "subject_alternative_names": sans,
    }


def check_host(host, port=443, timeout=5, warning_days=30):

    result = {
        "host": host,
        "port": port,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "connection": "FAILED",
    }

    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw_sock:
            with context.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                cert = tls_sock.getpeercert()
                cipher = tls_sock.cipher()
                result.update(analyze_certificate(cert, warning_days=warning_days))
                result.update({
                    "connection": "SUCCESS",
                    "tls_version": tls_sock.version(),
                    "cipher": {
                        "name": cipher[0],
                        "protocol": cipher[1],
                        "secret_bits": cipher[2],
                    } if cipher else None,
                    "certificate_verified": True,
                })
    except ssl.SSLCertVerificationError as exc:
        result.update({
            "error_type": "certificate_verification",
            "error": str(exc),
            "certificate_verified": False,
        })
    except (socket.timeout, TimeoutError) as exc:
        result.update({"error_type": "timeout", "error": str(exc)})
    except (socket.gaierror, ConnectionRefusedError, OSError, ssl.SSLError) as exc:
        result.update({"error_type": "connection_or_tls", "error": str(exc)})

    return result


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Check a remote server's TLS certificate and negotiated connection."
    )
    parser.add_argument("host", help="Hostname only, e.g. example.com (no https://)")
    parser.add_argument("-p", "--port", type=int, default=443, help="TLS port (default: 443)")
    parser.add_argument("-t", "--timeout", type=float, default=5, help="Connection timeout in seconds")
    parser.add_argument("--warning-days", type=int, default=30,
                        help="Warn when certificate expires within this many days (default: 30)")
    parser.add_argument("--json", dest="json_file", help="Save full JSON report to this file")
    args = parser.parse_args(argv)

    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")
    if args.timeout <= 0:
        parser.error("timeout must be greater than zero")
    if args.warning_days < 0:
        parser.error("warning-days cannot be negative")

    report = check_host(args.host, args.port, args.timeout, args.warning_days)
    print(json.dumps(report, indent=2))

    if args.json_file:
        output = Path(args.json_file)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"\nReport saved to: {output}")

    return 0 if report["connection"] == "SUCCESS" else 1


if __name__ == "__main__":
    sys.exit(main())
