# SSL/TLS Certificate Checker

A lightweight Python command-line tool that inspects a remote server's TLS certificate and reports certificate validity, expiration, issuer, subject, Subject Alternative Names (SANs), negotiated TLS version, and cipher details.

> Use this tool only against systems you own or are authorized to assess.

## Features

- Validates the certificate chain and hostname using Python's secure default TLS context.
- Reports certificate status: `VALID`, `EXPIRING_SOON`, `EXPIRED`, `NOT_YET_VALID`, or `UNKNOWN`.
- Calculates the number of days remaining until expiry.
- Displays subject, issuer, validity dates, and DNS/IP Subject Alternative Names.
- Reports the negotiated TLS version and cipher suite.
- Supports custom ports, connection timeouts, expiration warning windows, and JSON reports.
- Uses only the Python standard library.

## Requirements

- Python 3.9 or newer
- Network access to the target host and TLS port (normally TCP/443)
- A trusted CA certificate store available to Python/OpenSSL

No third-party packages are required.

## Installation

### Linux (Ubuntu/Kali)

```bash
git clone https://github.com/YOUR_USERNAME/SSL-TLS-Certificate-Checker.git
cd SSL-TLS-Certificate-Checker
python3 --version
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### Windows (PowerShell)

```powershell
git clone https://github.com/YOUR_USERNAME/SSL-TLS-Certificate-Checker.git
cd SSL-TLS-Certificate-Checker
py -3 --version
py -3 -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Replace `YOUR_USERNAME` with your GitHub username after publishing the repository. Since the project has no external dependencies, installing `requirements.txt` is optional but keeps the workflow consistent.

## Usage

Run the checker with a hostname only (do not include `https://`):

```bash
python3 ssl_checker.py example.com
```

### Custom port

```bash
python3 ssl_checker.py mail.example.com --port 465
```

### Custom timeout

```bash
python3 ssl_checker.py example.com --timeout 10
```

### Change expiration warning window

Warn if the certificate expires within 14 days:

```bash
python3 ssl_checker.py example.com --warning-days 14
```

### Save a JSON report

```bash
python3 ssl_checker.py example.com --json reports/example-com.json
```

### Help

```bash
python3 ssl_checker.py --help
```

## Example output

The exact values depend on the target host and the time of the scan. Example structure:

```json
{
  "host": "example.com",
  "port": 443,
  "connection": "SUCCESS",
  "status": "VALID",
  "subject": {
    "commonName": "example.com"
  },
  "issuer": {
    "organizationName": "Example Certificate Authority"
  },
  "not_before": "Jan 01 00:00:00 2026 GMT",
  "not_after": "Apr 01 00:00:00 2027 GMT",
  "days_until_expiry": 113.0,
  "subject_alternative_names": [
    {
      "type": "DNS",
      "value": "example.com"
    }
  ],
  "certificate_verified": true,
  "tls_version": "TLSv1.3",
  "cipher": {
    "name": "TLS_AES_256_GCM_SHA384",
    "protocol": "TLSv1.3",
    "secret_bits": 256
  }
}
```

This is illustrative output, not a live scan result or a guarantee of the target's current certificate details.

## Test results

Run the automated unit tests:

```bash
python3 -m unittest discover -s tests -v
```

The included tests cover:
- A valid certificate and SAN extraction.
- An expired certificate.
- A certificate expiring within the warning window.
- A certificate record with no expiration field.

Expected test summary:

```text
Ran 4 tests
OK
```

These are local unit tests for certificate-field analysis. They do not prove that a remote host is reachable or that every possible TLS configuration is supported. For an end-to-end check, run the tool against an authorized test server.

## Security considerations

1. **Certificate verification stays enabled.** The checker uses `ssl.create_default_context()` and does not disable CA-chain or hostname verification.
2. **Use authorized targets only.** A TLS handshake is a network connection to the specified host and port. Obtain permission before testing systems you do not own.
3. **Do not add an insecure mode.** Avoid `CERT_NONE`, disabled hostname checks, or other settings that suppress certificate errors.
4. **Protect reports.** JSON reports may reveal hostnames, certificate identities, and infrastructure details. Store them appropriately and avoid committing sensitive reports to public repositories.
5. **Keep Python and the OS trust store updated.** Certificate validation depends on the local TLS/OpenSSL implementation and trusted CA bundle.
6. **Treat results as point-in-time observations.** Certificates and server configurations can change after a scan.
7. **Avoid excessive scanning.** Use reasonable timeouts and scan frequency; this tool is designed for individual checks, not high-volume probing.

## Limitations

- Checks one hostname and one port per execution; it does not crawl a domain or enumerate subdomains.
- Requires a reachable TCP service that speaks TLS on the selected port.
- Uses the TLS versions and cipher suites supported by the local Python/OpenSSL installation; it does not enumerate every server-supported protocol or cipher.
- Does not perform a full TLS configuration audit, vulnerability scan, or compliance assessment.
- Does not inspect the complete certificate chain, revocation status (OCSP/CRL), Certificate Transparency logs, or stapled OCSP responses.
- A failed handshake may prevent access to certificate fields; the tool reports the verification/connection error instead.
- The system trust store affects validation results and may differ across operating systems.
- Expiration status is based on the local system clock; keep the clock synchronized.
- Does not test HTTP security headers, application security, or web-server configuration beyond the negotiated TLS connection.

## Troubleshooting

**`certificate_verification` error**  
The certificate may be expired, untrusted, incorrectly issued, or invalid for the hostname. Check the hostname and system CA store. Do not disable verification to hide the error.

**`timeout` error**  
Check network connectivity, firewall rules, target availability, and the selected port. Try a longer timeout if appropriate.

**`connection_or_tls` error**  
Confirm that the hostname resolves and that the selected port is actually serving TLS.

## Project learning outcomes

By completing this project, you practice:
- Python socket programming.
- TLS connections and certificate validation.
- X.509 certificate fields and SANs.
- Expiration-date calculations.
- Error handling and JSON reporting.
- Unit testing and responsible security tooling.
