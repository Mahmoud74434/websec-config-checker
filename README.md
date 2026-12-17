# Web Security Configuration Checker

A beginner-friendly Python command-line tool for **authorized, non-destructive** checks of one web application URL. It reads the HTTP response, checks selected security headers and cookie attributes, inspects basic TLS certificate information, and writes JSON and CSV reports. It can also compare a scan with a saved baseline.

The tool reports configuration observations. A missing setting does not by itself prove that a site can be attacked, and a report with no FAIL results does not prove that the site is secure.

## Safety scope

- Scan only loopback targets or exact hosts you have explicitly added to `config.json` and are authorized to test.
- Only ordinary GET requests are sent. The tool does not submit forms, crawl links, guess paths, try credentials, send attack payloads, or change target data.
- Each scan sends at most six GET requests, including redirects and one retry.
- The tool does not read browser cookie stores or send cookies or credentials.
- Raw cookie values and response bodies are not saved.
- An allowlist entry does not prove ownership or permission. Getting permission is your responsibility.

## Requirements

- Python 3.11 or newer
- Windows, macOS, or Linux

## Setup on Windows PowerShell

From this project folder:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m pip install -e .
Copy-Item config.example.json config.json
```

If PowerShell blocks virtual-environment activation, open a new terminal or run the Python executable inside `.venv\Scripts` directly.

## Run the local lab

Open one terminal and start the test app:

```powershell
python test_app\server.py --host 127.0.0.1 --port 3000
```

In a second terminal, scan a local case:

```powershell
python -m websec_checker http://127.0.0.1:3000/hardened
python -m websec_checker http://127.0.0.1:3000/weak
```

The lab also provides `/invalid-cookie`, `/invalid-hsts`, `/duplicate-headers`, `/duplicate-cookies`, `/redirect-relative`, `/redirect-external`, `/redirect-ftp`, and `/redirect-loop`.

To use the HTTPS lab, provide a local certificate and key to `test_app/server.py` and include `--lab-allow-self-signed` for that authorized lab scan. The TLS inspection itself still verifies the certificate and records that it is untrusted.

## Reports

Each completed scan writes a JSON report and a CSV file under `reports/` by default. JSON includes findings, skipped checks and their reasons, errors, scan metadata, and summary counts. CSV contains one row per finding. Existing report files are never overwritten.

A finding records its check ID, status (`PASS`, `REVIEW`, or `FAIL`), evidence, explanation, severity, and remediation. These statuses describe the observed configuration; they are not a statement that a site is compromised or safe.

## Baselines

Save a scan that received a response:

```powershell
python -m websec_checker http://127.0.0.1:3000/weak --save-baseline reports/weak.json
```

After changing the local lab configuration, compare a new scan:

```powershell
python -m websec_checker http://127.0.0.1:3000/hardened --compare-baseline reports/weak.json
```

Comparison groups are `new`, `resolved`, `unchanged`, and `not_compared`. A skipped check is never counted as resolved.

## Project layout

- `src/websec_checker/`: command line, configuration, URL validation, HTTP and TLS inspection, checks, findings, reports, and baseline comparison.
- `test_app/`: deliberately hardened and weak local responses for manual evaluation.
- `tests/`: automated tests using saved responses or mocked network calls.
- `docs/check_rules.md`: rules and remediation text.
- `docs/verification_and_limitations.md`: evaluation procedure, results table, and limitations.

## Limitations

The tool checks one URL and one response at a time. It does not authenticate, crawl, inspect browser state, inspect response bodies, or prove exploitability. Results may differ across pages, users, proxies, CDNs, and deployments. CSP inside an HTML `<meta>` tag is not checked. TLS inspection observes one handshake only; it does not enumerate every protocol version or cipher a server supports. Human review is required.
