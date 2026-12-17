# Manual verification and limitations

## How to evaluate

1. Start the local test app and record the expected headers/cookies for the selected path.
2. Run the scanner only against the local app.
3. Compare the JSON evidence with the response shown by browser developer tools or `curl -i`.
4. Record each result as correct, false positive, or missed observation. Explain disagreements and whether a rule was adjusted.
5. For baseline behavior, save a baseline for one URL, then scan that same URL and compare. The target and enabled checks must match; `/weak` and `/hardened` cannot be compared because they are different URLs.

The counts below are actual CLI output. The manual accuracy review is tracked separately and remains pending where noted.

| Local case | CLI results (PASS / REVIEW / FAIL) | Requests | Manual accuracy review | Notes |
|---|---:|---:|---|---|
| `/hardened` over HTTP | 7 / 1 / 0 | 1 | Pending response-by-response comparison | Final URL stayed `/hardened`; 7 skipped checks. |
| `/weak` over HTTP | 1 / 4 / 3 | 1 | Pending response-by-response comparison | 7 skipped checks. |
| `/invalid-cookie` | 1 / 2 / 3 | 1 | Pending response-by-response comparison | 10 skipped checks. |
| `/invalid-hsts` over HTTP | 2 / 1 / 3 | 1 | HSTS rule not exercised | HSTS is skipped over HTTP; malformed HSTS parsing is covered by offline tests. |
| `/duplicate-headers` | 2 / 4 / 0 | 1 | Pending response-by-response comparison | 7 skipped checks. |
| `/duplicate-cookies` | 7 / 4 / 3 | 1 | Duplicate occurrences now have separate findings and IDs | Re-run after correction; report shows separate header-1/header-2 findings and does not expose cookie values. |
| `/redirect-relative` | 7 / 1 / 0 | 2 | Redirect behavior observed; finding details pending review | Final URL was `/hardened`; 7 skipped checks. |
| `/redirect-external` | 1 / 3 / 3 | 1 | Redirect was not followed; finding details pending review | Final URL remained `/redirect-external`; 7 skipped checks. |
| `/redirect-ftp` | 1 / 3 / 3 | 1 | Invalid redirect was not followed; finding details pending review | Final URL remained `/redirect-ftp`; 7 skipped checks. |
| `/redirect-loop` | 1 / 3 / 3 | 6 | Six-GET limit observed; finding details pending review | Final URL remained `/redirect-loop`; 7 skipped checks. |
| `/weak` saved and compared to same URL | 1 / 4 / 3 | 1 per scan | Baseline behavior observed | 0 new, 0 resolved, 7 unchanged, 0 not compared. |
| Pytest suite | 24 passed | Offline tests | Passed | Run with `python -m pytest -q`. |
| Self-signed HTTPS | Not run | — | Pending | OpenSSL is not installed on the test machine; this optional lab setup was deferred. |

## Limitations

- Only one URL and its final response are checked; other pages and authenticated areas may differ.
- A missing header or cookie attribute is a configuration observation, not proof of an exploitable vulnerability. A present header is not proof the whole policy is effective.
- The response body is not saved, so a CSP supplied only in an HTML `<meta>` tag is not seen.
- Cookie values are not stored or reported. Cookies set only after login or on other pages are not checked.
- TLS is observed on one handshake. The tool does not enumerate all protocol versions or ciphers accepted by the server.
- The HTTP client and the separate TLS inspector can use different certificate trust stores; this can create different outcomes.
- DNS is checked before requests, but the HTTP library resolves the hostname again when connecting. A DNS answer could theoretically change between those moments.
- An allowlist records the user's choice; it does not prove permission or ownership.
- The scanner does not crawl, authenticate, exploit, or change target data.

## Actual results

CLI runs were performed on 2026-12-16 using Windows PowerShell 5.1 and Python 3.11 against `127.0.0.1:3000`. The counts above are copied from the CLI output. Reviewing the JSON against `test_app/server.py` found that duplicate cookies with the same name and Path were merged; `cookies.py` now creates separate findings with distinct IDs, and the regression test passed as part of the 25-test suite. The rerun confirms separate `header-1` and `header-2` subjects, and the cookie values do not appear in evidence. Detailed comparison of every other finding against the server's raw response remains pending; do not describe counts alone as proof that every rule is correct.
