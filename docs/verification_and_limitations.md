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
| `/hardened` over HTTP | 7 / 1 / 0 | 1 | Findings match local handler | Final URL stayed `/hardened`; HSTS and TLS-03 skipped because final scheme was HTTP. |
| `/weak` over HTTP | 1 / 4 / 3 | 1 | Findings match local handler | Missing headers and cookie attributes were reported. |
| `/invalid-cookie` | 1 / 2 / 3 | 1 | Findings match local handler | GEN-03 recorded the malformed cookie and its checks were skipped. |
| `/invalid-hsts` over HTTP | 2 / 1 / 3 | 1 | HSTS rule not exercised | HSTS is skipped over HTTP; malformed HSTS parsing is covered by offline tests. |
| `/duplicate-headers` | 2 / 4 / 0 | 1 | Findings match local handler | Repeated security headers were marked REVIEW. |
| `/duplicate-cookies` | 7 / 4 / 3 | 1 | Duplicate occurrences have separate findings and IDs | Report shows header-1/header-2 separately and hides values. |
| `/redirect-relative` | 7 / 1 / 0 | 2 | Findings match final local handler | Final URL was `/hardened`. |
| `/redirect-external` | 1 / 3 / 3 | 1 | Unauthorized redirect was blocked | Final URL stayed `/redirect-external`; GEN-02 recorded the reason. |
| `/redirect-ftp` | 1 / 3 / 3 | 1 | Invalid redirect was blocked | Final URL stayed `/redirect-ftp`; GEN-02 recorded `invalid_location`. |
| `/redirect-loop` | 1 / 3 / 3 | 6 | Redirect limit enforced | Final URL stayed `/redirect-loop`; GEN-02 recorded `limit_reached`. |
| `/weak` saved and compared to same URL | 1 / 4 / 3 | 1 per scan | Baseline comparison behaved as expected | 0 new, 0 resolved, 7 unchanged, 0 not compared. |
| Pytest suite | 25 passed | Offline tests | Passed | Re-run after the duplicate-cookie fix. |
| `/hardened` over self-signed HTTPS, lab option on | 9 / 1 / 0 | 1 | Manually checked against the local route | TLS-01 PASS; TLS-03 REVIEW (`self_signed`); lab option recorded. Header and cookie findings matched the configured route. |
| `/hardened` over self-signed HTTPS, lab option off | 0 / 0 / 1 | 1 | TLS verification behavior confirmed | ERR-07; TLS-03 FAIL (`self_signed`); no usable response; 17 checks skipped. |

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

CLI runs were performed on 2026-12-16 and 2026-12-18 using Windows PowerShell 5.1 and Python 3.11 against loopback test servers. The counts above are copied from the CLI output. Findings were compared with the deterministic route definitions in `test_app/server.py`. Reviewing the JSON found that duplicate cookies with the same name and Path were initially merged; `cookies.py` now creates separate findings with distinct IDs, and the regression test passed as part of the 25-test suite. The rerun confirms separate `header-1` and `header-2` subjects, and the cookie values do not appear in evidence. The self-signed HTTPS reports were checked: with the lab option, the hardened route's headers and cookie attributes matched the source, TLS-01 passed, and TLS-03 recorded `self_signed` as REVIEW; without the option, the scan recorded ERR-07 and TLS-03 FAIL with one attempted GET and no usable response. The invalid-HSTS route over HTTP does not exercise HSTS because that check is skipped over HTTP; its parser behavior is covered by offline tests. This comparison uses local fixture definitions and generated JSON reports, not packet capture.
