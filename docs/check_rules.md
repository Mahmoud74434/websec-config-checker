# Check rules

These rules mirror SRS v1.2 Section 3.4. `PASS`, `REVIEW`, and `FAIL` describe the observed setting, not whether the application is exploitable.

| ID | PASS | REVIEW | FAIL | Default severity |
|---|---|---|---|---|
| GEN-01 | HTTP status is 2xx | 3xx, 4xx, or 5xx | — | Info |
| GEN-02 | — | A redirect was not followed; record reason and host | — | Info |
| GEN-03 | — | Required HSTS or Set-Cookie value could not be parsed | — | Info |
| CK-00 | No cookies were set in the last response | — | — | Info |
| HDR-01 | HTTPS response has HSTS max-age >= 180 days | HSTS max-age is shorter; repeated HSTS | HSTS absent | Medium |
| HDR-02 | CSP exists without unsafe-inline/eval in script-src/default-src | Risky keyword, report-only only, or duplicate CSP | CSP absent | Medium |
| HDR-03 | X-Content-Type-Options is nosniff | Repeated header | Missing or another value | Low |
| HDR-04 | CSP frame-ancestors, or X-Frame-Options DENY/SAMEORIGIN | Repeated or other X-Frame-Options value | Neither protection present | Medium |
| CK-01 | Cookie has Secure | Missing Secure over HTTP | Missing Secure over HTTPS | Medium |
| CK-02 | Cookie has HttpOnly | Missing HttpOnly | — | Medium |
| CK-03 | SameSite Strict or Lax | Absent, invalid, or None with Secure | None without Secure | Low |
| TLS-01 | Final URL uses HTTPS | Final URL uses HTTP | — | Medium |
| TLS-03 | Certificate verifies and covers host | Verification failed with lab option | Verification failed without lab option | High |

## HTTP behavior

The final URL after allowed redirects determines HTTP-versus-HTTPS handling. Over HTTP, HDR-01 and TLS-03 are skipped as not applicable; TLS-01 is REVIEW. A missing cookie Secure attribute is REVIEW over HTTP and FAIL over HTTPS.

## Optional checks

HDR-05 through HDR-07, TLS-02, and TLS-04 are optional. They remain disabled unless implemented and explicitly enabled. The core tool does not enumerate TLS ciphers or attempt attacks.
