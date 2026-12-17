"""Small local HTTP app for safe scanner evaluation.

Run only on loopback, for example:
    python test_app/server.py --host 127.0.0.1 --port 3000

For HTTPS, provide a local certificate and key:
    python test_app/server.py --https-cert test_app/cert.pem --https-key test_app/key.pem

This app is deliberately configured with hardened, weak, malformed,
and redirect cases. It accepts GET only and changes no data.
"""

import argparse
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import ssl
from urllib.parse import urlsplit


class TestHandler(BaseHTTPRequestHandler):
    """Serve deterministic response headers for the scanner lab."""

    server_version = "LocalSecurityLab/1.0"
    sys_version = ""

    def do_GET(self):
        path = urlsplit(self.path).path
        routes = {
            "/": self.hardened,
            "/hardened": self.hardened,
            "/weak": self.weak,
            "/invalid-cookie": self.invalid_cookie,
            "/invalid-hsts": self.invalid_hsts,
            "/duplicate-headers": self.duplicate_headers,
            "/duplicate-cookies": self.duplicate_cookies,
            "/redirect-relative": self.redirect_relative,
            "/redirect-external": self.redirect_external,
            "/redirect-ftp": self.redirect_ftp,
            "/redirect-loop": self.redirect_loop,
        }
        routes.get(path, self.not_found)()

    def do_POST(self):
        self.send_error(405, "This lab accepts GET only")

    do_PUT = do_POST
    do_PATCH = do_POST
    do_DELETE = do_POST

    def _send(self, status=200, headers=(), body=b"Local security test page\n"):
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def hardened(self):
        headers = [
            ("Strict-Transport-Security", "max-age=31536000"),
            ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'self'"),
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "SAMEORIGIN"),
            ("Set-Cookie", "session=sample; Path=/; Secure; HttpOnly; SameSite=Lax"),
        ]
        self._send(headers=headers)

    def weak(self):
        self._send(headers=[("Set-Cookie", "session=sample; Path=/")])

    def invalid_cookie(self):
        self._send(headers=[("Set-Cookie", "novalue")])

    def invalid_hsts(self):
        self._send(headers=[("Strict-Transport-Security", "max-age=abc")])

    def duplicate_headers(self):
        self._send(headers=[
            ("X-Content-Type-Options", "nosniff"),
            ("X-Content-Type-Options", "nosniff"),
            ("Content-Security-Policy", "default-src 'self'"),
            ("Content-Security-Policy", "default-src 'none'"),
        ])

    def duplicate_cookies(self):
        self._send(headers=[
            ("Set-Cookie", "session=first; Path=/; HttpOnly; SameSite=Lax"),
            ("Set-Cookie", "session=second; Path=/; Secure; HttpOnly; SameSite=Strict"),
            ("Set-Cookie", "session=other-path; Path=/admin; HttpOnly"),
        ])

    def redirect_relative(self):
        self._send(302, [("Location", "/hardened")], b"Redirecting to local hardened case\n")

    def redirect_external(self):
        self._send(302, [("Location", "https://example.com/")], b"External redirect test\n")

    def redirect_ftp(self):
        self._send(302, [("Location", "ftp://example.com/file")], b"Invalid scheme test\n")

    def redirect_loop(self):
        self._send(302, [("Location", "/redirect-loop")], b"Redirect loop test\n")

    def not_found(self):
        self._send(404, body=b"Unknown local test path\n")

    def log_message(self, fmt, *args):
        print("[lab] " + (fmt % args))


def main():
    parser = argparse.ArgumentParser(description="Local-only web security test app")
    parser.add_argument("--host", default="127.0.0.1", help="bind address; use loopback only")
    parser.add_argument("--port", type=int, default=3000)
    parser.add_argument("--https-cert", help="optional PEM certificate for HTTPS")
    parser.add_argument("--https-key", help="optional PEM private key for HTTPS")
    args = parser.parse_args()

    if args.host not in {"127.0.0.1", "::1", "localhost"}:
        parser.error("This test app may only bind to a loopback address.")
    if bool(args.https_cert) != bool(args.https_key):
        parser.error("Provide both --https-cert and --https-key for HTTPS.")

    server = HTTPServer((args.host, args.port), TestHandler)
    scheme = "http"
    if args.https_cert:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(args.https_cert, args.https_key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        scheme = "https"

    print(f"Local test app listening at {scheme}://{args.host}:{args.port}")
    print("Paths: /hardened, /weak, /invalid-cookie, /invalid-hsts, ")
    print("       /duplicate-headers, /duplicate-cookies, /redirect-relative,")
    print("       /redirect-external, /redirect-ftp, /redirect-loop")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping local test app.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()