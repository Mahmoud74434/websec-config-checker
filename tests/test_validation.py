import json

import pytest

from websec_checker.config import ConfigError, load_config
from websec_checker.http_client import _ScanState, _next_redirect, fetch
from websec_checker.validation import TargetError, validate_target_url


def config(tmp_path, allowlist=None):
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"allowlist": allowlist or []}), encoding="utf-8")
    return load_config(path)


def test_target_normalization_and_loopback(tmp_path):
    target = validate_target_url("HTTP://LOCALHOST:80#part", config(tmp_path))
    assert target.normalized_url == "http://localhost/"
    assert target.is_localhost_name
    assert target.port == 80


def test_nonstandard_ip_is_refused(tmp_path):
    for host in ("127.1", "2130706433", "0x7f.0.0.1", "0177.0.0.1"):
        with pytest.raises(TargetError):
            validate_target_url(f"http://{host}/", config(tmp_path))


def test_credentials_and_wrong_scheme_are_refused(tmp_path):
    cfg = config(tmp_path)
    for url in ("ftp://localhost/file", "http://user:pass@localhost/"):
        with pytest.raises(TargetError):
            validate_target_url(url, cfg)


def test_exact_allowlist_and_wildcard_rejection(tmp_path):
    cfg = config(tmp_path, ["Lab-Server.Local."])
    assert validate_target_url("https://lab-server.local", cfg).host == "lab-server.local"
    with pytest.raises(TargetError):
        validate_target_url("https://other.lab-server.local", cfg)
    bad = tmp_path / "wildcard.json"
    bad.write_text('{"allowlist":["*.example.com"]}', encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(bad)


def test_redirect_to_external_host_is_not_followed(tmp_path):
    cfg = config(tmp_path)
    current = validate_target_url("http://127.0.0.1:3000/", cfg)
    response = {"status_code": 302, "headers": {"location": ["https://example.com/"]}}
    next_target, refused = _next_redirect(response, current, cfg, _ScanState(requests_sent=1))
    assert next_target is None
    assert refused.reason == "not_authorized"


def test_redirect_loop_stops_at_six_get_requests(monkeypatch, tmp_path):
    from websec_checker import http_client

    cfg = config(tmp_path)
    target = validate_target_url("http://127.0.0.1:3000/loop", cfg)
    calls = []

    def fake_resolve(host, port):
        return ["127.0.0.1"]

    def fake_get(url, timeout, verify):
        calls.append(url)
        return {"status_code": 302, "reason": "Found",
                "headers": {"location": ["/loop"]}}

    monkeypatch.setattr(http_client, "_resolve", fake_resolve)
    monkeypatch.setattr(http_client, "_send_get", fake_get)
    result = fetch(target, cfg)
    assert result.ok
    assert result.response.requests_sent == 6
    assert result.response.redirect_not_followed.reason == "limit_reached"
    assert len(calls) == 6


def test_localhost_nonloopback_resolution_sends_no_request(monkeypatch, tmp_path):
    from websec_checker import http_client

    cfg = config(tmp_path)
    target = validate_target_url("http://localhost:3000/", cfg)
    sent = []
    monkeypatch.setattr(http_client, "_resolve", lambda host, port: ["203.0.113.8"])
    monkeypatch.setattr(http_client, "_send_get", lambda *args, **kwargs: sent.append(True))
    result = fetch(target, cfg)
    assert not result.ok
    assert result.error.error_id == "ERR-13"
    assert not sent
