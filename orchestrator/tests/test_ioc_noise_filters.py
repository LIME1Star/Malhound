"""0.6.0 IOC noise filters: narrow, logged, and never hiding real hits."""
from malhound.iocs import extract_iocs, filter_known_noise
from malhound.strings import ExtractedString


def S(v, off):
    return ExtractedString(v, off, "ascii", "none")


def run(strings, cert=None):
    filtered = []
    found = extract_iocs([s.value for s in strings])
    filter_known_noise(found, strings, cert, filtered)
    return found, filtered


def test_ssh_algorithm_names_are_not_emails():
    found, flt = run([S("aes256-gcm@openssh.com", 0), S("ops@evil.example.org", 40)])
    assert "aes256-gcm@openssh.com" not in found.get("emails", [])
    assert any(f["value"] == "aes256-gcm@openssh.com" for f in flt)
    assert "openssh.com" not in found.get("domains", [])


def test_real_email_on_other_domain_kept():
    found, _ = run([S("admin@c2-panel.ru", 0)])
    assert found["emails"] == ["admin@c2-panel.ru"]


def test_version_resource_quad_dropped_but_standalone_ip_kept():
    found, flt = run([S("FileVersion", 0), S("1.1.0.14", 20),
                      S("8.8.4.4", 100)])
    assert found["ipv4"] == ["8.8.4.4"]
    assert any(f["value"] == "1.1.0.14" for f in flt)


def test_same_quad_in_version_and_standalone_stays():
    found, _ = run([S("FileVersion", 0), S("5.6.7.8", 20), S("5.6.7.8", 90)])
    assert found["ipv4"] == ["5.6.7.8"]


def test_manifest_namespace_and_version_attr_dropped():
    found, _ = run([S('<assembly xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings" '
                      'version="6.0.0.0">', 0)])
    assert found.get("urls", []) == []
    assert found.get("ipv4", []) == []


def test_certificate_only_urls_dropped_outside_kept():
    strs = [S("http://ocsp.sectigo.com", 1000), S("http://real-c2.top/gate", 10)]
    found, flt = run(strs, cert=(900, 2000))
    assert found["urls"] == ["http://real-c2.top/gate"]
    assert any("certificate" in f["reason"] for f in flt)


def test_cert_value_also_seen_outside_is_kept():
    strs = [S("http://dual.example.top/x", 1000), S("http://dual.example.top/x", 10)]
    found, _ = run(strs, cert=(900, 2000))
    assert found["urls"] == ["http://dual.example.top/x"]
