from malhound.iocs import exclude_filenames, extract_iocs, merge_iocs

WANNACRY_BTC = "115p7UMMngoj1pMvkpHijcRdfJNXj6LrLn"


def test_btc_url_onion_ip_found():
    strings = [
        f"send bitcoin to {WANNACRY_BTC} now",
        "contact http://gx7ekbenv2riucmf.onion/pay for key",
        "C2 at 185.220.101.4:9001",
        "mail attacker@evil-domain.top please",
    ]
    out = extract_iocs(strings)
    assert out["btc_wallets"] == [WANNACRY_BTC]
    assert out["onions"] == ["gx7ekbenv2riucmf.onion"]
    assert out["urls"] == ["http://gx7ekbenv2riucmf.onion/pay"]
    assert out["ipv4"] == ["185.220.101.4"]
    assert out["emails"] == ["attacker@evil-domain.top"]
    assert "evil-domain.top" in out["domains"]


def test_dll_and_exe_names_are_not_domains():
    out = extract_iocs(["kernel32.dll", "msvcrt.exe", "WS2_32.dll",
                        "advapi32.dll"])
    assert "domains" not in out


def test_invalid_ip_octets_dropped():
    out = extract_iocs(["999.1.2.3 and 10.0.0.1 and 0.0.0.0"])
    assert out.get("ipv4") == ["10.0.0.1"]


def test_base58_excludes_ambiguous_chars():
    # contains 'O' (not base58) -> no hit
    out = extract_iocs(["1O5p7UMMngoj1pMvkpHijcRdfJNXj6LrLn"])
    assert "btc_wallets" not in out


def test_filenames_and_paths():
    out = extract_iocs([
        r"drops C:\Windows\tasksche.exe then runs it",
        r"copies to %APPDATA%\Local\s.vbe",
        "writes @WanaDecryptor@.exe and b.wnry",
    ])
    assert r"C:\Windows\tasksche.exe" in out["paths"]
    assert "tasksche.exe" in out["filenames"]
    assert "b.wnry" in out["filenames"]


def test_merge_keeps_sources():
    per_file = {
        "a/c.wnry": {"btc_wallets": [WANNACRY_BTC], "onions": ["x" * 16 + ".onion"]},
        "b/u.wnry": {"btc_wallets": [WANNACRY_BTC]},
    }
    merged = merge_iocs(per_file)
    btc = merged["btc_wallets"][0]
    assert btc["value"] == WANNACRY_BTC
    assert btc["sources"] == ["a/c.wnry", "b/u.wnry"]
    assert merged["onions"][0]["sources"] == ["a/c.wnry"]


def test_example_domains_dropped():
    out = extract_iocs(["see example.com for details"])
    assert "domains" not in out


def test_exclude_filenames_drops_import_names_case_insensitive():
    iocs = extract_iocs(["kernel32.dll", "drops update-agent.exe",
                         "KERNEL32.dll again"])
    kept = exclude_filenames(iocs, {"KERNEL32.dll"})
    assert "kernel32.dll" not in kept["filenames"]
    assert "KERNEL32.dll" not in kept["filenames"]
    assert "update-agent.exe" in kept["filenames"]


def test_ioc_scan_linear_on_adversarial_input():
    """X-6 / MH1-STA-001: the email/domain patterns used to be quadratic.
    Doubling a hostile near-miss string may at most ~2.5x the time."""
    import time
    from malhound.iocs import extract_iocs

    shapes = [
        lambda n: "x" * n + "@" + "a." * (n // 2),     # email near-miss
        lambda n: "ab." * (n // 3) + "a!",             # domain near-miss
        lambda n: ".".join(["a" * 60] * (n // 61)),    # long labels
    ]
    for gen in shapes:
        times = []
        for n in (100_000, 200_000, 400_000):
            s = gen(n)
            t0 = time.perf_counter()
            extract_iocs([s])
            times.append(time.perf_counter() - t0)
        for small, big in zip(times, times[1:]):
            if small < 0.01:  # too fast to ratio meaningfully
                continue
            assert big <= small * 2.5, f"not linear: {times}"


def test_ioc_scan_caps_are_recorded_not_silent():
    from malhound.iocs import MAX_STRING_CHARS, extract_iocs
    filtered = []
    over = "a@b.com " + "z" * (MAX_STRING_CHARS + 100)
    out = extract_iocs([over], filtered)
    assert any("per-string IOC scan cap" in f["reason"] for f in filtered)
    # the in-cap prefix is still scanned
    assert out.get("emails") or any("emails" in k for k in out)
