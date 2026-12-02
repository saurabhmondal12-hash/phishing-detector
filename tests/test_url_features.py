from modules.url_model.features import extract_features, registered_domain


def test_ip_host_detected():
    assert extract_features("http://192.168.1.5/login")["has_ip_host"] == 1
    assert extract_features("https://example.com")["has_ip_host"] == 0


def test_https_flag():
    assert extract_features("https://example.com")["uses_https"] == 1
    assert extract_features("http://example.com")["uses_https"] == 0


def test_at_symbol_trick():
    assert extract_features("http://paypal.com@evil.xyz/")["at_before_host"] == 1


def test_brand_outside_real_domain():
    assert extract_features("http://paypal.secure-login.xyz/")["brand_in_subdomain_or_path"] == 1
    assert extract_features("https://www.paypal.com/signin")["brand_in_subdomain_or_path"] == 0


def test_subdomain_count():
    assert extract_features("http://a.b.c.example.com/")["num_subdomains"] == 3


def test_url_without_scheme():
    assert extract_features("example.com/login")["suspicious_word_count"] >= 1


def test_registered_domain():
    assert registered_domain("https://login.paypal.com/x") == "paypal.com"
