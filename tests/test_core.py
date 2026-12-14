import pytest

import ioc
import scoring


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("8.8.8.8", ("ip", "8.8.8.8")),
        (" 2001:4860:4860::8888 ", ("ip", "2001:4860:4860::8888")),
        ("Example.COM", ("domain", "example.com")),
        ("example[.]com", ("domain", "example.com")),
        ("hxxp://bad[.]example/x.exe", ("url", "http://bad.example/x.exe")),
        ("https://example.com/a?b=1", ("url", "https://example.com/a?b=1")),
        ("44D88612FEA8A8F36DE82E1278ABB02F", ("hash", "44d88612fea8a8f36de82e1278abb02f")),
        ("a" * 64, ("hash", "a" * 64)),
    ],
)
def test_detect(raw, expected):
    assert ioc.detect(raw) == expected


@pytest.mark.parametrize("raw", ["", "   ", "halo dunia", "ftp://example.com", "not_a_domain", "x" * 3000, "1.2.3"])
def test_detect_tolak(raw):
    with pytest.raises(ioc.IOCError):
        ioc.detect(raw)


def test_private_ip():
    assert ioc.is_private_ip("192.168.1.10")
    assert not ioc.is_private_ip("8.8.8.8")


def r(source, score, status="ok"):
    return {"source": source, "name": source, "status": status, "score": score, "detail": "", "link": None}


def test_nilai_berbahaya():
    assert scoring.nilai([r("abuseipdb", 94), r("virustotal", 100), r("otx", 20)]) == (100, "berbahaya")


def test_nilai_otx_saja_tidak_bikin_berbahaya():
    score, verdict = scoring.nilai([r("virustotal", 0), r("otx", 60)])
    assert verdict == "mencurigakan" and score == 30


def test_nilai_aman():
    assert scoring.nilai([r("virustotal", 0), r("otx", 0)]) == (0, "aman")


def test_nilai_semua_gagal():
    assert scoring.nilai([r("virustotal", 0, "error"), r("otx", 0, "skip")]) == (0, "tidak_diketahui")


def test_langkah_ip():
    a = scoring.langkah("ip", "203.0.113.45", "berbahaya")
    assert a["perintah"] == "sudo iptables -A INPUT -s 203.0.113.45 -j DROP"


def test_langkah_aman_tanpa_perintah():
    assert scoring.langkah("domain", "example.com", "aman")["perintah"] is None
