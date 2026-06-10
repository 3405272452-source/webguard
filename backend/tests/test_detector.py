import pytest

from app.core.detector import Detector
from app.core.pipeline import detect


@pytest.fixture(scope="module")
def det():
    d = Detector()
    if not d.load():
        pytest.skip("模型未训练，跳过检测测试。请先运行训练脚本。")
    return d


def test_detects_plain_sqli(det):
    r = detect("raw", "' OR 1=1-- UNION SELECT * FROM users", det=det)
    assert r["is_attack"] is True
    assert r["attack_type"] == "sql_injection"


def test_detects_obfuscated_xss(det):
    # 双重 URL 编码 + 实体化的 XSS
    r = detect("raw", "%253Cscript%253Ealert(1)%253C/script%253E", det=det)
    assert r["is_attack"] is True


def test_normal_not_flagged(det):
    r = detect("url", "/search?q=best laptop&page=2", det=det)
    assert r["is_attack"] is False


def test_response_schema(det):
    r = detect("raw", "test", det=det)
    for key in ("is_attack", "risk_level", "attack_type", "confidence",
                "latency_ms", "scores", "key_features", "normalization"):
        assert key in r
