import time

import pytest

from app.core.detector import Detector
from app.core.pipeline import detect


@pytest.fixture(scope="module")
def det():
    d = Detector()
    if not d.load():
        pytest.skip("模型未训练，跳过延迟测试。")
    return d


def test_single_request_under_10ms(det):
    payloads = [
        "' OR 1=1-- UNION SELECT password FROM users",
        "<script>alert(document.cookie)</script>",
        "best laptop bag 2024",
        "%253Cscript%253Ealert(1)%253C/script%253E",
        "../../../../etc/passwd",
    ]
    # 预热
    for p in payloads:
        detect("raw", p, enable_explanation=False, det=det)

    latencies = []
    for _ in range(200):
        for p in payloads:
            t0 = time.perf_counter()
            detect("raw", p, enable_explanation=False, det=det)
            latencies.append((time.perf_counter() - t0) * 1000.0)

    avg = sum(latencies) / len(latencies)
    latencies.sort()
    p95 = latencies[int(len(latencies) * 0.95)]
    assert avg <= 10.0, f"平均耗时 {avg:.3f}ms 超过 10ms"
    assert p95 <= 10.0, f"P95 耗时 {p95:.3f}ms 超过 10ms"
