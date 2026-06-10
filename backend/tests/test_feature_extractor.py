from app.core.feature_extractor import FEATURE_NAMES, extract_features, numeric_vector
from app.core.normalizer import normalize


def _feat(text):
    return extract_features(normalize(text)).numeric


def test_fixed_feature_length():
    vec = numeric_vector(_feat("anything"))
    assert len(vec) == len(FEATURE_NAMES)


def test_empty_input_no_error():
    vec = numeric_vector(_feat(""))
    assert len(vec) == len(FEATURE_NAMES)


def test_long_input_no_error():
    vec = numeric_vector(_feat("A" * 5000))
    assert len(vec) == len(FEATURE_NAMES)


def test_attack_has_higher_risk_than_normal():
    atk = _feat("' OR 1=1-- UNION SELECT password FROM users")
    nor = _feat("best laptop bag 2024")
    assert atk["sql_token_hits"] > nor["sql_token_hits"]
    assert atk["total_token_hits"] > 0
    assert nor["total_token_hits"] == 0


def test_obfuscation_features_detected():
    f = _feat("%253Cscript%253E")
    assert f["decode_rounds"] >= 1
