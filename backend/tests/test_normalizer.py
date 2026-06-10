from app.core.normalizer import normalize


def test_normal_url_not_broken():
    r = normalize("laptop bag")
    assert "laptop bag" == r.normalized


def test_single_url_decode():
    r = normalize("%3Cscript%3E")
    assert "<script>" in r.matched
    assert r.decode_rounds >= 1


def test_double_url_decode():
    r = normalize("%253Cscript%253E")
    assert "<script>" in r.matched
    assert r.decode_rounds >= 2


def test_html_entity_decode():
    r = normalize("&#60;script&#62;")
    assert "<script>" in r.matched


def test_unicode_escape_decode():
    r = normalize("\\u003cscript\\u003e")
    assert "<script>" in r.matched


def test_sql_comment_collapse():
    r = normalize("UNI/**/ON SEL/**/ECT")
    assert "union" in r.matched
    assert "select" in r.matched


def test_zero_width_noise_stripped():
    r = normalize("al\u200bert(1)")
    assert "alert(1)" in r.matched
