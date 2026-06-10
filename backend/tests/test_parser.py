from app.core.parser import parse_request


def test_parse_url_query():
    p = parse_request("url", "https://example.local/search?q=demo&page=2")
    fields = {f.field: f.value for f in p.detect_fields}
    assert fields["query.q"] == "demo"
    assert fields["query.page"] == "2"


def test_parse_json_body():
    p = parse_request("body", '{"username":"alice","note":"hi"}')
    fields = {f.field: f.value for f in p.detect_fields}
    assert fields["body.username"] == "alice"
    assert fields["body.note"] == "hi"


def test_parse_form_body():
    p = parse_request("body", "user=admin&pass=123")
    fields = {f.field: f.value for f in p.detect_fields}
    assert fields["body.user"] == "admin"


def test_parse_headers():
    p = parse_request("headers", "User-Agent: curl/8.0\nAccept: */*")
    fields = {f.field: f.value for f in p.detect_fields}
    assert fields["header.user-agent"] == "curl/8.0"


def test_parse_invalid_degrades_to_raw():
    # 非法 JSON 不应抛错，降级为 raw
    p = parse_request("body", "{not valid json")
    assert len(p.detect_fields) >= 1
