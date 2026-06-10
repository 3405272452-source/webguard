"""请求解析模块。

将不同形态的 HTTP 输入（url / body / headers / raw）解析为统一的待检测字段列表。
解析失败时降级为 raw 字段，绝不抛出异常中断检测流程。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Dict, List
from urllib.parse import parse_qs, urlsplit


@dataclass
class DetectField:
    """单个待检测字段。"""

    field: str          # 字段定位，如 query.q / body.username / header.user-agent
    value: str          # 字段原始值


@dataclass
class ParsedRequest:
    """解析后的统一请求结构。"""

    input_type: str
    path: str = ""
    query_params: Dict[str, str] = field(default_factory=dict)
    body_params: Dict[str, str] = field(default_factory=dict)
    headers: Dict[str, str] = field(default_factory=dict)
    detect_fields: List[DetectField] = field(default_factory=list)


def _flatten_qs(qs: Dict[str, List[str]]) -> Dict[str, str]:
    """parse_qs 返回 list，这里取首值并拼接多值。"""
    out: Dict[str, str] = {}
    for key, values in qs.items():
        out[key] = " ".join(values)
    return out


def parse_url(content: str) -> ParsedRequest:
    parts = urlsplit(content)
    # 没有 scheme/host 时 urlsplit 也能解析 path?query
    query = _flatten_qs(parse_qs(parts.query, keep_blank_values=True))
    parsed = ParsedRequest(input_type="url", path=parts.path, query_params=query)
    if not query and "=" in content and "?" not in content:
        # 形如 "q=value&x=1" 的裸 query
        query = _flatten_qs(parse_qs(content, keep_blank_values=True))
        parsed.query_params = query
    for key, value in parsed.query_params.items():
        parsed.detect_fields.append(DetectField(field=f"query.{key}", value=value))
    if not parsed.detect_fields:
        # 没有 query 时把 path 也作为检测对象
        parsed.detect_fields.append(DetectField(field="url.path", value=parts.path or content))
    return parsed


def parse_body(content: str) -> ParsedRequest:
    parsed = ParsedRequest(input_type="body")
    text = content.strip()
    # 优先尝试 JSON
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            for key, value in obj.items():
                sval = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
                parsed.body_params[key] = sval
                parsed.detect_fields.append(DetectField(field=f"body.{key}", value=sval))
            return parsed
        if isinstance(obj, list):
            parsed.detect_fields.append(DetectField(field="body.array", value=text))
            return parsed
    except (json.JSONDecodeError, ValueError):
        pass
    # 退化为表单解析
    if "=" in text:
        form = _flatten_qs(parse_qs(text, keep_blank_values=True))
        if form:
            for key, value in form.items():
                parsed.body_params[key] = value
                parsed.detect_fields.append(DetectField(field=f"body.{key}", value=value))
            return parsed
    # 兜底：整体作为 raw body
    parsed.detect_fields.append(DetectField(field="body.raw", value=content))
    return parsed


def parse_headers(content: str) -> ParsedRequest:
    parsed = ParsedRequest(input_type="headers")
    for line in content.splitlines():
        line = line.strip()
        if not line or ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        value = value.strip()
        parsed.headers[key] = value
        parsed.detect_fields.append(DetectField(field=f"header.{key}", value=value))
    if not parsed.detect_fields:
        parsed.detect_fields.append(DetectField(field="header.raw", value=content))
    return parsed


def parse_raw(content: str) -> ParsedRequest:
    parsed = ParsedRequest(input_type="raw")
    parsed.detect_fields.append(DetectField(field="raw", value=content))
    return parsed


def parse_request(input_type: str, content: str) -> ParsedRequest:
    """统一入口。input_type 不识别时降级为 raw。"""
    content = content or ""
    input_type = (input_type or "raw").lower()
    try:
        if input_type == "url":
            return parse_url(content)
        if input_type == "body":
            return parse_body(content)
        if input_type == "headers":
            return parse_headers(content)
        return parse_raw(content)
    except Exception:
        # 任意解析异常都降级，保证检测流程不中断
        return parse_raw(content)
