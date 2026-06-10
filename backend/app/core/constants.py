"""攻击语义 token 词典与正则。

这些 token 既用于手工特征（命中计数），也用于规则评分与攻击类型归因。
按攻击家族组织，便于做多类型归因和可解释输出。

所有匹配都在“归一化后”的小写文本上进行，因此无需考虑大小写/编码混淆。
"""

from __future__ import annotations

import re
from typing import Dict, List, Pattern

# 各攻击家族的关键 token / 正则片段（均为小写）
SQL_TOKENS: List[str] = [
    "union", "select", "insert", "update", "delete", "drop", "from", "where",
    "or 1=1", "or 1 =", "'or'", "' or ", "\" or ", "and 1=1", "sleep(",
    "benchmark(", "waitfor delay", "information_schema", "load_file",
    "into outfile", "xp_cmdshell", "--", "#", "/*", "*/", "concat(",
    "char(", "0x", "having", "group by", "order by", "exec(", "extractvalue",
    "updatexml", ";--", "hex(", "ascii(", "substring(",
]

XSS_TOKENS: List[str] = [
    "<script", "</script", "javascript:", "onerror", "onload", "onmouseover",
    "onclick", "onfocus", "onsubmit", "<img", "<svg", "<iframe", "<body",
    "alert(", "prompt(", "confirm(", "document.cookie", "document.location",
    "window.location", "eval(", "fromcharcode", "<a ", "href=", "src=",
    "data:text/html", "expression(", "vbscript:", "<input", "ontoggle",
    "<details", "<marquee",
]

COMMAND_TOKENS: List[str] = [
    ";ls", "; ls", "|ls", "| ls", "&&", "||", "cat /etc", "/etc/passwd",
    "/bin/sh", "/bin/bash", "$(", "`", "ping -c", "nc -", "wget ", "curl ",
    "whoami", "id;", ";id", "uname", "powershell", "cmd.exe", "rm -rf",
    "chmod ", "ifconfig", "ipconfig", "net user", "type c:", "&ping",
]

PATH_TOKENS: List[str] = [
    "../", "..\\", "..%2f", "..%5c", "%2e%2e", "/etc/passwd", "/etc/shadow",
    "boot.ini", "win.ini", "/proc/self", "....//", "..;/", "/windows/system32",
    "file://", "/var/log",
]

TEMPLATE_TOKENS: List[str] = [
    "{{", "}}", "{%", "%}", "${", "#{", "<%=", "<%", "%>", "7*7", "7*'7'",
    "config.items", "self.__class__", "__globals__", "__import__",
    "freemarker", "t(java", "runtime.getruntime", "request.application",
]

# 危险函数族（跨家族，命中即高风险）
DANGEROUS_FUNCTIONS: List[str] = [
    "eval(", "exec(", "system(", "passthru(", "shell_exec(", "popen(",
    "proc_open(", "assert(", "base64_decode(", "create_function(",
    "settimeout(", "setinterval(", "function(", "import(", "require(",
    "subprocess", "os.system", "pickle.loads", "__import__(",
]

# 家族 -> token 列表 映射，用于攻击类型归因
TOKEN_FAMILIES: Dict[str, List[str]] = {
    "sql_injection": SQL_TOKENS,
    "xss": XSS_TOKENS,
    "command_injection": COMMAND_TOKENS,
    "path_traversal": PATH_TOKENS,
    "template_injection": TEMPLATE_TOKENS,
}

# 预编译的可疑结构正则（在归一化文本上匹配）
RE_URL_ENCODED: Pattern[str] = re.compile(r"%[0-9a-fA-F]{2}")
RE_DOUBLE_URL_ENCODED: Pattern[str] = re.compile(r"%25[0-9a-fA-F]{2}")
RE_HTML_ENTITY: Pattern[str] = re.compile(r"&#?[a-zA-Z0-9]{1,8};")
RE_UNICODE_ESCAPE: Pattern[str] = re.compile(r"(\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2})")
RE_SQL_COMMENT: Pattern[str] = re.compile(r"(/\*.*?\*/|--|#)")
RE_HEX_LITERAL: Pattern[str] = re.compile(r"0x[0-9a-fA-F]+")
RE_SPECIAL_RUN: Pattern[str] = re.compile(r"[^0-9a-zA-Z\s]{2,}")

# 特殊字符集合（用于比例统计）
SPECIAL_CHARS = set("<>\"'`;|&$(){}[]=*/\\%#@!~^+")

# 在归一化后常作为“拼接/分割”混淆痕迹的字符
NOISE_HINT_CHARS = set("\u200b\u200c\u200d\ufeff\x00")
