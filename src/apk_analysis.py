"""APK pulling, jadx decompilation and sensitive-string scanning."""
from __future__ import annotations

import base64
import filecmp
import html
import ipaddress
import json
import os
import re
import shutil
import subprocess
import time
import zipfile
import zlib
from dataclasses import asdict, dataclass, field
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from .app_paths import APP_DIR
from .native_analysis import audit_apk_native


MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_DEX_BYTES = 48 * 1024 * 1024
MAX_TOTAL_BYTES = 400 * 1024 * 1024
MAX_FINDINGS = 6000
MAX_PER_RULE_FILE = 120

TEXT_EXTENSIONS = {
    ".java", ".kt", ".smali", ".xml", ".json", ".txt", ".properties",
    ".yml", ".yaml", ".html", ".htm", ".js", ".css", ".md", ".cfg",
    ".ini", ".conf", ".pro", ".map",
}


@dataclass(frozen=True)
class Rule:
    name: str
    pattern: str
    severity: str
    description: str = ""
    flags: int = 0


BUILTIN_RULES: List[Rule] = [
    Rule("阿里云 AccessKey", r"LTAI[0-9A-Za-z]{12,24}", "critical", "阿里云 AccessKey ID"),
    Rule("AWS AccessKey", r"AKIA[0-9A-Z]{16}", "critical", "AWS Access Key ID"),
    Rule("AWS Secret Key", r"(?i)aws_?secret_?access_?key\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})", "critical", "AWS Secret Access Key"),
    Rule("腾讯云 SecretId", r"AKID[0-9A-Za-z]{30,40}", "critical", "腾讯云 SecretId"),
    Rule("Google API Key", r"AIza[0-9A-Za-z_\-]{35}", "high", "Google API Key"),
    Rule("GitHub Token", r"(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})", "critical", "GitHub Personal Access Token"),
    Rule("Slack Token", r"xox[abposr]-[A-Za-z0-9-]{10,}", "high", "Slack Bot/User Token"),
    Rule("Stripe Key", r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}", "high", "Stripe Secret/Restricted Key"),
    Rule("SendGrid Key", r"SG\.[\w-]{22}\.[\w-]{43}", "high", "SendGrid API Key"),
    Rule("钉钉机器人", r"https://oapi\.dingtalk\.com/robot/send\?access_token=[0-9a-f]{32,}", "high", "钉钉群机器人 Webhook"),
    Rule("企业微信 Webhook", r"https://qyapi\.weixin\.qq\.com/cgi-bin/webhook/send\?key=[\w-]{20,}", "high", "企业微信群机器人 Webhook"),
    Rule("私钥", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----", "critical", "硬编码私钥"),
    Rule("JWT", r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}", "high", "JWT / Token"),
    Rule("数据库连接串", r"(?i)(?:jdbc|mongodb(?:\+srv)?|mysql|redis|postgres(?:ql)?)://[^\s\"'<>]+", "high", "数据库连接串"),
    Rule("URL 内嵌凭据", r"(?i)\b(?:ftp|sftp|ssh|telnet|ldap|ldaps|redis|mongodb(?:\+srv)?|amqp):\/\/[^\/\s:@]+:[^\/\s@]+@", "high", "URL 中带明文账号密码"),
    Rule(
        "硬编码密码/密钥",
        r"(?i)(?:password|passwd|pwd|secret|token|api[_-]?key|app[_-]?secret|access[_-]?key|client[_-]?secret)\s*[:=]\s*[\"']([^\"'\n]{6,120})[\"']",
        "high",
        "字段赋值中的密码或密钥",
    ),
    Rule(
        "签名密钥",
        r"(?i)(?:sign(?:ature)?[_-]?(?:key|secret)|app[_-]?secret|salt)\s*[:=]\s*[\"']([^\"'\n]{6,120})[\"']",
        "high",
        "签名/加盐密钥",
    ),
    Rule("Bearer Token", r"(?i)Bearer\s+([A-Za-z0-9\-._~+/]{20,}={0,2})", "medium", "Bearer 认证头"),
    Rule("JSON 凭据字段", r'(?i)"[A-Za-z0-9_.-]{0,40}(?:password|passwd|pwd|secret|api_?key|access_?key|private_?key|token)[A-Za-z0-9_.-]{0,40}"\s*:\s*"([^"\n]{6,120})"', "high", "JSON 键值中的密码或密钥"),
    Rule("驼峰命名密钥", r'\b[A-Za-z_]{0,40}(?:[Ss]ecret|[Aa]pi[Kk]ey|[Aa]ccess[Kk]ey|[Pp]rivate[Kk]ey|[Ss]ign[Kk]ey)[A-Za-z0-9_]{1,40}\s*=\s*"([^"\n]{8,120})"', "high", "变量名含 secret/apiKey 等的字符串赋值"),
    Rule("XML 凭据资源", r'(?i)<string\s+name="[^"]{0,60}(?:password|passwd|secret|api_?key|access_?key|private_?key|token)[^"]{0,60}"[^>]*>([^<\s][^<]{5,120})</string>', "high", "strings.xml 中的密码或密钥"),
    Rule("HTTP URL 内嵌凭据", r'(?i)\bhttps?://[^/\s:@"\'<>]{1,64}:[^/\s@"\'<>]{1,64}@[^\s"\'<>]+', "high", "HTTP(S) URL 中带明文账号密码"),
    Rule("加密/PGP 私钥", r"-----BEGIN (?:ENCRYPTED PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----", "critical", "加密封装或 PGP 私钥"),
    Rule("Telegram Bot Token", r"(?<!\d)\d{8,10}:AA[A-Za-z0-9_-]{30,}", "high", "Telegram Bot Token"),
    Rule("微信 AppSecret", r'(?i)(?:wx|weixin|wechat)[A-Za-z_]{0,20}secret\s*[:=]\s*["\']?([0-9a-f]{32})(?![0-9a-f])', "high", "微信开放平台 AppSecret"),
    Rule("Azure 存储密钥", r"AccountKey=[A-Za-z0-9+/]{60,}={0,2}", "critical", "Azure Storage AccountKey"),
    Rule("Basic 认证头", r'(?i)\bAuthorization\b["\']?\s*[:=,(]\s*["\']?Basic\s+([A-Za-z0-9+/]{12,}={0,2})', "high", "HTTP Basic 认证凭据（base64 的 user:pass）"),
    Rule("Mailgun Key", r"\bkey-[0-9a-f]{32}\b", "high", "Mailgun API Key"),
    Rule("Mapbox Token", r"\b[ps]k\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{16,}", "high", "Mapbox 访问令牌"),
    Rule("字符串内键值凭据", r'(?i)"[^"\n]{0,20}(?:password|passwd|pwd|secret|api_?key|access_?key|token)[A-Za-z_]{0,10}=([^"&\s]{6,120})"', "high", "字符串常量中的 key=value 凭据（smali/URL 片段）"),
    Rule("属性文件凭据", r'(?im)^\s*[\w.-]{0,40}(?:password|passwd|pwd|secret|api[_.-]?key|access[_.-]?key|private[_.-]?key|token)[\w.-]{0,20}\s*[:=]\s*([^\s"\'#;()<>{}][^\s#;()<>{}"\']{5,119})\s*$', "high", ".properties/.yml 中的明文密码或密钥"),
    Rule("Firebase 地址", r"https://[a-z0-9\-]+\.firebaseio\.com", "medium", "Firebase Realtime Database"),
    Rule("身份证号", r"(?<![0-9A-Za-z])[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?![0-9A-Za-z])", "medium", "中国居民身份证号"),
    Rule("内网地址", r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b", "medium", "硬编码内网 IP"),
    Rule("中国手机号", r"(?:(?<![0-9A-Za-z])|(?<=\+86))1[3-9]\d{9}(?![0-9A-Za-z])", "low", "硬编码手机号"),
    Rule("URL", r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{8,}", "low", "硬编码 HTTP 地址"),
    Rule("IPv4", r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "low", "公网 IP 地址"),
]

_PLACEHOLDER_RULES = {"硬编码密码/密钥", "签名密钥", "Bearer Token", "AWS Secret Key"}

from .sensitive_rules import EXTRA_RULES  # noqa: E402

BUILTIN_RULES.extend(Rule(*entry) for entry in EXTRA_RULES)

# Library namespaces and schema URLs that appear in every APK; they are not leaks.
_NOISE_HOSTS = {
    "schemas.android.com",
    "www.w3.org",
    "w3.org",
    "ns.adobe.com",
    "xmlpull.org",
    "xml.org",
    "www.xml.org",
    "json-schema.org",
    "json.org",
    "www.json.org",
    "localhost",
    "127.0.0.1",
    "0.0.0.0",
    "developer.android.com",
    "play.google.com",
    "apache.org",
    "www.apache.org",
    "opensource.org",
    "www.opensource.org",
    "creativecommons.org",
    "mozilla.org",
    "www.mozilla.org",
    "purl.org",
    "ietf.org",
    "www.ietf.org",
    "unicode.org",
    "www.unicode.org",
    "kotlinlang.org",
    "github.com",
    "goo.gl",
    "schemas.xmlsoap.org",
    "xmlns.com",
    "xmlns.jcp.org",
    "java.sun.com",
    "docs.oracle.com",
}

_URL_SUFFIXES = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".css", ".js", ".woff", ".woff2", ".ttf", ".mp3", ".mp4")

_PLACEHOLDER_RE = re.compile(
    r"(?i)(?:"
    r"^(?:x{3,}|\*{3,}|\.{3,}|-{3,})$"
    r"|^(?:your|my)[_-].+"
    r"|^<[^<>]*>$"
    r"|^\$\{[^}]*\}$"
    r"|^\{\{[^}]*\}\}$"
    r"|^(?:changeme|change[_-]?me|placeholder|example|sample|dummy|testing|none|null|nil|true|false|undefined|todo)$"
    r")"
)

_TEST_PHONES = {"13800138000", "13800000000", "13900000000", "10000000000"}

# Newer value-capturing rules share the placeholder filter with the original ones.
_EXTRA_SECRET_RULES = {
    "JSON 凭据字段", "驼峰命名密钥", "XML 凭据资源", "微信 AppSecret",
    "字符串内键值凭据", "属性文件凭据", "Basic 认证头",
    "云厂商 AK/SK 字段", "AppSecret(32位hex)", "SDK 凭据字段", "Manifest meta-data 密钥",
}
# `1.2.3.4` right after these words is a version string, not an address.
_VERSION_CONTEXT_RE = re.compile(r'(?i)(?:\bv(?:er\w*)?|version\w*|sdk\w*|build\w*|release\w*|oid)\s*[:=(,]?\s*["\']?v?$')
_IDENTIFIER_RE = re.compile(r"[A-Za-z_][A-Za-z_.]*")


def _looks_like_version(match: "re.Match[str]") -> bool:
    line = match.string
    before = line[: match.start()]
    after = line[match.end():]
    if re.search(r"\d\.$", before) or re.match(r"\.\d", after):
        return True  # part of a longer dotted number such as an OID or 5-part version
    return bool(_VERSION_CONTEXT_RE.search(before[-40:]))
# Header/field names that show up as the *value* of a constant called TOKEN, PASSWORD, ...
_NON_SECRET_VALUES = {
    "authorization", "bearer", "token", "password", "passwd", "secret", "apikey", "api_key",
    "access_token", "refresh_token", "content-type", "x-auth-token", "cookie", "set-cookie",
}


# Rules whose value is a free-form string and therefore needs a shape check.
_SHAPE_CHECKED_RULES = {
    "硬编码密码/密钥", "签名密钥", "驼峰命名密钥",
    "云厂商 AK/SK 字段", "SDK 凭据字段", "Manifest meta-data 密钥",
}
# China-carrier WAP gateways that every old networking SDK hardcodes.
_CARRIER_GATEWAYS = {"10.0.0.172", "10.0.0.200", "10.0.0.172:80", "10.0.0.200:80"}


def _non_secret_shape(value: str) -> bool:
    """True for values that are field names, log fragments or regexes, not credentials."""
    text = value.strip()
    if not text:
        return True
    if text.startswith((",", "(", "[", "\\", "+")) or text.endswith("+") or '", ' in text or "\\n" in text:
        return True  # string-concat log label or regex literal
    if re.search(r"\s\+\s", text):
        return True  # `\" + variable + \"` spliced into a log message
    if "android:" in text or (re.search(r"\.\.", text) and re.search(r"\s", text)):
        return True  # several dex string-pool entries glued together by control characters
    if re.search(r"(?:\.\w+\(|\bnew\s+\w+\()", text):
        return True  # Java expression such as `.concat(x)` or `new String(`
    if any(ch.isdigit() for ch in text):
        return False
    if re.fullmatch(r"[A-Z]{16,}", text):
        return False  # long all-caps key such as vendor access keys
    if not re.fullmatch(r"[A-Za-z _.:/,-]+", text):
        return False
    # Field/class/action names use `_`, `.`, spaces or camelCase; hyphen-only passphrases do not.
    return bool(re.search(r"[_.:/, ]", text) or re.search(r"[a-z][A-Z]", text))


_NOISE_EMAIL_DOMAINS = (
    "example.com", "example.org", "example.net", "test.com", "domain.com", "email.com",
    "apache.org", "android.com", "google.com", "github.com", "mozilla.org",
    "jetbrains.com", "oracle.com", "eclipse.org", "w3.org", "sun.com",
)
_NOISE_EMAIL_LOCALS = {"user", "username", "name", "email", "test", "example", "you", "your", "foo", "bar", "xxx", "someone"}
_FAKE_MACS = {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "02:00:00:00:00:00"}


def _luhn_ok(digits: str) -> bool:
    total = 0
    for index, char in enumerate(reversed(digits)):
        number = int(char)
        if index % 2 == 1:
            number *= 2
            if number > 9:
                number -= 9
        total += number
    return total % 10 == 0


def _valid_bank_card(value: str) -> bool:
    digits = value.strip()
    if not digits.isdigit() or not _luhn_ok(digits):
        return False
    return digits.count("0") < 7 and len(set(digits)) > 3


def _useful_email(value: str) -> bool:
    local, _, domain = value.lower().rpartition("@")
    if local in _NOISE_EMAIL_LOCALS:
        return False
    return not any(domain == item or domain.endswith("." + item) for item in _NOISE_EMAIL_DOMAINS)


def _useful_mac(value: str) -> bool:
    text = value.lower()
    return text not in _FAKE_MACS and len(set(text.replace(":", ""))) > 2


def _useful_tencent_map(value: str) -> bool:
    groups = value.split("-")
    if len(groups) != 6 or any(len(group) != 5 for group in groups):
        return False
    if any(len(set(group)) == 1 for group in groups):
        return False  # XXXXX / 00000 / AAAAA placeholder groups
    if len(set(groups)) < 2:
        return False  # repeated placeholder group
    return len(set(value.replace("-", ""))) > 3


def _valid_idcard(value: str) -> bool:
    """Check the ISO 7064 check digit so arbitrary 18-digit numbers are not reported."""
    text = value.strip().upper()
    if len(text) != 18 or not text[:17].isdigit():
        return False
    weights = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
    total = sum(int(ch) * weight for ch, weight in zip(text[:17], weights))
    return "10X98765432"[total % 11] == text[17]


_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Finding:
    rule: str
    severity: str
    match: str
    file: str
    line: int
    context: str
    description: str = ""

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


@dataclass
class AnalysisResult:
    package: str
    apk_files: List[str] = field(default_factory=list)
    decompiled_dir: str = ""
    findings: List[Finding] = field(default_factory=list)
    dumped_dex_files: List[str] = field(default_factory=list)
    dumped_decompiled_dir: str = ""
    dumped_java_files: int = 0
    merged_java_files: int = 0
    overwritten_java_files: int = 0
    scanned_files: int = 0
    errors: List[str] = field(default_factory=list)
    elapsed: float = 0.0
    native: Dict[str, object] = field(default_factory=dict)

    def sorted_findings(self) -> List[Finding]:
        return sorted(
            self.findings,
            key=lambda item: (_SEVERITY_ORDER.get(item.severity, 9), item.rule, item.file, item.line),
        )

    def counts(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts


def compile_rules(custom: Optional[Sequence[Rule]] = None) -> List[Tuple[Rule, re.Pattern]]:
    rules = list(BUILTIN_RULES)
    if custom:
        rules.extend(custom)
    compiled: List[Tuple[Rule, re.Pattern]] = []
    for rule in rules:
        compiled.append((rule, re.compile(rule.pattern, rule.flags)))
    return compiled


def load_custom_rules(path: str) -> List[Rule]:
    """Load rules from a JSON file.

    Accepted shape:
        {"name": {"regex": "...", "severity": "high", "description": "..."}}
    or a list of objects with name/regex/severity/description.
    """
    if not path or not os.path.isfile(path):
        return []
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return []
    entries = []
    if isinstance(data, dict):
        for name, value in data.items():
            if isinstance(value, dict):
                entries.append({"name": name, **value})
    elif isinstance(data, list):
        entries = [item for item in data if isinstance(item, dict)]
    rules: List[Rule] = []
    for item in entries:
        name = str(item.get("name", "")).strip()
        regex = str(item.get("regex", ""))
        severity = str(item.get("severity", "medium")).lower()
        if not name or not regex or severity not in _SEVERITY_ORDER:
            continue
        try:
            re.compile(regex)
        except re.error:
            continue
        rules.append(Rule(name, regex, severity, str(item.get("description", ""))))
    return rules


def _clean(text: str) -> str:
    return re.sub(r"[^\x20-\x7e\u4e00-\u9fff]", ".", text)


def _match_context(line: str, start: int, end: int, width: int = 60) -> str:
    left = max(0, start - width)
    right = min(len(line), end + width)
    return _clean(line[left:right]).strip()


def _is_boring_ip(value: str) -> bool:
    if value in {"0.0.0.0", "255.255.255.255", "127.0.0.1", "1.1.1.1", "8.8.8.8"}:
        return True
    parts = value.split(".")
    if len(parts) != 4:
        return True
    try:
        octets = [int(part) for part in parts]
    except ValueError:
        return True
    return any(part > 255 for part in octets)


def _is_private_ip(value: str) -> bool:
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    return addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast


def _is_placeholder(value: str) -> bool:
    """Reject template/demo values that make password rules noisy."""
    text = str(value or "").strip().strip("\"'")
    if len(text) < 4:
        return True
    if _PLACEHOLDER_RE.search(text):
        return True
    return not any(ch.isascii() and ch.isalnum() for ch in text)


def _noise_host(host: str) -> bool:
    host = (host or "").lower().rstrip(".")
    if not host:
        return True
    if host in _NOISE_HOSTS:
        return True
    if host.endswith((".github.io", ".w3.org", ".apache.org")):
        return True
    return host.startswith(("schemas.", "xmlns."))


def _is_noise_url(value: str) -> bool:
    try:
        parsed = urlsplit(value)
    except ValueError:
        return False
    if _noise_host(parsed.hostname or ""):
        return True
    return value.lower().split("?")[0].endswith(_URL_SUFFIXES)


def _valid_jwt(value: str) -> bool:
    parts = value.split(".")
    if len(parts) != 3 or not parts[0].startswith("eyJ"):
        return False
    try:
        raw = base64.urlsafe_b64decode(parts[0] + "=" * (-len(parts[0]) % 4))
        header = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return False
    return isinstance(header, dict) and "alg" in header


def _is_known_phone(value: str) -> bool:
    if value in _TEST_PHONES:
        return True
    tail = value[3:]
    return len(set(tail)) <= 2


def _dedupe_value(finding: Finding) -> str:
    """Cross-file identity for low-value values that repeat in every source file."""
    if finding.rule == "URL":
        try:
            parsed = urlsplit(finding.match)
        except ValueError:
            return finding.match
        host = (parsed.hostname or "").lower()
        if host.startswith("www."):
            host = host[4:]
        if not host:
            return finding.match
        return f"{parsed.scheme.lower()}://{host}{parsed.path.rstrip('/')}?{parsed.query}"
    if finding.rule in ("IPv4", "内网地址", "中国手机号", "邮箱地址", "微信 AppID"):
        return finding.match
    return ""


def _accepted_value(rule_name: str, match: "re.Match[str]") -> Optional[str]:
    """Apply false-positive filters shared by line scans and DEX string scans."""
    value = match.group(0).strip()
    if not value:
        return None
    secret = match.group(1) if match.groups() else value
    if rule_name in _PLACEHOLDER_RULES and _is_placeholder(secret):
        return None
    if rule_name == "JWT" and not _valid_jwt(value):
        return None
    if rule_name == "身份证号" and not _valid_idcard(value):
        return None
    if (rule_name in _PLACEHOLDER_RULES or rule_name in _EXTRA_SECRET_RULES) and secret.strip("\"'").lower() in _NON_SECRET_VALUES:
        return None
    if rule_name in _EXTRA_SECRET_RULES and (_is_placeholder(secret) or secret.startswith(("@", "?"))):
        return None
    if rule_name == "URL" and _is_noise_url(value):
        return None
    if rule_name == "IPv4" and (_is_boring_ip(value) or _is_private_ip(value)):
        return None
    if rule_name in _SHAPE_CHECKED_RULES and _non_secret_shape(secret):
        return None
    if rule_name == "XML 凭据资源" and (re.search(r"\s", secret) or re.search(r"[一-鿿]", secret)):
        return None  # UI strings and SVG path data, not keys
    if rule_name == "银行卡号" and not _valid_bank_card(value):
        return None
    if rule_name == "邮箱地址" and not _useful_email(value):
        return None
    if rule_name == "MAC 地址" and not _useful_mac(value):
        return None
    if rule_name == "腾讯地图 Key" and not _useful_tencent_map(value):
        return None
    if rule_name == "内网地址" and value in _CARRIER_GATEWAYS:
        return None
    if rule_name == "IPv4" and _looks_like_version(match):
        return None
    if rule_name == "属性文件凭据" and _IDENTIFIER_RE.fullmatch(secret):
        return None  # `password = getPassword` style references, not literals
    if rule_name == "中国手机号" and _is_known_phone(value):
        return None
    if len(value) > 300:
        value = value[:300] + "..."
    return value


def scan_text(
    text: str,
    display_name: str,
    rules: Sequence[Tuple[Rule, re.Pattern]],
    line_cb: Optional[Callable[[int], None]] = None,
) -> List[Finding]:
    """Scan one text blob, returning findings with 1-based line numbers."""
    findings: List[Finding] = []
    per_rule: Dict[str, int] = {}
    for line_number, line in enumerate(text.splitlines(), 1):
        if line_cb:
            line_cb(line_number)
        for rule, pattern in rules:
            if per_rule.get(rule.name, 0) >= MAX_PER_RULE_FILE:
                continue
            for match in pattern.finditer(line):
                value = _accepted_value(rule.name, match)
                if not value:
                    continue
                findings.append(
                    Finding(
                        rule=rule.name,
                        severity=rule.severity,
                        match=value,
                        file=display_name,
                        line=line_number,
                        context=_match_context(line, match.start(), match.end()),
                        description=rule.description,
                    )
                )
                per_rule[rule.name] = per_rule.get(rule.name, 0) + 1
                if len(findings) >= MAX_FINDINGS:
                    return findings
    return findings


def scan_dex_bytes(
    data: bytes,
    display_name: str,
    rules: Sequence[Tuple[Rule, re.Pattern]],
) -> List[Finding]:
    """Scan the printable content of a DEX file without expanding strings."""
    text = data.decode("latin-1", errors="replace")
    findings: List[Finding] = []
    per_rule: Dict[str, int] = {}
    for rule, pattern in rules:
        for match in pattern.finditer(text):
            value = _accepted_value(rule.name, match)
            if not value:
                continue
            findings.append(
                Finding(
                    rule=rule.name,
                    severity=rule.severity,
                    match=value,
                    file=display_name,
                    line=0,
                    context=_clean(text[max(0, match.start() - 50): match.end() + 50]).strip(),
                    description=rule.description,
                )
            )
            per_rule[rule.name] = per_rule.get(rule.name, 0) + 1
            if per_rule[rule.name] >= MAX_PER_RULE_FILE or len(findings) >= MAX_FINDINGS:
                break
        if len(findings) >= MAX_FINDINGS:
            break
    return findings


def scan_dex_directory(
    root: str,
    rules: Sequence[Tuple[Rule, re.Pattern]],
    cancel=None,
    on_progress: Optional[Callable[[str, int], None]] = None,
) -> Tuple[List[Finding], int, List[str]]:
    """Scan runtime-dumped DEX files under `root` as raw DEX bytes.

    Runtime dumps are produced by `hook_scripts/dex_dump.js`.  This keeps the
    static analysis useful even when the original APK is packed: decrypted
    classes are found in memory and never appear in the APK's classes.dex.
    """
    findings: List[Finding] = []
    errors: List[str] = []
    scanned = 0
    total_bytes = 0
    if not os.path.isdir(root):
        return findings, scanned, errors
    paths = []
    for base, _dirs, names in os.walk(root):
        for name in names:
            if name.lower().endswith(".dex"):
                paths.append(os.path.join(base, name))
    for path in sorted(paths):
        if cancel is not None and cancel.is_set():
            break
        if total_bytes > MAX_TOTAL_BYTES or len(findings) >= MAX_FINDINGS:
            break
        try:
            size = os.path.getsize(path)
            if size > MAX_DEX_BYTES:
                errors.append(f"{path}: DEX 超过 {MAX_DEX_BYTES // 1024 // 1024} MB，已跳过")
                continue
            if total_bytes + size > MAX_TOTAL_BYTES:
                errors.append(f"{path}: 累计脱壳 DEX 超过 {MAX_TOTAL_BYTES // 1024 // 1024} MB，已停止")
                break
            with open(path, "rb") as handle:
                data = handle.read()
        except OSError as exc:
            errors.append(f"{path}: {exc}")
            continue
        if not data.startswith(b"dex\n"):
            errors.append(f"{path}: 不是 DEX 文件，已跳过")
            continue
        total_bytes += len(data)
        scanned += 1
        relative = os.path.join("dex_dump", os.path.relpath(path, root))
        findings.extend(scan_dex_bytes(data, relative, rules))
        if on_progress:
            on_progress(relative, scanned)
    return findings, scanned, errors


def _walk_source_files(root: str) -> Iterable[str]:
    for base, dirs, files in os.walk(root):
        dirs[:] = [name for name in dirs if name not in {".git", "build", ".gradle", "node_modules"}]
        for name in files:
            if os.path.splitext(name)[1].lower() in TEXT_EXTENSIONS:
                yield os.path.join(base, name)


def scan_directory(
    root: str,
    rules: Sequence[Tuple[Rule, re.Pattern]],
    cancel=None,
    on_progress: Optional[Callable[[str, int], None]] = None,
) -> Tuple[List[Finding], int, List[str]]:
    findings: List[Finding] = []
    errors: List[str] = []
    scanned = 0
    total_bytes = 0
    for path in _walk_source_files(root):
        if cancel is not None and cancel.is_set():
            break
        if total_bytes > MAX_TOTAL_BYTES or len(findings) >= MAX_FINDINGS:
            break
        try:
            size = os.path.getsize(path)
            if size > MAX_FILE_BYTES:
                continue
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                text = handle.read()
        except OSError as exc:
            errors.append(f"{path}: {exc}")
            continue
        total_bytes += len(text)
        scanned += 1
        relative = os.path.relpath(path, root)
        findings.extend(scan_text(text, relative, rules))
        if on_progress and scanned % 20 == 0:
            on_progress(relative, scanned)
    return findings, scanned, errors


def scan_apk(
    apk_path: str,
    rules: Sequence[Tuple[Rule, re.Pattern]],
    cancel=None,
    on_progress: Optional[Callable[[str, int], None]] = None,
) -> Tuple[List[Finding], int, List[str]]:
    findings: List[Finding] = []
    errors: List[str] = []
    scanned = 0
    total_bytes = 0
    try:
        archive = zipfile.ZipFile(apk_path)
    except (OSError, zipfile.BadZipFile) as exc:
        return [], 0, [f"{apk_path}: {exc}"]
    with archive:
        for info in archive.infolist():
            if cancel is not None and cancel.is_set():
                break
            if total_bytes > MAX_TOTAL_BYTES or len(findings) >= MAX_FINDINGS:
                break
            if info.is_dir():
                continue
            name = info.filename
            lowered = name.lower()
            is_dex = lowered.endswith(".dex")
            is_text = os.path.splitext(lowered)[1] in TEXT_EXTENSIONS or lowered == "androidmanifest.xml"
            if not is_dex and not is_text:
                continue
            limit = MAX_DEX_BYTES if is_dex else MAX_FILE_BYTES
            if info.file_size > limit:
                errors.append(
                    f"{os.path.basename(apk_path)}!{name}: 超过 {limit // 1024 // 1024} MB 上限，已跳过"
                )
                continue
            try:
                data = archive.read(info)
            except (
                KeyError,
                OSError,
                RuntimeError,
                EOFError,
                NotImplementedError,
                zlib.error,
                zipfile.BadZipFile,
            ) as exc:
                # Packed or damaged entries must not abort the whole scan.
                errors.append(f"{os.path.basename(apk_path)}!{name}: {exc}")
                continue
            display = f"{os.path.basename(apk_path)}!{name}"
            total_bytes += len(data)
            scanned += 1
            if is_dex:
                findings.extend(scan_dex_bytes(data, display, rules))
            else:
                text = data.decode("utf-8", errors="replace")
                findings.extend(scan_text(text, display, rules))
            if on_progress:
                on_progress(display, scanned)
    return findings, scanned, errors


def detect_jadx(explicit: str = "") -> str:
    if explicit:
        explicit = os.path.expandvars(os.path.expanduser(explicit.strip()))
        if not os.path.isabs(explicit):
            candidate = os.path.join(APP_DIR, explicit)
            if os.path.isfile(candidate):
                explicit = candidate
    if explicit:
        if os.path.isfile(explicit) and not explicit.lower().endswith(
            (".apk", ".zip", ".jar", ".dex")
        ):
            return os.path.abspath(explicit)
        return ""
    try:
        from src.jadx_setup import find_bundled_jadx

        bundled = find_bundled_jadx()
        if bundled:
            return bundled
    except Exception:
        pass
    for name in ("jadx.bat", "jadx", "jadx.cmd"):
        path = shutil.which(name)
        if path:
            return path
    return ""


MAX_JADX_INPUTS = 24


def _count_java_files(root: str) -> int:
    total = 0
    for _base, _dirs, names in os.walk(root):
        total += sum(1 for name in names if name.endswith(".java"))
    return total


def _run_jadx_batch(
    inputs: Sequence[str],
    output_dir: str,
    executable: str,
    log: Callable[[str], None],
    timeout: int,
    no_res: bool,
) -> bool:
    args = ["-d", output_dir, "--show-bad-code"]
    if no_res:
        args.append("--no-res")
    args.extend(inputs)
    if os.name == "nt" and executable.lower().endswith((".bat", ".cmd")):
        command = ["cmd", "/c", executable, *args]
    else:
        command = [executable, *args]
    shown = " ".join(command[:6])
    if len(command) > 6:
        shown += f" …（共 {len(inputs)} 个输入）"
    log("执行: " + shown)
    started_ns = time.time_ns()
    try:
        proc = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except subprocess.TimeoutExpired:
        log(f"jadx 超时（{timeout}s）")
        return False
    except OSError as exc:
        log(f"jadx 启动失败: {exc}")
        return False
    output = proc.stdout.decode("utf-8", errors="replace") if proc.stdout else ""
    for line in output.splitlines()[-30:]:
        log(line)
    java_files = 0
    for root, _dirs, names in os.walk(output_dir):
        for name in names:
            if not name.endswith(".java"):
                continue
            try:
                if os.stat(os.path.join(root, name)).st_mtime_ns >= started_ns:
                    java_files += 1
            except OSError:
                pass
    if proc.returncode != 0:
        if java_files:
            log(
                f"jadx 退出码 {proc.returncode}（部分类反编译失败），"
                f"已生成 {java_files} 个 .java，按部分成功处理"
            )
            return True
        log(f"jadx 退出码 {proc.returncode}")
        return False
    if java_files:
        log(f"jadx 反编译完成，生成 {java_files} 个 .java")
        return True
    log("jadx 未生成 .java")
    return False


def decompile_inputs(
    inputs: Sequence[str],
    output_dir: str,
    jadx_path: str,
    log: Callable[[str], None],
    timeout: int = 1800,
    no_res: bool = False,
    clean_output: bool = False,
) -> bool:
    """Run jadx over one or more APK/DEX files.

    Windows ``cmd.exe`` has an ~8 KiB command-line limit, so large dumped-DEX
    sets are split into batches that write into the same output tree.
    """
    paths = [os.path.abspath(os.path.expanduser(str(path))) for path in inputs if path]
    if not paths:
        log("没有可反编译的输入文件")
        return False
    executable = detect_jadx(jadx_path)
    if not executable:
        log("未找到 jadx。可填写 jadx.bat/jadx 路径，或仅扫描原始 APK。")
        return False
    if clean_output and os.path.isdir(output_dir):
        shutil.rmtree(output_dir)
    os.makedirs(output_dir, exist_ok=True)
    batches = [paths[index:index + MAX_JADX_INPUTS] for index in range(0, len(paths), MAX_JADX_INPUTS)]
    ok = False
    for index, batch in enumerate(batches, 1):
        if len(batches) > 1:
            log(f"jadx 批次 {index}/{len(batches)}: {len(batch)} 个输入")
        if _run_jadx_batch(batch, output_dir, executable, log, timeout, no_res):
            ok = True
        elif len(batches) > 1:
            log(f"jadx 批次 {index}/{len(batches)} 未生成可用源码")
    return ok


def decompile(
    apk_path: str,
    output_dir: str,
    jadx_path: str,
    log: Callable[[str], None],
    timeout: int = 1200,
) -> bool:
    """Run jadx on one APK. Returns True when source files were produced."""
    return decompile_inputs([apk_path], output_dir, jadx_path, log, timeout=timeout)


def merge_java_sources(
    source_root: str,
    target_root: str,
    log: Callable[[str], None] = lambda message: None,
) -> Dict[str, int]:
    """Merge ``<source_root>/sources`` into ``<target_root>/sources``.

    Runtime-dumped DEX classes are the code that actually executed, so they
    replace same-named base-APK classes.  Resources are never merged: the base
    APK remains authoritative for the manifest and resource table.
    """
    source = os.path.join(os.path.abspath(source_root), "sources")
    target = os.path.join(os.path.abspath(target_root), "sources")
    stats = {"total": 0, "added": 0, "overwritten": 0, "unchanged": 0}
    if not os.path.isdir(source):
        log(f"跳过来源合并：没有源码目录 {source}")
        return stats
    if os.path.realpath(source) == os.path.realpath(target):
        return stats
    os.makedirs(target, exist_ok=True)
    for base, _dirs, names in os.walk(source):
        relative_dir = os.path.relpath(base, source)
        destination_dir = target if relative_dir == "." else os.path.join(target, relative_dir)
        os.makedirs(destination_dir, exist_ok=True)
        for name in names:
            if not name.endswith(".java"):
                continue
            stats["total"] += 1
            incoming = os.path.join(base, name)
            outgoing = os.path.join(destination_dir, name)
            if not os.path.exists(outgoing):
                shutil.copy2(incoming, outgoing)
                stats["added"] += 1
                continue
            if filecmp.cmp(incoming, outgoing, shallow=False):
                stats["unchanged"] += 1
                continue
            shutil.copy2(incoming, outgoing)
            stats["overwritten"] += 1
    log(
        f"合并脱壳源码: 新增 {stats['added']}，覆盖 {stats['overwritten']}，"
        f"相同 {stats['unchanged']}，共 {stats['total']} 个 .java"
    )
    return stats


def analyze(
    package: str,
    apk_files: Sequence[str],
    work_dir: str,
    jadx_path: str = "",
    use_jadx: bool = True,
    custom_rules: Optional[Sequence[Rule]] = None,
    cancel=None,
    log: Callable[[str], None] = lambda message: None,
) -> AnalysisResult:
    """Full pipeline: optional decompile, then scan decompiled code or raw APK."""
    started = time.time()
    result = AnalysisResult(package=package, apk_files=list(apk_files))
    rules = compile_rules(custom_rules)
    decompiled = os.path.join(work_dir, "jadx")
    dumped_decompiled = os.path.join(work_dir, "jadx_dex")
    dump_dir = os.path.join(work_dir, "dex_dump")
    dumped_paths = []
    if os.path.isdir(dump_dir):
        for base, _dirs, names in os.walk(dump_dir):
            for name in names:
                if name.lower().endswith(".dex"):
                    dumped_paths.append(os.path.join(base, name))
        result.dumped_dex_files = sorted(dumped_paths)
    base_apk = next((path for path in apk_files if os.path.basename(path).startswith("base")), apk_files[0] if apk_files else "")
    if not base_apk and not dumped_paths:
        result.errors.append("没有 APK 或脱壳 DEX 可供分析")
        return result

    base_decompiled = False
    if base_apk and use_jadx:
        log("开始反编译 base APK…")
        base_decompiled = decompile(base_apk, decompiled, jadx_path, log)
        if base_decompiled:
            result.decompiled_dir = decompiled
        else:
            log("base APK 反编译失败，回退到原始 APK 扫描")

    if dumped_paths and use_jadx:
        log(f"开始反编译运行时脱壳 DEX: {len(dumped_paths)} 个文件…")
        if decompile_inputs(
            dumped_paths,
            dumped_decompiled,
            jadx_path,
            log,
            timeout=1800,
            no_res=True,
            clean_output=True,
        ):
            result.dumped_decompiled_dir = dumped_decompiled
            result.dumped_java_files = _count_java_files(os.path.join(dumped_decompiled, "sources"))
            stats = merge_java_sources(dumped_decompiled, decompiled, log)
            result.merged_java_files = stats["added"]
            result.overwritten_java_files = stats["overwritten"]
            result.decompiled_dir = decompiled
            log(f"脱壳源码已合并到 {os.path.join(decompiled, 'sources')}")
        else:
            log("脱壳 DEX 反编译失败，保留原始 DEX 扫描")

    if result.decompiled_dir:
        log("扫描反编译源码…")
        findings, scanned, errors = scan_directory(
            result.decompiled_dir,
            rules,
            cancel=cancel,
            on_progress=lambda name, count: log(f"扫描 {count} 个文件: {name}"),
        )
        result.findings.extend(findings)
        result.scanned_files += scanned
        result.errors.extend(errors)

    if base_apk and not base_decompiled:
        for apk in apk_files:
            if cancel is not None and cancel.is_set():
                break
            log(f"扫描原始 APK: {apk}")
            findings, scanned, errors = scan_apk(
                apk,
                rules,
                cancel=cancel,
                on_progress=lambda name, count: log(f"扫描条目 {count}: {name}"),
            )
            result.findings.extend(findings)
            result.scanned_files += scanned
            result.errors.extend(errors)

    if dumped_paths:
        log(f"扫描运行时脱壳 DEX: {len(dumped_paths)} 个文件…")
        findings, scanned, errors = scan_dex_directory(
            dump_dir,
            rules,
            cancel=cancel,
            on_progress=lambda name, count: log(f"扫描脱壳 DEX {count}: {name}"),
        )
        result.findings.extend(findings)
        result.scanned_files += scanned
        result.errors.extend(errors)

    if apk_files:
        log("扫描 Native SO：ELF 头、符号、JNI、安全加固与字符串…")
        native_sources = ""
        if result.decompiled_dir:
            candidate = os.path.join(result.decompiled_dir, "sources")
            native_sources = candidate if os.path.isdir(candidate) else result.decompiled_dir
        native = audit_apk_native(
            apk_files,
            sources_dir=native_sources,
            package=package,
            rules=rules,
        )
        result.native = native
        for item in native.get("findings") or []:
            result.findings.append(
                Finding(
                    rule=str(item.get("rule") or "Native"),
                    severity=str(item.get("severity") or "info"),
                    match=str(item.get("match") or ""),
                    file=str(item.get("file") or ""),
                    line=int(item.get("line") or 0),
                    context=str(item.get("context") or ""),
                    description=str(item.get("description") or ""),
                )
            )
        result.errors.extend(str(item) for item in native.get("errors") or [])
        summary = native.get("summary") or {}
        log(
            f"Native 完成: {summary.get('libraries', 0)} 个 .so, "
            f"JNI 导出 {summary.get('jni_exports', 0)}, "
            f"Java native 方法 {summary.get('java_native_methods', 0)}"
        )

    unique: Dict[Tuple[str, str, str, int], Finding] = {}
    seen_values = set()
    for finding in result.findings:
        key = (finding.rule, finding.file, finding.match, finding.line)
        if key in unique:
            continue
        duplicate_key = _dedupe_value(finding)
        if duplicate_key:
            if duplicate_key in seen_values:
                continue
            seen_values.add(duplicate_key)
        unique[key] = finding
    result.findings = list(unique.values())
    result.elapsed = time.time() - started
    log(
        f"扫描完成: {len(result.findings)} 条命中, {result.scanned_files} 个文件, "
        f"{result.elapsed:.1f}s"
    )
    return result


def export_source_tree(
    source_dir: str,
    destination: str,
    log: Callable[[str], None] = lambda message: None,
) -> Dict[str, int]:
    """Copy a jadx output tree to a user-selected destination."""
    source = os.path.abspath(source_dir)
    target = os.path.abspath(destination)
    if not os.path.isdir(source):
        raise ValueError(f"反编译源码目录不存在: {source}")
    if os.path.exists(target):
        raise FileExistsError(f"目标目录已存在: {target}")
    try:
        common = os.path.commonpath([source, target])
    except ValueError:
        common = ""
    if common == source:
        raise ValueError("目标目录不能位于源码目录内部")
    files = java_files = total_bytes = 0
    for root, _dirs, names in os.walk(source):
        for name in names:
            files += 1
            if name.endswith(".java"):
                java_files += 1
            try:
                total_bytes += os.path.getsize(os.path.join(root, name))
            except OSError:
                pass
    os.makedirs(os.path.dirname(target), exist_ok=True)
    log(f"复制 {files} 个文件（{java_files} 个 .java）到 {target}…")
    shutil.copytree(source, target)
    return {"files": files, "java_files": java_files, "bytes": total_bytes}


def export_json(result: AnalysisResult, path: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    payload = {
        "package": result.package,
        "apk_files": result.apk_files,
        "decompiled_dir": result.decompiled_dir,
        "dumped_dex_files": result.dumped_dex_files,
        "dumped_decompiled_dir": result.dumped_decompiled_dir,
        "dumped_java_files": result.dumped_java_files,
        "merged_java_files": result.merged_java_files,
        "overwritten_java_files": result.overwritten_java_files,
        "scanned_files": result.scanned_files,
        "native": result.native,
        "elapsed": result.elapsed,
        "counts": result.counts(),
        "findings": [finding.to_dict() for finding in result.sorted_findings()],
        "errors": result.errors,
    }
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, ensure_ascii=False, indent=2)


_SEVERITY_COLOR = {
    "critical": "#c0392b",
    "high": "#e67e22",
    "medium": "#d4ac0d",
    "low": "#2980b9",
    "info": "#7f8c8d",
}


def export_html(result: AnalysisResult, path: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    rows = []
    for finding in result.sorted_findings():
        color = _SEVERITY_COLOR.get(finding.severity, "#7f8c8d")
        rows.append(
            "<tr>"
            f"<td style='color:{color};font-weight:600'>{html.escape(finding.severity)}</td>"
            f"<td>{html.escape(finding.rule)}</td>"
            f"<td>{html.escape(finding.file)}{':' + str(finding.line) if finding.line > 0 else ''}</td>"
            f"<td><code>{html.escape(finding.match)}</code></td>"
            f"<td>{html.escape(finding.context)}</td>"
            "</tr>"
        )
    content = f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<title>Badger 报告 — {html.escape(result.package)}</title>
<style>
body {{ font-family: -apple-system, "Segoe UI", sans-serif; background:#f6f6f8; color:#1a1a22; padding:24px; }}
h1 {{ font-size:20px; }}
table {{ width:100%; border-collapse:collapse; background:#fff; }}
th, td {{ border:1px solid #ddd; padding:8px; text-align:left; vertical-align:top; font-size:12px; }}
th {{ background:#eee; }}
code {{ word-break:break-all; }}
.meta {{ color:#666; margin-bottom:16px; }}
</style></head><body>
<h1>Badger 敏感信息报告</h1>
<p class="meta">包名: {html.escape(result.package)} · 文件: {result.scanned_files} · Native: {(result.native.get("summary") or {}).get("libraries", 0)} 个 .so · 脱壳 DEX: {len(result.dumped_dex_files)} · 脱壳源码: +{result.merged_java_files}/~{result.overwritten_java_files} · 命中: {len(result.findings)} · 耗时: {result.elapsed:.1f}s</p>
<table><thead><tr><th>级别</th><th>规则</th><th>位置</th><th>匹配</th><th>上下文</th></tr></thead>
<tbody>{''.join(rows) or '<tr><td colspan="5">无命中</td></tr>'}</tbody></table>
</body></html>"""
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(content)
