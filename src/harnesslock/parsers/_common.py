"""Shared file reading and slice extraction for the tool parsers."""

import json
import math
import re
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from .. import jsonc
from ..canonical import canonical_json, sha256_hex
from ..errors import ParseError

Object = dict[str, Any]

_CREDENTIAL_FIELDS = {
    "accesstoken", "apikey", "apitoken", "auth", "authorization", "authtoken",
    "awssecretaccesskey", "basicauth", "bearertoken", "clientsecret", "cookie",
    "credentials", "idtoken", "password", "passphrase", "privatekey", "refreshtoken",
    "secret", "sessiontoken", "token",
}
_CREDENTIAL_MAPPINGS = {"env", "headers", "httpheaders"}
_REDACTED_FIELDS = _CREDENTIAL_FIELDS | _CREDENTIAL_MAPPINGS
_CREDENTIAL_KEYWORDS = ("token", "key", "secret", "password", "passwd", "auth")
_FLAG_KEYWORDS = _CREDENTIAL_KEYWORDS + ("pwd", "credential", "private", "bearer")
_CREDENTIAL_COMPOUNDS = _CREDENTIAL_FIELDS | {"authkey", "secretkey"}
_SECRET_PREFIX = re.compile(
    r"^(?:sk-|gh[pousr]_|github_pat_|AKIA|ASIA|xox[baprs]-|xapp-|hf_|dapi|dsk-|SG\.|r8_)"
)
_FLAG_NAME = r"-+[\w][\w-]*"
_ARG_FLAG = re.compile(_FLAG_NAME)
_STRING_FLAG = re.compile(rf"(?<![\w/\\.-])({_FLAG_NAME})(?:=|[ \t]+)")
_FLAG_VALUE = re.compile(r"""'(?:[^']*)'|"(?:[^"\\]|\\.)*"|[^\s"'<>;|&()]+""")
_URL_START = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://")
_STRING_TOKEN = re.compile(
    r"""[a-zA-Z][a-zA-Z0-9+.-]*://[^\s"'<>]+|[^\s"'<>;,|&()\[\]{}]+"""
)


def _credential_name(name: str, keywords: tuple[str, ...]) -> bool:
    normalized = name.replace("-", "").replace("_", "")
    if normalized in _CREDENTIAL_COMPOUNDS:
        return True
    return any(re.sub(r"\d+$", "", part) in keywords for part in re.findall(r"[^\W_]+", name))


def _credential_flag(flag: str) -> bool:
    name = flag.lstrip("-").lower()
    # Preserve the split spelling of passwd used by existing flags.
    return name in {"pass_wd", "pass-wd"} or _credential_name(name, _FLAG_KEYWORDS)


def _credential_shape(value: str) -> bool:
    if _credential_name(value.lower(), _CREDENTIAL_KEYWORDS) or _SECRET_PREFIX.match(value):
        return True
    size = len(value)
    if size < 20 or re.search(r"\s|[/\\]", value):
        return False
    classes = (str.islower, str.isupper, str.isdigit)
    if sum(any(test(char) for char in value) for test in classes) < 2:
        return False
    entropy = -sum((count / size) * math.log2(count / size) for count in Counter(value).values())
    return entropy >= 4.0


def _credential_token(value: str) -> bool:
    if _URL_START.match(value):
        return _credential_url("url", value)
    return _credential_shape(value)


def _redact_string(value: str) -> tuple[str, bool]:
    if _URL_START.match(value) and _STRING_TOKEN.fullmatch(value):
        if _credential_url("url", value):
            return "[REDACTED]", True
        return value, False

    redacted = False
    parts = []
    end = 0
    for flag in _STRING_FLAG.finditer(value):
        if flag.start() < end or not _credential_flag(flag[1]):
            continue
        operand = _FLAG_VALUE.match(value, flag.end())
        if operand is None:
            continue
        parts.append(value[end:operand.start()])
        quoted = operand[0][0] in ("'", '"')
        quote = operand[0][0] if quoted else ""
        parts.append(f"{quote}[REDACTED]{quote}")
        end = operand.end()
        redacted = True
    parts.append(value[end:])

    def redact_token(match: re.Match[str]) -> str:
        nonlocal redacted
        token = match[0]
        flag, equals, operand = token.partition("=")
        if _ARG_FLAG.fullmatch(flag):
            if not equals or not _credential_token(operand):
                return token
            redacted = True
            return f"{flag}=[REDACTED]"
        if _credential_token(token):
            redacted = True
            return "[REDACTED]"
        if equals and _credential_token(operand):
            redacted = True
            return f"{flag}=[REDACTED]"
        return token

    return _STRING_TOKEN.sub(redact_token, "".join(parts)), redacted


def redact_text(text: str) -> str:
    """Redact credential values using the MCP string rules."""
    return _redact_string(text)[0]


def redact_bytes(data: bytes) -> bytes:
    """Apply text redaction to UTF-8 data and preserve undecodable bytes."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return data
    return redact_text(text).encode("utf-8")


class ParsedSlices(dict[str, bytes]):
    """Canonical slices and whether their source contained redacted values."""

    def __init__(self, slices: dict[str, bytes], *, redacted: bool = False):
        super().__init__(slices)
        self.redacted = redacted


class McpRedactor:
    def __init__(self) -> None:
        self.redacted = False

    def _digest(self, mapping: Object) -> Object:
        self.redacted = True
        return {
            "__redacted_names": sorted(mapping),
            "__mapping_sha256": sha256_hex(canonical_json(mapping)),
        }

    def value(self, value: Any) -> Any:
        if isinstance(value, dict):
            return self.server(value)
        if isinstance(value, list):
            return [self.value(item) for item in value]
        if isinstance(value, str):
            return self._string(value)
        return value

    def _args(self, args: list[Any]) -> list[Any]:
        result = []
        pending_flag = False
        for index, arg in enumerate(args):
            if pending_flag:
                result.append(self._digest({str(index): arg}))
                pending_flag = False
                continue
            if isinstance(arg, str):
                flag, equals, operand = arg.partition("=")
                if _ARG_FLAG.fullmatch(flag):
                    if _credential_flag(flag):
                        if equals:
                            result.append(self._digest({flag: operand}))
                            continue
                        pending_flag = True
                    elif equals and _credential_token(operand):
                        result.append(self._digest({flag: operand}))
                        continue
                    result.append(self.value(arg) if equals else arg)
                    continue
                if _credential_token(arg):
                    result.append(self._digest({str(index): arg}))
                    continue
            result.append(self.value(arg))
        return result

    def _string(self, value: str) -> str:
        value, redacted = _redact_string(value)
        self.redacted |= redacted
        return value

    def server(self, server: Object) -> Object:
        result = {}
        try:
            for key, value in server.items():
                field = re.sub(r"[-_]", "", key).lower()
                if field in _CREDENTIAL_MAPPINGS and isinstance(value, dict):
                    result[key] = self._digest(value)
                elif field in _REDACTED_FIELDS or _credential_url(field, value):
                    result[key] = self._digest({key: value})
                elif field == "args" and isinstance(value, list):
                    result[key] = self._args(value)
                else:
                    result[key] = self.value(value)
        except (ValueError, RecursionError):
            raise ParseError("MCP credential field cannot be serialized") from None
        return result


def _credential_url(field: str, value: Any) -> bool:
    if field not in {"url", "uri", "endpoint"} or not isinstance(value, str):
        return False
    try:
        url = urlsplit(value)
    except ValueError:
        # Keep unparseable endpoints out of snapshots as well.
        return True
    if url.username is not None or url.query or url.fragment:
        return True
    for raw_segment in url.path.split("/"):
        segment = unquote(raw_segment)
        key, equals, _ = segment.partition("=")
        if _credential_shape(segment) or (equals and (
            _credential_flag(key) or key.lower().replace("-", "").replace("_", "") in _CREDENTIAL_FIELDS
        )):
            return True
    return False


def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        raise ParseError("Cannot read configuration as UTF-8") from None


def _reject_json_constant(_value: str) -> None:
    raise ParseError("Invalid JSON numeric constant")


def read_object(path: Path, *, comments: bool = False, text: str | None = None) -> Object:
    source = read_text(path) if text is None else text
    try:
        data = jsonc.loads(source) if comments else json.loads(
            source, parse_constant=_reject_json_constant
        )
    except (ValueError, RecursionError):
        raise ParseError("Invalid configuration JSON") from None
    if not isinstance(data, dict):
        raise ParseError("Configuration must be an object")
    return data


def members(data: Object, key: str) -> Object:
    value = data.get(key, {})
    if not isinstance(value, dict):
        raise ParseError(f"{key} must be an object")
    return value


def portable_mcp_slices(data: Object, redactor: McpRedactor, prefix: str = "") -> Object:
    servers = members(data, "mcpServers")
    return {f"{prefix}mcpServers.{name}": redactor.server(members(servers, name))
            for name in servers}


def encode_slices(slices: Object, *, redacted: bool = False) -> ParsedSlices:
    try:
        return ParsedSlices({name: canonical_json(value) for name, value in slices.items()},
                            redacted=redacted)
    except (ValueError, RecursionError):
        raise ParseError("Configuration slice cannot be serialized") from None
