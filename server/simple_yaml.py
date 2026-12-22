"""Minimal, safe, zero-dependency YAML parser and serializer for Clash/Mihomo configs."""

import json
import re

_BOOL_TRUE = {"true", "True", "TRUE"}
_BOOL_FALSE = {"false", "False", "FALSE"}
_NULL_VALS = {"null", "Null", "NULL", "~"}
_INT_RE = re.compile(r"^-?(?:0|[1-9][0-9]*)$")
_FLOAT_RE = re.compile(r"^-?(?:0|[1-9][0-9]*)\.[0-9]+$")
_SAFE_PLAIN_RE = re.compile(r"^[A-Za-z0-9_./+@-][A-Za-z0-9_./+@ -]*$")


class YamlError(ValueError):
    """Raised on malformed YAML input."""


def _strip_comment(line):
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if in_double:
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                in_single = False
        else:
            if ch == '"':
                in_double = True
            elif ch == "'":
                in_single = True
            elif ch == "#" and (idx == 0 or line[idx - 1].isspace()):
                return line[:idx].rstrip()
    return line.rstrip()


def _split_flow(text, delimiter=","):
    parts = []
    buf = []
    depth = 0
    in_single = False
    in_double = False
    escaped = False
    for ch in text:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if in_double:
            buf.append(ch)
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            buf.append(ch)
            if ch == "'":
                in_single = False
            continue
        if ch == '"':
            in_double = True
            buf.append(ch)
        elif ch == "'":
            in_single = True
            buf.append(ch)
        elif ch in "{[":
            depth += 1
            buf.append(ch)
        elif ch in "}]":
            depth -= 1
            buf.append(ch)
        elif ch == delimiter and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _find_mapping_colon(text):
    in_single = False
    in_double = False
    escaped = False
    depth = 0
    for idx, ch in enumerate(text):
        if escaped:
            escaped = False
            continue
        if in_double:
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            if ch == "'":
                in_single = False
            continue
        if ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
        elif ch in "{[":
            depth += 1
        elif ch in "}]":
            depth -= 1
        elif ch == ":" and depth == 0:
            if idx + 1 == len(text) or text[idx + 1].isspace():
                return idx
    return -1


def _parse_scalar(raw):
    s = raw.strip()
    if not s:
        return ""
    if s.startswith("{") and s.endswith("}"):
        inner = s[1:-1].strip()
        if not inner:
            return {}
        result = {}
        for item in _split_flow(inner, ","):
            col = _find_mapping_colon(item)
            if col < 0:
                raise YamlError(f"Invalid flow mapping entry: {item}")
            key = _parse_scalar(item[:col])
            val = _parse_scalar(item[col + 1 :])
            result[str(key)] = val
        return result
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(item) for item in _split_flow(inner, ",")]
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        try:
            return json.loads(s)
        except json.JSONDecodeError:
            return s[1:-1]
    if len(s) >= 2 and s[0] == "'" and s[-1] == "'":
        return s[1:-1].replace("''", "'")
    if s in _BOOL_TRUE:
        return True
    if s in _BOOL_FALSE:
        return False
    if s in _NULL_VALS:
        return None
    if _INT_RE.match(s):
        return int(s)
    if _FLOAT_RE.match(s):
        return float(s)
    return s


def load_yaml(text):
    """Parse a Clash/Mihomo YAML document into Python objects."""
    raw_lines = text.splitlines()
    tokens = []
    for raw in raw_lines:
        cleaned = _strip_comment(raw)
        if not cleaned.strip():
            continue
        if cleaned.strip() in ("---", "..."):
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        tokens.append((indent, cleaned.lstrip(" ")))

    if not tokens:
        return {}

    def parse_block(idx, min_indent):
        if idx >= len(tokens):
            return None, idx
        indent, content = tokens[idx]
        if indent < min_indent:
            return None, idx
        if content == "-" or content.startswith("- "):
            return parse_seq(idx, indent)
        if _find_mapping_colon(content) >= 0:
            return parse_map(idx, indent)
        return _parse_scalar(content), idx + 1

    def parse_seq(idx, seq_indent):
        items = []
        while idx < len(tokens):
            indent, content = tokens[idx]
            if indent < seq_indent:
                break
            if indent > seq_indent:
                raise YamlError("Unexpected indentation inside sequence")
            if not (content == "-" or content.startswith("- ")):
                break
            rest = content[1:].strip()
            if not rest:
                idx += 1
                val, idx = parse_block(idx, seq_indent + 1)
                items.append(val)
                continue
            if rest.startswith("{") or rest.startswith("["):
                items.append(_parse_scalar(rest))
                idx += 1
                continue
            col = _find_mapping_colon(rest)
            if col >= 0:
                # Inline map entry starting on the "- " line
                item_indent = indent + 2
                key = str(_parse_scalar(rest[:col]))
                val_raw = rest[col + 1 :].strip()
                obj = {}
                idx += 1
                if val_raw:
                    obj[key] = _parse_scalar(val_raw)
                else:
                    if idx < len(tokens) and tokens[idx][0] >= item_indent:
                        sub, idx = parse_block(idx, item_indent)
                        obj[key] = sub
                    else:
                        obj[key] = None
                # Read remaining keys at item_indent
                while idx < len(tokens):
                    n_indent, n_content = tokens[idx]
                    if n_indent < item_indent:
                        break
                    if n_indent == item_indent and (n_content == "-" or n_content.startswith("- ")):
                        break
                    if n_indent > item_indent:
                        break
                    n_col = _find_mapping_colon(n_content)
                    if n_col < 0:
                        break
                    n_key = str(_parse_scalar(n_content[:n_col]))
                    n_val_raw = n_content[n_col + 1 :].strip()
                    idx += 1
                    if n_val_raw:
                        obj[n_key] = _parse_scalar(n_val_raw)
                    else:
                        if idx < len(tokens) and tokens[idx][0] > item_indent:
                            sub, idx = parse_block(idx, item_indent + 1)
                            obj[n_key] = sub
                        elif idx < len(tokens) and tokens[idx][0] == item_indent and tokens[idx][1].startswith("- "):
                            sub, idx = parse_seq(idx, item_indent)
                            obj[n_key] = sub
                        else:
                            obj[n_key] = None
                items.append(obj)
            else:
                items.append(_parse_scalar(rest))
                idx += 1
        return items, idx

    def parse_map(idx, map_indent):
        obj = {}
        while idx < len(tokens):
            indent, content = tokens[idx]
            if indent < map_indent:
                break
            if indent > map_indent:
                raise YamlError("Unexpected indentation inside mapping")
            if content == "-" or content.startswith("- "):
                break
            col = _find_mapping_colon(content)
            if col < 0:
                raise YamlError(f"Expected mapping key in line: {content}")
            key = str(_parse_scalar(content[:col]))
            val_raw = content[col + 1 :].strip()
            idx += 1
            if val_raw:
                obj[key] = _parse_scalar(val_raw)
            else:
                if idx < len(tokens) and tokens[idx][0] > map_indent:
                    sub, idx = parse_block(idx, map_indent + 1)
                    obj[key] = sub
                elif idx < len(tokens) and tokens[idx][0] == map_indent and (tokens[idx][1] == "-" or tokens[idx][1].startswith("- ")):
                    sub, idx = parse_seq(idx, map_indent)
                    obj[key] = sub
                else:
                    obj[key] = None
        return obj, idx

    result, _ = parse_block(0, 0)
    return result


def _needs_quotes(s):
    if not s:
        return True
    if s in _BOOL_TRUE or s in _BOOL_FALSE or s in _NULL_VALS:
        return True
    if _INT_RE.match(s) or _FLOAT_RE.match(s):
        return True
    if s[0] in (" ", "-", "?", ":", "{", "}", "[", "]", ",", "&", "*", "!", "|", ">", "'", '"', "%", "@", "`", "#"):
        return True
    if s[-1] in (" ", ":"):
        return True
    if any(ch in s for ch in ("\n", "\r", "\t", ": ", " #", '"', "'")):
        return True
    return False


def _dump_scalar(val):
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (int, float)):
        return str(val)
    s = str(val)
    if _needs_quotes(s):
        return json.dumps(s, ensure_ascii=False)
    return s


def dump_yaml(data, indent=0):
    """Serialize Python dicts/lists/scalars into clean Mihomo-compatible YAML."""
    pad = " " * indent
    if isinstance(data, dict):
        if not data:
            return "{}"
        lines = []
        for k, v in data.items():
            key_s = _dump_scalar(str(k))
            if isinstance(v, dict) and v:
                lines.append(f"{pad}{key_s}:")
                lines.append(dump_yaml(v, indent + 2))
            elif isinstance(v, list) and v:
                lines.append(f"{pad}{key_s}:")
                lines.append(dump_yaml(v, indent + 2))
            else:
                empty = "{}" if isinstance(v, dict) else "[]" if isinstance(v, list) else _dump_scalar(v)
                lines.append(f"{pad}{key_s}: {empty}")
        return "\n".join(lines)

    if isinstance(data, list):
        if not data:
            return "[]"
        lines = []
        for item in data:
            if isinstance(item, dict) and item:
                items = list(item.items())
                first_k, first_v = items[0]
                fk_s = _dump_scalar(str(first_k))
                if isinstance(first_v, (dict, list)) and first_v:
                    lines.append(f"{pad}- {fk_s}:")
                    lines.append(dump_yaml(first_v, indent + 4))
                else:
                    fv_s = "{}" if isinstance(first_v, dict) else "[]" if isinstance(first_v, list) else _dump_scalar(first_v)
                    lines.append(f"{pad}- {fk_s}: {fv_s}")
                for k, v in items[1:]:
                    k_s = _dump_scalar(str(k))
                    if isinstance(v, (dict, list)) and v:
                        lines.append(f"{pad}  {k_s}:")
                        lines.append(dump_yaml(v, indent + 4))
                    else:
                        v_s = "{}" if isinstance(v, dict) else "[]" if isinstance(v, list) else _dump_scalar(v)
                        lines.append(f"{pad}  {k_s}: {v_s}")
            elif isinstance(item, list) and item:
                lines.append(f"{pad}-")
                lines.append(dump_yaml(item, indent + 2))
            else:
                lines.append(f"{pad}- {_dump_scalar(item)}")
        return "\n".join(lines)

    return f"{pad}{_dump_scalar(data)}"
