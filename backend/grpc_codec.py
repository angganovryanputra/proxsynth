"""Pure gRPC / gRPC-Web framing, protobuf wire preview and log summary helpers.

All helpers are defensive: malformed, truncated, or arbitrary binary input is
handled without raising.  Outputs are JSON-serializable and bounded in size so
raw binary payloads are never stored verbatim in traffic logs.
"""

from __future__ import annotations

import base64
import json
from typing import Any, Dict, List, Mapping, Optional, Tuple

_GRPC_META_KEYS = (
    "grpc-status",
    "grpc-message",
    "grpc-status-details-bin",
    "grpc-encoding",
    "grpc-accept-encoding",
    "content-type",
    "te",
)
_STRING_PREVIEW_CAP = 120
_DETAILS_PREVIEW_CAP = 256
_LOG_SUMMARY_CHAR_CAP = 8000
_SUMMARY_MAX_FRAMES = 16
_LOG_SUMMARY_MAX_FRAMES = 4


def is_grpc_content_type(ct: Any) -> bool:
    """True for application/grpc, grpc+proto, grpc-web, grpc-web-text etc."""
    try:
        return "application/grpc" in str(ct or "").lower()
    except Exception:
        return False


def _to_bytes(data: Any) -> bytes:
    try:
        if isinstance(data, (bytes, bytearray, memoryview)):
            return bytes(data)
        if isinstance(data, str):
            return data.encode("utf-8", "replace")
    except Exception:
        pass
    return b""


def _read_varint(data: bytes, offset: int) -> Tuple[Optional[int], int]:
    result = 0
    shift = 0
    for _ in range(10):
        if offset >= len(data):
            return None, offset
        byte = data[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, offset
        shift += 7
    return None, offset


def _printable_text(raw: bytes) -> Optional[str]:
    if not raw:
        return ""
    try:
        text = raw.decode("utf-8")
    except Exception:
        return None
    if not text:
        return ""
    for ch in text:
        if ch in "\t\r\n":
            continue
        if not ch.isprintable():
            return None
    if len(text) > _STRING_PREVIEW_CAP:
        return text[:_STRING_PREVIEW_CAP] + "..."
    return text


def decode_protobuf_preview(
    data: bytes,
    max_fields: int = 12,
    max_depth: int = 0,
) -> List[Dict[str, Any]]:
    """Heuristic protobuf wire-format preview (never raises, bounded work)."""
    fields: List[Dict[str, Any]] = []
    raw = _to_bytes(data)
    if not raw or max_fields <= 0:
        return fields
    offset = 0
    try:
        while offset < len(raw) and len(fields) < max_fields:
            tag, offset = _read_varint(raw, offset)
            if tag is None or tag <= 0:
                break
            field_num = tag >> 3
            wire_type = tag & 0x07
            if field_num <= 0 or field_num > 536870911:
                break
            if wire_type == 0:
                value, offset = _read_varint(raw, offset)
                if value is None:
                    break
                value_preview: Any = value
            elif wire_type == 1:
                if offset + 8 > len(raw):
                    break
                value_preview = "0x" + raw[offset:offset + 8].hex()
                offset += 8
            elif wire_type == 2:
                length, offset = _read_varint(raw, offset)
                if length is None or length < 0 or offset + length > len(raw):
                    break
                chunk = raw[offset:offset + length]
                offset += length
                text = _printable_text(chunk)
                if text is not None:
                    value_preview = text
                elif max_depth < 1:
                    nested = decode_protobuf_preview(chunk, max_fields=min(6, max_fields), max_depth=max_depth + 1)
                    if nested:
                        value_preview = {"nested": nested}
                    else:
                        value_preview = "0x" + chunk[:24].hex()
                else:
                    value_preview = "0x" + chunk[:24].hex()
            elif wire_type == 5:
                if offset + 4 > len(raw):
                    break
                value_preview = "0x" + raw[offset:offset + 4].hex()
                offset += 4
            else:
                # Groups (3/4) and reserved wire types (6/7) are unsupported.
                break
            fields.append({
                "field": field_num,
                "wire_type": wire_type,
                "value_preview": value_preview,
            })
    except Exception:
        pass
    return fields


def parse_grpc_frames(
    data: bytes,
    max_frames: int = 32,
    max_total: int = 2_000_000,
) -> List[Dict[str, Any]]:
    """Parses gRPC length-prefixed frames (1-byte flag + 4-byte BE length + payload)."""
    frames: List[Dict[str, Any]] = []
    raw = _to_bytes(data)
    if not raw:
        return frames
    total = len(raw)
    offset = 0
    index = 0
    processed = 0
    iterations = 0
    max_iterations = max(1, int(max_frames)) * 2 + 2
    valid_count = 0
    try:
        while offset < total and valid_count < max_frames and iterations < max_iterations:
            iterations += 1
            if total - offset < 5:
                frames.append({
                    "index": index,
                    "truncated": True,
                    "compressed": False,
                    "length": max(0, total - offset),
                    "preview_hex": raw[offset:offset + 96].hex(),
                    "protobuf": [],
                })
                break
            compressed = raw[offset] != 0
            length = int.from_bytes(raw[offset + 1:offset + 5], "big")
            offset += 5
            if length > max_total:
                # Oversized frame: skip its payload when present within the buffer.
                frames.append({
                    "index": index,
                    "compressed": compressed,
                    "length": length,
                    "preview_hex": "",
                    "protobuf": [],
                    "oversized": True,
                    "skipped": True,
                })
                index += 1
                if offset + length <= total:
                    offset += length
                    continue
                break
            if processed + length > max_total:
                frames.append({
                    "index": index,
                    "truncated": True,
                    "compressed": compressed,
                    "length": length,
                    "preview_hex": raw[offset:offset + 96].hex(),
                    "protobuf": [],
                    "note": "max_total_exceeded",
                })
                break
            if offset + length > total:
                frames.append({
                    "index": index,
                    "truncated": True,
                    "compressed": compressed,
                    "length": length,
                    "preview_hex": raw[offset:offset + 96].hex(),
                    "protobuf": [],
                })
                break
            payload = raw[offset:offset + length]
            offset += length
            processed += 5 + length
            frames.append({
                "index": index,
                "compressed": compressed,
                "length": length,
                "preview_hex": payload[:96].hex(),
                "protobuf": decode_protobuf_preview(payload, max_fields=12),
            })
            index += 1
            valid_count += 1
    except Exception:
        pass
    return frames


def _looks_like_base64_text(raw: bytes) -> bool:
    if not raw:
        return False
    try:
        text = raw.decode("ascii")
    except Exception:
        return False
    stripped = "".join(ch for ch in text if not ch.isspace())
    if not stripped:
        return False
    if stripped.lower().startswith("data:"):
        return True
    allowed = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
    if any(ch not in allowed for ch in stripped):
        return False
    return len(stripped) >= 4 and len(stripped) % 4 == 0


def parse_grpc_web_body(body: bytes, content_type: str = "") -> bytes:
    """Decodes gRPC-Web text (base64, optionally ``data:`` framed) best-effort."""
    try:
        raw = _to_bytes(body)
        if not raw:
            return raw
        ct = str(content_type or "").lower()
        if "grpc-web-text" not in ct and not _looks_like_base64_text(raw):
            return raw
        text = raw.decode("ascii", errors="ignore")
        parts: List[str] = []
        for line in text.replace("\r", "\n").split("\n"):
            line = line.strip()
            if not line:
                continue
            if line.lower().startswith("data:"):
                line = line[5:].strip()
            if line:
                parts.append(line)
        joined = "".join(parts)
        filtered = "".join(ch for ch in joined if ch.isalnum() or ch in "+/=")
        if not filtered:
            return raw
        pad = (-len(filtered)) % 4
        filtered += "=" * pad
        try:
            return base64.b64decode(filtered, validate=False)
        except Exception:
            return raw
    except Exception:
        try:
            return bytes(body) if isinstance(body, (bytes, bytearray, memoryview)) else b""
        except Exception:
            return b""


def _iter_header_items(headers: Any) -> List[Tuple[str, Any]]:
    items: List[Tuple[str, Any]] = []
    if headers is None:
        return items
    try:
        if isinstance(headers, Mapping):
            for k, v in headers.items():
                items.append((str(k), v))
            return items
        raw_items = getattr(headers, "raw", None)
        if raw_items is not None and hasattr(raw_items, "__iter__"):
            for pair in raw_items:
                if isinstance(pair, (list, tuple)) and len(pair) == 2:
                    items.append((_decode_header_str(pair[0]), pair[1]))
            if items:
                return items
        items_attr = getattr(headers, "items", None)
        if callable(items_attr):
            for k, v in items_attr():
                items.append((str(k), v))
            return items
        if isinstance(headers, (list, tuple)):
            for pair in headers:
                if isinstance(pair, (list, tuple)) and len(pair) == 2:
                    items.append((_decode_header_str(pair[0]), pair[1]))
    except Exception:
        pass
    return items


def _decode_header_str(value: Any) -> str:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("latin-1", "replace")
    return str(value)


def _decode_header_value(value: Any) -> str:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "replace")
    return str(value)


def extract_grpc_metadata(
    headers: Optional[Mapping[str, Any]],
    trailers: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Case-insensitive extraction of gRPC metadata; trailers override headers."""
    out: Dict[str, Any] = {}

    def _apply(source: Any) -> None:
        for key, value in _iter_header_items(source):
            low = key.strip().lower()
            if low not in _GRPC_META_KEYS:
                continue
            if low == "grpc-status-details-bin":
                if isinstance(value, (bytes, bytearray, memoryview)):
                    encoded = base64.b64encode(bytes(value)).decode("ascii")
                else:
                    encoded = _decode_header_value(value).strip()
                out[low] = {
                    "preview": encoded[:_DETAILS_PREVIEW_CAP],
                    "truncated": len(encoded) > _DETAILS_PREVIEW_CAP,
                    "length": len(encoded),
                }
            else:
                out[low] = _decode_header_value(value).strip()

    _apply(headers)
    _apply(trailers)
    return out


def _frame_counts(frames: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], int]:
    valid = [
        f for f in frames
        if not f.get("truncated") and not f.get("skipped") and not f.get("oversized")
    ]
    return valid, len(valid)


def summarize_grpc(
    headers: Optional[Mapping[str, Any]],
    body: bytes,
    trailers: Optional[Mapping[str, Any]] = None,
    content_type: str = "",
) -> Dict[str, Any]:
    """Builds a bounded, JSON-serializable gRPC/gRPC-Web summary for logging."""
    try:
        combined = extract_grpc_metadata(headers, trailers)
    except Exception:
        combined = {}
    ct = str(content_type or "").strip()
    if not ct:
        ct = str(combined.get("content-type") or "").strip()
    protocol = "GRPC_WEB" if "grpc-web" in ct.lower() else "GRPC"
    body_bytes = _to_bytes(body)
    if protocol == "GRPC_WEB" or "grpc-web-text" in ct.lower():
        body_bytes = parse_grpc_web_body(body_bytes, ct)
    frames = parse_grpc_frames(body_bytes)
    valid_frames, frame_count = _frame_counts(frames)
    try:
        trailer_meta = extract_grpc_metadata(trailers, None)
    except Exception:
        trailer_meta = {}
    return {
        "protocol": protocol,
        "grpc_status": combined.get("grpc-status"),
        "grpc_message": combined.get("grpc-message"),
        "frame_count": frame_count,
        "stream": frame_count > 1,
        "frames": frames[:_SUMMARY_MAX_FRAMES],
        "trailers": trailer_meta,
        "bytes": len(body_bytes),
        "content_type": ct,
    }


def format_grpc_log_summary(summary: Dict[str, Any]) -> str:
    """Compact JSON log representation of a gRPC summary (bounded size)."""
    try:
        summary = summary if isinstance(summary, dict) else {}
        frames = list(summary.get("frames") or [])[:_LOG_SUMMARY_MAX_FRAMES]
        trailers = summary.get("trailers")
        if not isinstance(trailers, dict):
            trailers = {}
        core: Dict[str, Any] = {
            "protocol": summary.get("protocol", "GRPC"),
            "grpc_status": summary.get("grpc_status"),
            "grpc_message": summary.get("grpc_message"),
            "frame_count": int(summary.get("frame_count") or 0),
            "stream": bool(summary.get("stream", False)),
            "bytes": int(summary.get("bytes") or 0),
            "content_type": str(summary.get("content_type") or ""),
            "trailers": trailers,
            "frames": frames,
        }
        text = json.dumps(core, separators=(",", ":"), ensure_ascii=False, default=str)
        while len(text) > _LOG_SUMMARY_CHAR_CAP and core["frames"]:
            core["frames"] = core["frames"][:-1]
            text = json.dumps(core, separators=(",", ":"), ensure_ascii=False, default=str)
        if len(text) > _LOG_SUMMARY_CHAR_CAP:
            slim = {
                "protocol": core["protocol"],
                "grpc_status": core["grpc_status"],
                "grpc_message": str(core["grpc_message"] or "")[:200],
                "frame_count": core["frame_count"],
                "stream": core["stream"],
                "bytes": core["bytes"],
                "content_type": core["content_type"][:120],
                "trailers": {str(k)[:64]: str(v)[:200] for k, v in (core["trailers"] or {}).items()},
                "frames": [],
            }
            text = json.dumps(slim, separators=(",", ":"), ensure_ascii=False, default=str)
        return text
    except Exception:
        return json.dumps({"protocol": "GRPC", "frame_count": 0, "frames": []}, separators=(",", ":"))
