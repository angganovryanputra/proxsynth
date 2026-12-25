"""Tests for HTTP/2 (outbound + opt-in proxy MITM/H2C) and gRPC framing/trailers."""

import asyncio
import base64
import json
import os
import socket
import ssl
import time
import unittest
import uuid
from pathlib import Path
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

import backend.app as app_module
from backend import forward_proxy as fp
from backend import grpc_codec as gc
from backend import http2_support as h2s
from backend.database import (
    EngagementAuditLog,
    EngagementScope,
    Finding,
    HttpLog,
    Project,
    ProjectHeader,
    SessionLocal,
)

ROOT = Path(__file__).resolve().parents[1]
INDEX_HTML = ROOT / "frontend" / "index.html"


def _free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _max_http_log_id() -> int:
    db = SessionLocal()
    try:
        last = db.query(HttpLog).order_by(HttpLog.id.desc()).first()
        return last.id if last else 0
    finally:
        db.close()


def _delete_logs_after(max_id: int) -> None:
    db = SessionLocal()
    try:
        log_ids = [r[0] for r in db.query(HttpLog.id).filter(HttpLog.id > max_id).all()]
        if log_ids:
            db.query(Finding).filter(Finding.log_id.in_(log_ids)).delete(synchronize_session=False)
        db.query(HttpLog).filter(HttpLog.id > max_id).delete(synchronize_session=False)
        db.commit()
    finally:
        db.close()


def _cleanup_project(project: str) -> None:
    from sqlalchemy import select
    from backend.database import Base

    db = SessionLocal()
    try:
        tables = Base.metadata.tables
        log_ids = [
            r[0] for r in db.execute(
                select(tables["http_logs"].c.id).where(tables["http_logs"].c.project == project)
            ).all()
        ]
        for name in ("findings", "agent_command_logs", "captured_payloads", "testing_hypotheses"):
            t = tables[name]
            if log_ids and "log_id" in t.columns:
                db.execute(t.delete().where(t.c.log_id.in_(log_ids)))
            if "project" in t.columns:
                db.execute(t.delete().where(t.c.project == project))
        asset_ids = [
            r[0] for r in db.execute(
                select(tables["target_assets"].c.id).where(tables["target_assets"].c.project == project)
            ).all()
        ]
        if asset_ids:
            for child in ("target_endpoints", "target_services"):
                ct = tables[child]
                db.execute(ct.delete().where(ct.c.asset_id.in_(asset_ids)))
        for t in tables.values():
            if t.name == "projects" or "project" not in t.columns:
                continue
            db.execute(t.delete().where(t.c.project == project))
        db.execute(tables["projects"].delete().where(tables["projects"].c.name == project))
        db.commit()
    except Exception:
        db.rollback()
    finally:
        db.close()


def _latest_log(project: str = None):
    db = SessionLocal()
    try:
        q = db.query(HttpLog)
        if project:
            q = q.filter(HttpLog.project == project)
        return q.order_by(HttpLog.id.desc()).first()
    finally:
        db.close()


def _wait_for_log(project: str = None, timeout: float = 4.0, after_id: int = 0):
    import time
    deadline = time.time() + timeout
    while time.time() < deadline:
        log = _latest_log(project)
        if log is not None and log.id > after_id:
            return log
        time.sleep(0.05)
    return None


async def _await_log(project: str = None, after_id: int = 0, timeout: float = 4.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        log = _latest_log(project)
        if log is not None and log.id > after_id:
            return log
        await asyncio.sleep(0.05)
    return None


def _grpc_frame(payload: bytes, compressed: bool = False) -> bytes:
    return bytes([1 if compressed else 0]) + len(payload).to_bytes(4, "big") + payload


def _protobuf_varint(value: int) -> bytes:
    out = bytearray()
    while True:
        b = value & 0x7F
        value >>= 7
        if value:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _sample_protobuf() -> bytes:
    # field 1 varint 150, field 2 string "hello", field 3 nested message {1: 7}
    nested = b"\x08\x07"
    return (
        b"\x08" + _protobuf_varint(150)
        + b"\x12\x05hello"
        + b"\x1a" + bytes([len(nested)]) + nested
    )


async def _h2_exchange(proxy_port: int, headers, chunks, stream_id: int = 1):
    """Sends H2 HEADERS + optional DATA chunks while pumping WINDOW_UPDATEs, returns response state."""
    from h2.connection import H2Connection
    from h2.config import H2Configuration
    from h2.events import (
        ResponseReceived, DataReceived, TrailersReceived, StreamEnded, StreamReset, WindowUpdated,
    )

    reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
    conn = H2Connection(config=H2Configuration(client_side=True, header_encoding="utf-8"))
    conn.initiate_connection()
    writer.write(conn.data_to_send())
    await writer.drain()
    state = {
        "headers": {},
        "trailers": {},
        "data": bytearray(),
        "done": False,
        "window_updates": 0,
        "sent": 0,
    }

    def handle(events):
        for ev in events:
            if isinstance(ev, ResponseReceived):
                state["headers"].update(dict(ev.headers))
            elif isinstance(ev, DataReceived):
                state["data"].extend(ev.data)
                if getattr(ev, "flow_controlled_length", 0):
                    conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
            elif isinstance(ev, TrailersReceived):
                state["trailers"].update(dict(ev.headers))
            elif isinstance(ev, (StreamEnded, StreamReset)):
                state["done"] = True
            elif isinstance(ev, WindowUpdated):
                state["window_updates"] += 1

    async def flush():
        out = conn.data_to_send()
        if out:
            writer.write(out)
            await writer.drain()

    try:
        conn.send_headers(stream_id, list(headers), end_stream=not chunks)
        await flush()
        for idx, chunk in enumerate(chunks):
            guard = 0
            while conn.local_flow_control_window(stream_id) < len(chunk) and guard < 100:
                guard += 1
                try:
                    incoming = await asyncio.wait_for(reader.read(65536), timeout=2.0)
                except asyncio.TimeoutError:
                    break
                if not incoming:
                    break
                handle(conn.receive_data(incoming))
                await flush()
            conn.send_data(stream_id, chunk, end_stream=(idx == len(chunks) - 1))
            state["sent"] += len(chunk)
            await flush()
            await asyncio.sleep(0.01)
            while True:
                try:
                    incoming = await asyncio.wait_for(reader.read(65536), timeout=0.05)
                except asyncio.TimeoutError:
                    break
                if not incoming:
                    break
                handle(conn.receive_data(incoming))
                await flush()
        deadline = time.time() + 5.0
        while not state["done"] and time.time() < deadline:
            try:
                incoming = await asyncio.wait_for(reader.read(65536), timeout=1.0)
            except asyncio.TimeoutError:
                break
            if not incoming:
                break
            handle(conn.receive_data(incoming))
            await flush()
        return state
    finally:
        try:
            writer.close()
        except Exception:
            pass


class _EnvMixin:
    ENV_KEYS = (
        "PROXSYNTH_HTTP2",
        "PROXSYNTH_HTTP2_MITM",
        "PROXSYNTH_H2_MAX_BODY_SIZE",
        "PROXSYNTH_MAX_BODY_SIZE",
    )

    def setUp(self):
        self._saved_env = {k: os.environ.get(k) for k in self.ENV_KEYS}
        for k in self.ENV_KEYS:
            os.environ.pop(k, None)
        self._max_log_id = _max_http_log_id()

    def tearDown(self):
        for k, v in self._saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        _delete_logs_after(self._max_log_id)


class Http2SupportTests(_EnvMixin, unittest.TestCase):
    def test_availability_and_default_flags(self):
        self.assertIsInstance(h2s.h2_available(), bool)
        if h2s.h2_available():
            self.assertTrue(h2s.http2_outbound_enabled())
        self.assertFalse(h2s.proxy_http2_enabled())
        self.assertEqual(h2s.alpn_protocols(), ["http/1.1"])
        kwargs = h2s.httpx_client_kwargs()
        self.assertEqual(kwargs.get("http2"), bool(h2s.h2_available()))
        merged = h2s.httpx_client_kwargs({"verify": False, "timeout": 5.0})
        self.assertFalse(merged["verify"])
        self.assertEqual(merged["timeout"], 5.0)
        self.assertIn("http2", merged)

    def test_env_flags_toggle_outbound_and_proxy_mitm(self):
        for falsy in ("0", "false", "FALSE", "no", "off"):
            os.environ["PROXSYNTH_HTTP2"] = falsy
            self.assertFalse(h2s.http2_outbound_enabled())
            self.assertFalse(h2s.httpx_client_kwargs()["http2"])
        os.environ["PROXSYNTH_HTTP2"] = "1"
        if h2s.h2_available():
            self.assertTrue(h2s.http2_outbound_enabled())
        os.environ.pop("PROXSYNTH_HTTP2", None)
        for truthy in ("1", "true", "yes", "on"):
            os.environ["PROXSYNTH_HTTP2_MITM"] = truthy
            self.assertEqual(h2s.proxy_http2_enabled(), h2s.h2_available())
        os.environ["PROXSYNTH_HTTP2_MITM"] = "0"
        self.assertFalse(h2s.proxy_http2_enabled())

    def test_alpn_protocols_when_mitm_enabled(self):
        os.environ["PROXSYNTH_HTTP2_MITM"] = "1"
        if h2s.h2_available():
            self.assertEqual(h2s.alpn_protocols(), ["h2", "http/1.1"])
        else:
            self.assertEqual(h2s.alpn_protocols(), ["http/1.1"])

    def test_proxy_capabilities_default_preserved(self):
        caps = fp.get_proxy_capabilities()
        self.assertEqual(caps["status"], "success")
        self.assertEqual(caps["http_version"], "HTTP/1.1")
        self.assertIn("http2", caps)
        self.assertIn("available", caps["http2"])
        self.assertFalse(caps["http2"]["enabled"])
        self.assertEqual(caps["http2"]["alpn_protocols"], ["http/1.1"])
        self.assertFalse(caps["http2_mitm_enabled"])
        self.assertFalse(caps["http2"]["http2_mitm_enabled"])
        self.assertTrue(caps["grpc_detection"])
        self.assertTrue(caps["http2"]["grpc_detection"])
        self.assertTrue(caps["http2"]["grpc_framing"])

        os.environ["PROXSYNTH_HTTP2_MITM"] = "1"
        caps_on = fp.get_proxy_capabilities()
        self.assertEqual(caps_on["http2"]["enabled"], h2s.h2_available())
        self.assertEqual(caps_on["http2_mitm_enabled"], h2s.h2_available())
        if h2s.h2_available():
            self.assertEqual(caps_on["http2"]["alpn_protocols"], ["h2", "http/1.1"])

    def test_h2_body_limit_env_fallback_and_trailer_sanitizer(self):
        self.assertEqual(fp._h2_max_request_body(), 10 * 1024 * 1024)
        os.environ["PROXSYNTH_MAX_BODY_SIZE"] = "2048"
        self.assertEqual(fp._h2_max_request_body(), 2048)
        for invalid in ("not-a-number", "0", "-5", ""):
            os.environ["PROXSYNTH_H2_MAX_BODY_SIZE"] = invalid
            self.assertEqual(fp._h2_max_request_body(), 2048, invalid)
        os.environ["PROXSYNTH_H2_MAX_BODY_SIZE"] = "4096"
        self.assertEqual(fp._h2_max_request_body(), 4096)
        os.environ.pop("PROXSYNTH_H2_MAX_BODY_SIZE", None)
        os.environ.pop("PROXSYNTH_MAX_BODY_SIZE", None)
        self.assertEqual(fp._h2_max_request_body(), 10 * 1024 * 1024)

        sanitized = fp._h2_sanitize_trailers({
            "grpc-status": "0",
            "x-custom-trailer": "ok",
            "grpc-message": "line1\r\nline2",
            "Connection": "keep-alive",
            "Transfer-Encoding": "chunked",
            "content-length": "5",
            "host": "example.test",
            ":path": "/leak",
            "Bad Name": "nope",
            "UPPER": "rejected",
            "grpc-encoding": "gzip",
        })
        self.assertEqual(sanitized, {
            "grpc-status": "0",
            "x-custom-trailer": "ok",
            "grpc-message": "line1 line2",
            "grpc-encoding": "gzip",
        })

    def test_response_http_version_and_trailer_helper(self):
        class Resp:
            def __init__(self, hv=None, ext=None, include_attr=True):
                if include_attr:
                    self.http_version = hv
                self.extensions = ext if ext is not None else {}

        self.assertEqual(h2s.response_http_version(Resp("HTTP/2")), "HTTP/2")
        self.assertEqual(h2s.response_http_version(Resp("HTTP/2.0")), "HTTP/2")
        self.assertEqual(h2s.response_http_version(Resp("HTTP/1.1")), "HTTP/1.1")
        self.assertEqual(h2s.response_http_version(Resp(None, {"http_version": b"HTTP/2"})), "HTTP/2")
        self.assertEqual(h2s.response_http_version(Resp(None, {})), "HTTP/1.1")

        r_list = Resp("HTTP/2", {"httpcore.trailers": [(b"grpc-status", b"0"), (b"grpc-message", b"OK")]})
        self.assertEqual(h2s.get_response_trailers(r_list), {"grpc-status": "0", "grpc-message": "OK"})
        r_dict = Resp("HTTP/2", {"http2.trailers": {"grpc-status": "0"}})
        self.assertEqual(h2s.get_response_trailers(r_dict), {"grpc-status": "0"})
        r_raw = Resp("HTTP/2", {"trailers": b"grpc-status: 0\r\nx-tr: done\r\n"})
        self.assertEqual(h2s.get_response_trailers(r_raw), {"grpc-status": "0", "x-tr": "done"})
        r_bytes = Resp("HTTP/2", {"trailers": b"grpc-status: 0\r\n"})
        self.assertEqual(h2s.get_response_trailers(r_bytes), {"grpc-status": "0"})
        self.assertEqual(h2s.get_response_trailers(Resp("HTTP/1.1", {})), {})
        self.assertEqual(h2s.get_response_trailers(None), {})

        # httpx.Headers-like object
        class HeadersLike:
            raw = [(b"grpc-status", b"0")]

            def items(self):
                return [("grpc-status", "0")]

        self.assertEqual(h2s.get_response_trailers(Resp("HTTP/2", {"trailers": HeadersLike()})), {"grpc-status": "0"})


class GrpcCodecTests(_EnvMixin, unittest.TestCase):
    def test_is_grpc_content_type(self):
        for ct in (
            "application/grpc",
            "application/grpc+proto",
            "application/grpc-web",
            "application/grpc-web-text",
            "APPLICATION/GRPC+JSON",
        ):
            self.assertTrue(gc.is_grpc_content_type(ct), ct)
        for ct in ("application/json", "text/plain", "", None):
            self.assertFalse(gc.is_grpc_content_type(ct))

    def test_decode_protobuf_preview_wire_types_nested_and_malformed(self):
        payload = _sample_protobuf()
        fields = gc.decode_protobuf_preview(payload)
        self.assertEqual(len(fields), 3)
        self.assertEqual(fields[0]["field"], 1)
        self.assertEqual(fields[0]["wire_type"], 0)
        self.assertEqual(fields[0]["value_preview"], 150)
        self.assertEqual(fields[1]["field"], 2)
        self.assertEqual(fields[1]["wire_type"], 2)
        self.assertEqual(fields[1]["value_preview"], "hello")
        self.assertEqual(fields[2]["field"], 3)
        self.assertEqual(fields[2]["value_preview"], {"nested": [{"field": 1, "wire_type": 0, "value_preview": 7}]})

        fixed = b"\x09" + b"\x01" * 8 + b"\x15" + b"\x02" * 4
        fixed_fields = gc.decode_protobuf_preview(fixed)
        self.assertEqual(len(fixed_fields), 2)
        self.assertEqual(fixed_fields[0]["wire_type"], 1)
        self.assertTrue(fixed_fields[0]["value_preview"].startswith("0x"))
        self.assertEqual(fixed_fields[1]["wire_type"], 5)
        self.assertTrue(fixed_fields[1]["value_preview"].startswith("0x"))

        # Malformed / truncated input never raises and stops cleanly
        for bad in (b"", b"\x08", b"\x12\x05abc", b"\xff" * 16, b"\x0e\x01", b"\x00\x01"):
            result = gc.decode_protobuf_preview(bad)
            self.assertIsInstance(result, list)
        self.assertEqual(gc.decode_protobuf_preview(b"\x08")[:0], [])
        binary = b"\x12\x04\xff\xfe\xfd\xfc"
        preview = gc.decode_protobuf_preview(binary)
        self.assertEqual(len(preview), 1)
        self.assertIn("0x", str(preview[0]["value_preview"]))

    def test_parse_grpc_frames_unary_multi_and_safe_on_malformed(self):
        payload = _sample_protobuf()
        frame = _grpc_frame(payload)
        frames = gc.parse_grpc_frames(frame)
        self.assertEqual(len(frames), 1)
        self.assertEqual(frames[0]["index"], 0)
        self.assertFalse(frames[0]["compressed"])
        self.assertEqual(frames[0]["length"], len(payload))
        self.assertEqual(frames[0]["preview_hex"], payload[:96].hex())
        self.assertEqual(frames[0]["protobuf"][0]["value_preview"], 150)

        multi = _grpc_frame(b"\x08\x01") + _grpc_frame(b"\x08\x02", compressed=True)
        frames2 = gc.parse_grpc_frames(multi)
        self.assertEqual([f["index"] for f in frames2], [0, 1])
        self.assertFalse(frames2[0]["compressed"])
        self.assertTrue(frames2[1]["compressed"])
        self.assertEqual(frames2[1]["length"], 2)

        # Empty / garbage / truncated header
        self.assertEqual(gc.parse_grpc_frames(b""), [])
        garbage = b"\x00\x00"
        gf = gc.parse_grpc_frames(garbage)
        self.assertTrue(gf and gf[0].get("truncated") is True)

        # Truncated payload
        truncated = b"\x00\x00\x00\x00\x10" + b"abc"
        tf = gc.parse_grpc_frames(truncated)
        self.assertTrue(tf[0].get("truncated"))

        # Oversized frame is skipped, subsequent valid frame is still parsed
        big_frame = _grpc_frame(payload)  # payload 14 bytes > max_total=10 below
        small_frame = _grpc_frame(b"\x08\x01")
        frames3 = gc.parse_grpc_frames(big_frame + small_frame, max_total=10)
        self.assertTrue(frames3[0].get("oversized"))
        self.assertTrue(frames3[0].get("skipped"))
        self.assertEqual(len(frames3), 2)
        self.assertEqual(frames3[1]["length"], 2)

        # Oversized frame declaring more bytes than present stops safely
        huge = b"\x00\x7f\xff\xff\xff" + frame
        frames_huge = gc.parse_grpc_frames(huge)
        self.assertTrue(frames_huge and frames_huge[0].get("oversized"))
        self.assertEqual(len(frames_huge), 1)

        # Cap max_frames
        many = b"".join(_grpc_frame(b"\x08\x01") for _ in range(40))
        capped = gc.parse_grpc_frames(many, max_frames=8)
        valid = [f for f in capped if not f.get("truncated") and not f.get("skipped")]
        self.assertEqual(len(valid), 8)

    def test_grpc_web_text_body_decoding(self):
        payload = _sample_protobuf()
        raw = _grpc_frame(payload)
        b64 = base64.b64encode(raw)
        self.assertEqual(gc.parse_grpc_web_body(b64, "application/grpc-web-text"), raw)
        data_lines = b"data: " + b64[:8] + b"\r\n\r\ndata: " + b64[8:] + b"\r\n"
        self.assertEqual(gc.parse_grpc_web_body(data_lines, "application/grpc-web-text"), raw)
        # Auto-detect base64 text even without grpc-web-text content-type
        self.assertEqual(gc.parse_grpc_web_body(b64, "application/grpc-web+proto"), raw)
        # Raw binary body passes through untouched
        self.assertEqual(gc.parse_grpc_web_body(raw, "application/grpc-web"), raw)
        for bad in (b"", b"!!!not-base64!!!", b"\xff\xfe\x00"):
            self.assertIsInstance(gc.parse_grpc_web_body(bad, "application/grpc-web-text"), bytes)

    def test_extract_grpc_metadata_and_trailers_precedence(self):
        headers = {
            "Content-Type": "application/grpc",
            "Grpc-Encoding": "gzip",
            "TE": "trailers",
            "grpc-status": "1",
            "grpc-message": "from-header",
            "grpc-status-details-bin": b"\x08\x01\x12\x00",
            "X-Other": "ignored",
        }
        trailers = {"grpc-status": "0", "Grpc-Message": "OK", "grpc-status-details-bin": "AQID"}
        meta = gc.extract_grpc_metadata(headers, trailers)
        self.assertEqual(meta["grpc-status"], "0")
        self.assertEqual(meta["grpc-message"], "OK")
        self.assertEqual(meta["content-type"], "application/grpc")
        self.assertEqual(meta["grpc-encoding"], "gzip")
        self.assertEqual(meta["te"], "trailers")
        self.assertNotIn("x-other", meta)
        details = meta["grpc-status-details-bin"]
        self.assertEqual(details["preview"], "AQID")
        self.assertFalse(details["truncated"])
        self.assertEqual(details["length"], 4)
        only_header = gc.extract_grpc_metadata(headers)
        self.assertEqual(only_header["grpc-status"], "1")
        self.assertTrue(only_header["grpc-status-details-bin"]["preview"])

    def test_summarize_grpc_and_format_log_summary(self):
        payload = _sample_protobuf()
        body = _grpc_frame(payload) + _grpc_frame(b"\x08\x02", compressed=True)
        headers = {"Content-Type": "application/grpc", "grpc-status": "9"}
        trailers = {"grpc-status": "0", "grpc-message": "OK", "grpc-status-details-bin": "AQID"}
        summary = gc.summarize_grpc(headers, body, trailers)
        self.assertEqual(summary["protocol"], "GRPC")
        self.assertEqual(summary["grpc_status"], "0")
        self.assertEqual(summary["grpc_message"], "OK")
        self.assertEqual(summary["frame_count"], 2)
        self.assertTrue(summary["stream"])
        self.assertEqual(summary["bytes"], len(body))
        self.assertEqual(summary["content_type"], "application/grpc")
        self.assertEqual(summary["trailers"]["grpc-status"], "0")
        self.assertEqual(len(summary["frames"]), 2)
        json.dumps(summary, default=str)

        unary = gc.summarize_grpc(headers, _grpc_frame(payload), trailers)
        self.assertEqual(unary["frame_count"], 1)
        self.assertFalse(unary["stream"])

        # gRPC-Web text body decoded before frame parsing
        b64_body = base64.b64encode(_grpc_frame(payload))
        web = gc.summarize_grpc({"Content-Type": "application/grpc-web-text"}, b64_body, None)
        self.assertEqual(web["protocol"], "GRPC_WEB")
        self.assertEqual(web["frame_count"], 1)
        self.assertEqual(web["bytes"], len(_grpc_frame(payload)))

        # Malformed / empty never raises
        empty = gc.summarize_grpc(None, b"", None)
        self.assertEqual(empty["frame_count"], 0)
        self.assertFalse(empty["stream"])
        garbage = gc.summarize_grpc({"content-type": "application/grpc"}, b"\xff" * 64)
        self.assertEqual(garbage["frame_count"], 0)

        log_text = gc.format_grpc_log_summary(summary)
        parsed = json.loads(log_text)
        self.assertEqual(parsed["grpc_status"], "0")
        self.assertEqual(parsed["frame_count"], 2)
        self.assertIn("grpc-status", parsed["trailers"])
        self.assertLessEqual(len(log_text), 8000)

        huge_frames = [{"index": i, "preview_hex": "ab" * 96, "protobuf": [{"field": 1, "value_preview": "x" * 120}]} for i in range(20)]
        huge_summary = dict(summary)
        huge_summary["frames"] = huge_frames
        huge_text = gc.format_grpc_log_summary(huge_summary)
        self.assertLessEqual(len(huge_text), 8000)
        json.loads(huge_text)


class Http2ResponseBodyLaneTests(unittest.TestCase):
    """Partial H2 response body sends must reset the stream, never clean-end/trailers."""

    class _FakeConn:
        def __init__(self, window: int = 4, max_frame: int = 4, fail_on_send=None):
            self.window = window
            self.max_outbound_frame_size = max_frame
            self.fail_on_send = fail_on_send
            self.sent_frames = []
            self.trailer_frames = []
            self.end_stream_calls = []
            self.reset_calls = []

        def local_flow_control_window(self, stream_id):
            return self.window

        def send_data(self, stream_id, data, end_stream=False):
            if self.fail_on_send is not None and len(self.sent_frames) == self.fail_on_send:
                raise RuntimeError("send_data failed")
            self.sent_frames.append((stream_id, bytes(data), bool(end_stream)))
            self.window -= len(data)

        def end_stream(self, stream_id):
            self.end_stream_calls.append(stream_id)

        def send_headers(self, stream_id, headers, end_stream=False):
            self.trailer_frames.append((stream_id, list(headers), bool(end_stream)))

        def reset_stream(self, stream_id, error_code=None):
            self.reset_calls.append((stream_id, error_code))

        def receive_data(self, data):
            return []

    class _EofReader:
        async def read(self, n):
            return b""

    class _BlockingReader:
        async def read(self, n):
            await asyncio.sleep(5)
            return b""

    def test_partial_body_peer_eof_resets_stream_without_clean_end_or_trailers(self):
        async def scenario():
            conn = self._FakeConn(window=4, max_frame=4)
            flushes = []

            async def flush():
                flushes.append(1)

            st = {}
            ok = await fp._h2_send_response_body(
                conn, self._EofReader(), 7, b"0123456789",
                end_stream=True, flush=flush,
                trailers={"grpc-status": "0"}, st=st, timeout=0.05,
            )
            return conn, st, ok

        conn, st, ok = asyncio.run(scenario())
        self.assertFalse(ok)
        self.assertTrue(st.get("failed"))
        self.assertEqual(len(conn.sent_frames), 1)
        self.assertFalse(conn.sent_frames[0][2], "partial first chunk must not carry END_STREAM")
        self.assertTrue(conn.reset_calls, "partial body send must reset the stream")
        self.assertEqual(conn.reset_calls[0][0], 7)
        self.assertEqual(conn.end_stream_calls, [])
        self.assertEqual(conn.trailer_frames, [], "trailers must not be sent after partial body")

    def test_partial_body_timeout_and_send_data_error_reset_stream(self):
        async def timeout_scenario():
            conn = self._FakeConn(window=4, max_frame=4)
            st = {}

            async def flush():
                return None

            ok = await fp._h2_send_response_body(
                conn, self._BlockingReader(), 3, b"abcdefgh",
                end_stream=True, flush=flush, st=st, timeout=0.01,
            )
            return conn, st, ok

        conn, st, ok = asyncio.run(timeout_scenario())
        self.assertFalse(ok)
        self.assertTrue(st.get("failed"))
        self.assertEqual(conn.end_stream_calls, [])
        self.assertEqual(conn.trailer_frames, [])
        self.assertTrue(conn.reset_calls)

        async def send_error_scenario():
            conn = self._FakeConn(window=8, max_frame=4, fail_on_send=1)
            st = {}

            async def flush():
                return None

            ok = await fp._h2_send_response_body(
                conn, self._BlockingReader(), 4, b"abcdefgh",
                end_stream=True, flush=flush,
                trailers={"grpc-status": "0"}, st=st, timeout=0.05,
            )
            return conn, st, ok

        conn2, st2, ok2 = asyncio.run(send_error_scenario())
        self.assertFalse(ok2)
        self.assertTrue(st2.get("failed"))
        self.assertEqual(len(conn2.sent_frames), 1)
        self.assertFalse(conn2.sent_frames[0][2])
        self.assertEqual(conn2.end_stream_calls, [])
        self.assertEqual(conn2.trailer_frames, [])
        self.assertTrue(conn2.reset_calls)

    def test_full_body_send_completes_cleanly_with_and_without_trailers(self):
        async def normal_scenario():
            conn = self._FakeConn(window=16, max_frame=4)
            st = {}

            async def flush():
                return None

            ok = await fp._h2_send_response_body(
                conn, self._EofReader(), 1, b"0123456789",
                end_stream=True, flush=flush, st=st,
            )
            return conn, st, ok

        conn, st, ok = asyncio.run(normal_scenario())
        self.assertTrue(ok)
        self.assertFalse(st.get("failed"))
        self.assertEqual([len(f[1]) for f in conn.sent_frames], [4, 4, 2])
        self.assertTrue(conn.sent_frames[-1][2], "last chunk must end the stream")
        self.assertEqual(conn.reset_calls, [])
        self.assertEqual(conn.end_stream_calls, [])
        self.assertEqual(conn.trailer_frames, [])

        async def trailers_scenario():
            conn = self._FakeConn(window=16, max_frame=4)
            st = {}

            async def flush():
                return None

            ok = await fp._h2_send_response_body(
                conn, self._EofReader(), 2, b"abc",
                end_stream=True, flush=flush,
                trailers={"grpc-status": "0"}, st=st,
            )
            return conn, st, ok

        conn2, st2, ok2 = asyncio.run(trailers_scenario())
        self.assertTrue(ok2)
        self.assertFalse(st2.get("failed"))
        self.assertEqual(len(conn2.sent_frames), 1)
        self.assertFalse(conn2.sent_frames[0][2])
        self.assertEqual(conn2.trailer_frames, [(2, [("grpc-status", "0")], True)])
        self.assertEqual(conn2.reset_calls, [])
        self.assertEqual(conn2.end_stream_calls, [])

        async def empty_scenario():
            conn = self._FakeConn(window=16, max_frame=4)
            st = {}

            async def flush():
                return None

            ok = await fp._h2_send_response_body(
                conn, self._EofReader(), 5, b"",
                end_stream=True, flush=flush, st=st,
            )
            return conn, st, ok

        conn3, st3, ok3 = asyncio.run(empty_scenario())
        self.assertTrue(ok3)
        self.assertEqual(conn3.end_stream_calls, [5])
        self.assertEqual(conn3.reset_calls, [])


class Http2OutboundClientTests(_EnvMixin, unittest.TestCase):
    def test_outbound_h2_client_real_tls_server(self):
        from h2.connection import H2Connection
        from h2.config import H2Configuration
        from h2.events import RequestReceived
        import httpx

        os.environ["PROXSYNTH_HTTP2_MITM"] = "1"  # reuse proxy CA/leaf cert context with h2 ALPN
        ssl_ctx = fp.get_ssl_context_for_host("127.0.0.1")
        response_body = _grpc_frame(_sample_protobuf())
        seen = {}

        async def h2_handler(reader, writer):
            conn = H2Connection(config=H2Configuration(client_side=False, header_encoding="utf-8"))
            conn.initiate_connection()
            writer.write(conn.data_to_send())
            await writer.drain()
            handled = set()
            try:
                while True:
                    data = await reader.read(65536)
                    if not data:
                        break
                    for ev in conn.receive_data(data):
                        if isinstance(ev, RequestReceived) and ev.stream_id not in handled:
                            handled.add(ev.stream_id)
                            seen["headers"] = dict(ev.headers)
                            sid = ev.stream_id
                            conn.send_headers(sid, [
                                (":status", "200"),
                                ("content-type", "application/grpc"),
                                ("grpc-status", "0"),
                            ], end_stream=False)
                            conn.send_data(sid, response_body, end_stream=True)
                    out = conn.data_to_send()
                    if out:
                        writer.write(out)
                        await writer.drain()
            except Exception:
                pass
            finally:
                try:
                    writer.close()
                except Exception:
                    pass

        async def scenario():
            srv = await asyncio.start_server(h2_handler, "127.0.0.1", 0, ssl=ssl_ctx)
            try:
                port = srv.sockets[0].getsockname()[1]
                async with httpx.AsyncClient(
                    http2=h2s.http2_outbound_enabled(),
                    verify=False,
                    timeout=5.0,
                    proxy=None,
                    trust_env=False,
                ) as client:
                    resp = await client.post(
                        f"https://127.0.0.1:{port}/pkg.Svc/Method",
                        headers={"content-type": "application/grpc", "te": "trailers"},
                        content=b"\x00\x00\x00\x00\x03\x08\x96\x01",
                    )
                    return resp
            finally:
                srv.close()
                await srv.wait_closed()

        resp = asyncio.run(scenario())
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(h2s.response_http_version(resp), "HTTP/2")
        self.assertEqual(resp.content, response_body)
        self.assertEqual(seen.get("headers", {}).get(":path"), "/pkg.Svc/Method")
        self.assertIsInstance(h2s.get_response_trailers(resp), dict)

    def test_outbound_cache_key_includes_http2_flag(self):
        from mcp_core import gateway

        async def scenario():
            gateway._outbound_clients.clear()
            gateway._outbound_loop = None
            c1 = await gateway._get_outbound_client()
            f1 = bool(c1._transport._pool._http2)
            os.environ["PROXSYNTH_HTTP2"] = "0"
            c2 = None
            try:
                c2 = await gateway._get_outbound_client()
                f2 = bool(c2._transport._pool._http2)
                same = c1 is c2
            finally:
                os.environ.pop("PROXSYNTH_HTTP2", None)
                await c1.aclose()
                if c2 is not None:
                    await c2.aclose()
                gateway._outbound_clients.clear()
            return f1, f2, same

        f1, f2, same = asyncio.run(scenario())
        if h2s.h2_available():
            self.assertTrue(f1)
        self.assertFalse(f2)
        self.assertFalse(same)

    def test_outbound_clients_use_http2_flag(self):
        from mcp_core import gateway
        from backend import workflow_engine

        async def _gateway_check():
            gateway._outbound_clients.clear()
            gateway._outbound_loop = None
            c = await gateway._get_outbound_client()
            flag = bool(c._transport._pool._http2)
            await c.aclose()
            gateway._outbound_clients.clear()
            return flag

        async def _repeater_check():
            app_module._repeater_clients.clear()
            c = await app_module._get_repeater_client()
            flag = bool(c._transport._pool._http2)
            await c.aclose()
            app_module._repeater_clients.clear()
            return flag

        if h2s.h2_available():
            self.assertTrue(asyncio.run(_gateway_check()))
            self.assertTrue(asyncio.run(_repeater_check()))
        os.environ["PROXSYNTH_HTTP2"] = "0"
        self.assertFalse(asyncio.run(_gateway_check()))
        self.assertFalse(asyncio.run(_repeater_check()))

        captured = []

        class FakeResp:
            status_code = 200
            headers = {"content-type": "text/plain"}
            text = "ok"
            content = b"ok"

        class FakeClient:
            def __init__(self, *args, **kwargs):
                captured.append(dict(kwargs))

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

            async def request(self, **kwargs):
                return FakeResp()

        with patch.object(workflow_engine.httpx, "AsyncClient", side_effect=lambda *a, **k: FakeClient(*a, **k)), \
                patch.object(workflow_engine, "async_check_scope", new=AsyncMock(return_value=(True, ""))), \
                patch("backend.forward_proxy._dispatch_log", new=AsyncMock(return_value=None)):
            asyncio.run(workflow_engine.run_workflow_sequence(
                [{"name": "s1", "url": "https://example.test/a", "method": "GET"}],
                project="default",
            ))
            self.assertFalse(captured[-1].get("http2"))
        os.environ.pop("PROXSYNTH_HTTP2", None)
        with patch.object(workflow_engine.httpx, "AsyncClient", side_effect=lambda *a, **k: FakeClient(*a, **k)), \
                patch.object(workflow_engine, "async_check_scope", new=AsyncMock(return_value=(True, ""))), \
                patch("backend.forward_proxy._dispatch_log", new=AsyncMock(return_value=None)):
            asyncio.run(workflow_engine.run_workflow_sequence(
                [{"name": "s1", "url": "https://example.test/a", "method": "GET"}],
                project="default",
            ))
            self.assertEqual(captured[-1].get("http2"), h2s.h2_available())


class ProxyH2E2ETests(_EnvMixin, unittest.TestCase):
    def setUp(self):
        super().setUp()
        os.environ["PROXSYNTH_HTTP2_MITM"] = "1"

    def test_h2c_grpc_web_status_headers_stay_in_initial_headers(self):
        project = f"h2web-{uuid.uuid4().hex[:8]}"
        payload = _sample_protobuf()
        frame = _grpc_frame(payload)
        b64_frame = base64.b64encode(frame)
        seen = {}

        async def upstream(reader, writer):
            try:
                head = await reader.readuntil(b"\r\n\r\n")
                head_text = head.decode("latin-1")
                cl = 0
                for line in head_text.split("\r\n"):
                    if line.lower().startswith("content-length:"):
                        try:
                            cl = int(line.split(":", 1)[1].strip())
                        except ValueError:
                            cl = 0
                body = await reader.readexactly(cl) if cl else b""
                path = head_text.split("\r\n", 1)[0].split(" ")[1]
                seen[path] = (head_text, body)
                if "text" in path:
                    resp_body = b64_frame
                    resp_ct = "application/grpc-web-text"
                else:
                    resp_body = frame
                    resp_ct = "application/grpc-web+proto"
                writer.write(
                    f"HTTP/1.1 200 OK\r\nContent-Type: {resp_ct}\r\n"
                    f"Grpc-Status: 0\r\nGrpc-Message: OK\r\n"
                    f"Content-Length: {len(resp_body)}\r\nConnection: close\r\n\r\n".encode()
                    + resp_body
                )
                await writer.drain()
            finally:
                writer.close()

        async def scenario():
            srv = await asyncio.start_server(upstream, "127.0.0.1", 0)
            try:
                up_port = srv.sockets[0].getsockname()[1]
                proxy_port = _free_port()
                await fp.start_forward_proxy(host="127.0.0.1", port=proxy_port)
                try:
                    state1 = await _h2_exchange(
                        proxy_port,
                        [
                            (":method", "POST"),
                            (":scheme", "http"),
                            (":path", "/web-proto"),
                            (":authority", f"127.0.0.1:{up_port}"),
                            ("content-type", "application/grpc-web+proto"),
                            ("x-proxsynth-project", project),
                        ],
                        [frame],
                    )
                    self.assertEqual(state1["headers"].get(":status"), "200")
                    self.assertEqual(state1["headers"].get("content-type"), "application/grpc-web+proto")
                    self.assertEqual(state1["headers"].get("grpc-status"), "0")
                    self.assertEqual(state1["headers"].get("grpc-message"), "OK")
                    self.assertEqual(state1["headers"].get("x-proxsynth-protocol"), "GRPC")
                    self.assertEqual(state1["trailers"], {})
                    self.assertEqual(bytes(state1["data"]), frame)

                    log1 = await _await_log(project, self._max_log_id)
                    self.assertIsNotNone(log1)
                    self.assertEqual(log1.http_version, "HTTP/2")
                    self.assertTrue(log1.grpc_detected)
                    summary1 = json.loads(log1.response_body)
                    self.assertEqual(summary1["protocol"], "GRPC_WEB")
                    self.assertEqual(summary1["grpc_status"], "0")
                    self.assertEqual(summary1["grpc_message"], "OK")
                    self.assertEqual(summary1["frame_count"], 1)

                    state2 = await _h2_exchange(
                        proxy_port,
                        [
                            (":method", "POST"),
                            (":scheme", "http"),
                            (":path", "/web-text"),
                            (":authority", f"127.0.0.1:{up_port}"),
                            ("content-type", "application/grpc-web-text"),
                            ("x-proxsynth-project", project),
                        ],
                        [b64_frame],
                    )
                    self.assertEqual(state2["headers"].get(":status"), "200")
                    self.assertEqual(state2["headers"].get("content-type"), "application/grpc-web-text")
                    self.assertEqual(state2["headers"].get("grpc-status"), "0")
                    self.assertEqual(state2["headers"].get("grpc-message"), "OK")
                    self.assertEqual(state2["trailers"], {})
                    self.assertEqual(bytes(state2["data"]), b64_frame)

                    log2 = await _await_log(project, log1.id)
                    self.assertIsNotNone(log2)
                    summary2 = json.loads(log2.response_body)
                    self.assertEqual(summary2["protocol"], "GRPC_WEB")
                    self.assertEqual(summary2["grpc_status"], "0")
                    self.assertEqual(summary2["frame_count"], 1)
                    self.assertEqual(seen["/web-proto"][1], frame)
                    self.assertEqual(seen["/web-text"][1], b64_frame)
                    await asyncio.sleep(0.15)
                finally:
                    await fp.stop_forward_proxy()
            finally:
                srv.close()
                await srv.wait_closed()

        try:
            asyncio.run(scenario())
        finally:
            _cleanup_project(project)

    def test_h2c_prior_knowledge_proxy_e2e_grpc_and_custom_header(self):
        from h2.connection import H2Connection
        from h2.config import H2Configuration
        from h2.events import (
            ResponseReceived, DataReceived, TrailersReceived, StreamEnded, StreamReset,
        )
        from backend import custom_headers as ch

        project = f"h2e2e-{uuid.uuid4().hex[:8]}"
        ctx_project = f"h2ctx-{uuid.uuid4().hex[:8]}"
        ch.upsert_project_header(project, "X-H2-Team", "h2-team-val", match_patterns=[], is_secret=False, priority=50)
        payload = _sample_protobuf()
        resp_frame = _grpc_frame(payload)
        upstream_seen = {}

        async def upstream(reader, writer):
            try:
                head = await reader.readuntil(b"\r\n\r\n")
                head_text = head.decode("latin-1")
                body = b""
                cl = 0
                for line in head_text.split("\r\n"):
                    if line.lower().startswith("content-length:"):
                        try:
                            cl = int(line.split(":", 1)[1].strip())
                        except ValueError:
                            cl = 0
                if cl:
                    body = await reader.readexactly(cl)
                if " /plain " in head_text.split("\r\n", 1)[0]:
                    writer.write(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                        b"Content-Length: 2\r\nConnection: close\r\n\r\nok"
                    )
                else:
                    upstream_seen["head"] = head_text
                    upstream_seen["body"] = body
                    writer.write(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/grpc\r\n"
                        b"Grpc-Encoding: gzip\r\n"
                        b"Grpc-Status: 0\r\nGrpc-Message: OK\r\n"
                        + f"Content-Length: {len(resp_frame)}\r\nConnection: close\r\n\r\n".encode()
                        + resp_frame
                    )
                await writer.drain()
            finally:
                writer.close()

        async def h2_request(proxy_port, upstream_port, request_frame):
            reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
            conn = H2Connection(config=H2Configuration(client_side=True, header_encoding="utf-8"))
            conn.initiate_connection()
            writer.write(conn.data_to_send())
            await writer.drain()
            try:
                conn.send_headers(1, [
                    (":method", "POST"),
                    (":scheme", "http"),
                    (":path", "/pkg.Svc/Method"),
                    (":authority", f"127.0.0.1:{upstream_port}"),
                    ("content-type", "application/grpc"),
                    ("te", "trailers"),
                    ("x-caller", "h2-client"),
                    ("x-proxsynth-project", project),
                ], end_stream=False)
                conn.send_data(1, request_frame, end_stream=True)
                writer.write(conn.data_to_send())
                await writer.drain()
                headers = {}
                trailers = {}
                data = bytearray()
                done = False
                rounds = 0
                while not done and rounds < 20:
                    rounds += 1
                    try:
                        chunk = await asyncio.wait_for(reader.read(65536), timeout=5.0)
                    except asyncio.TimeoutError:
                        break
                    if not chunk:
                        break
                    for ev in conn.receive_data(chunk):
                        if isinstance(ev, ResponseReceived):
                            headers.update(dict(ev.headers))
                        elif isinstance(ev, DataReceived):
                            data.extend(ev.data)
                            if getattr(ev, "flow_controlled_length", 0):
                                conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                        elif isinstance(ev, TrailersReceived):
                            trailers.update(dict(ev.headers))
                        elif isinstance(ev, (StreamEnded, StreamReset)):
                            done = True
                    out = conn.data_to_send()
                    if out:
                        writer.write(out)
                        await writer.drain()
                return headers, bytes(data), trailers
            finally:
                try:
                    writer.close()
                except Exception:
                    pass

        async def scenario():
            srv = await asyncio.start_server(upstream, "127.0.0.1", 0)
            try:
                up_port = srv.sockets[0].getsockname()[1]
                proxy_port = _free_port()
                await fp.start_forward_proxy(host="127.0.0.1", port=proxy_port)
                try:
                    req_frame = _grpc_frame(_sample_protobuf())
                    headers, body, trailers = await h2_request(proxy_port, up_port, req_frame)
                    self.assertEqual(headers.get(":status"), "200")
                    self.assertEqual(body, resp_frame)
                    # Initial-response headers stay in initial HEADERS; only trailer metadata moves.
                    self.assertEqual(headers.get("grpc-encoding"), "gzip")
                    self.assertNotIn("grpc-status", headers)
                    self.assertNotIn("grpc-message", headers)
                    self.assertEqual(trailers.get("grpc-status"), "0")
                    self.assertEqual(trailers.get("grpc-message"), "OK")
                    self.assertEqual(headers.get("x-proxsynth-protocol"), "GRPC")
                    self.assertIn("x-h2-team: h2-team-val", upstream_seen.get("head", "").lower())
                    self.assertIn("x-caller: h2-client", upstream_seen.get("head", "").lower())

                    log = await _await_log(project, self._max_log_id)
                    self.assertIsNotNone(log, "H2 gRPC request was not logged")
                    self.assertEqual(log.project, project)
                    self.assertEqual(log.http_version, "HTTP/2")
                    self.assertTrue(log.grpc_detected)
                    self.assertIn("[PROTOCOL: GRPC]", log.reasoning)
                    self.assertIn("[HTTP/2]", log.reasoning)
                    summary = json.loads(log.response_body)
                    self.assertEqual(summary["grpc_status"], "0")
                    self.assertEqual(summary["grpc_message"], "OK")
                    self.assertEqual(summary["frame_count"], 1)
                    self.assertEqual(summary["trailers"].get("grpc-status"), "0")
                    logged_req_headers = json.loads(log.request_headers)
                    self.assertEqual(logged_req_headers.get("X-H2-Team"), "h2-team-val")
                    # gRPC request body is logged as bounded JSON summary, not mojibake
                    self.assertNotIn("\ufffd", log.request_body)
                    req_summary = json.loads(log.request_body)
                    self.assertEqual(req_summary["frame_count"], 1)
                    self.assertEqual(req_summary["protocol"], "GRPC")
                    await asyncio.sleep(0.1)

                    # Second H2 stream on the same connection: plain request
                    reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
                    c2 = H2Connection(config=H2Configuration(client_side=True, header_encoding="utf-8"))
                    c2.initiate_connection()
                    writer.write(c2.data_to_send())
                    await writer.drain()
                    try:
                        c2.send_headers(1, [
                            (":method", "GET"),
                            (":scheme", "http"),
                            (":path", "/plain"),
                            (":authority", f"127.0.0.1:{up_port}"),
                            ("x-proxsynth-project", project),
                        ], end_stream=True)
                        writer.write(c2.data_to_send())
                        await writer.drain()
                        h2 = {}
                        d2 = bytearray()
                        done2 = False
                        rounds2 = 0
                        while not done2 and rounds2 < 20:
                            rounds2 += 1
                            chunk = await asyncio.wait_for(reader.read(65536), timeout=5.0)
                            if not chunk:
                                break
                            for ev in c2.receive_data(chunk):
                                if isinstance(ev, ResponseReceived):
                                    h2.update(dict(ev.headers))
                                elif isinstance(ev, DataReceived):
                                    d2.extend(ev.data)
                                elif isinstance(ev, (StreamEnded, StreamReset)):
                                    done2 = True
                            out = c2.data_to_send()
                            if out:
                                writer.write(out)
                                await writer.drain()
                        self.assertEqual(h2.get(":status"), "200")
                        self.assertEqual(bytes(d2), b"ok")
                        log2 = await _await_log(project, log.id)
                        self.assertIsNotNone(log2)
                        self.assertEqual(log2.project, project)
                        self.assertEqual(log2.http_version, "HTTP/2")
                        self.assertFalse(log2.grpc_detected)
                        self.assertEqual(log2.response_body, "ok")
                        await asyncio.sleep(0.1)
                    finally:
                        writer.close()
                finally:
                    await fp.stop_forward_proxy()
            finally:
                srv.close()
                await srv.wait_closed()

        try:
            with fp.ProxyContext(ctx_project, "h2agent"):
                asyncio.run(scenario())
        finally:
            _cleanup_project(project)
            _cleanup_project(ctx_project)

    def test_h2c_scope_blocked_returns_403_and_logs_http2(self):
        project = f"h2block-{uuid.uuid4().hex[:8]}"
        upstream_hits = {"count": 0}
        chunks = [bytes([65 + (i % 26)]) * 16000 for i in range(7)]  # 112,000 bytes > 64KB window

        async def upstream(reader, writer):
            upstream_hits["count"] += 1
            writer.close()

        async def scenario():
            srv = await asyncio.start_server(upstream, "127.0.0.1", 0)
            try:
                up_port = srv.sockets[0].getsockname()[1]
                proxy_port = _free_port()
                await fp.start_forward_proxy(host="127.0.0.1", port=proxy_port)
                try:
                    state = await _h2_exchange(
                        proxy_port,
                        [
                            (":method", "POST"),
                            (":scheme", "http"),
                            (":path", "/blocked"),
                            (":authority", f"127.0.0.1:{up_port}"),
                            ("content-type", "text/plain"),
                        ],
                        chunks,
                    )
                    self.assertEqual(sum(len(c) for c in chunks), state["sent"])
                    self.assertGreater(state["sent"], 65535)
                    self.assertGreaterEqual(state["window_updates"], 1, "discarded H2 body data must be flow-control acked")
                    await asyncio.sleep(0.05)
                    log = await _await_log(None, self._max_log_id)
                    await asyncio.sleep(0.15)
                    return state, log
                finally:
                    await fp.stop_forward_proxy()
            finally:
                srv.close()
                await srv.wait_closed()

        try:
            with fp.ProxyContext(project, "h2agent"), \
                    patch.object(fp, "async_check_scope", new=AsyncMock(return_value=(False, "OUT_OF_SCOPE: h2 test"))):
                state, log = asyncio.run(scenario())
        finally:
            _cleanup_project(project)

        self.assertEqual(state["headers"].get(":status"), "403")
        self.assertIn(b"BLOCKED BY PROXSYNTH SCOPE GUARD", bytes(state["data"]))
        self.assertEqual(upstream_hits["count"], 0)
        self.assertIsNotNone(log)
        self.assertEqual(log.project, project)
        self.assertEqual(log.status_code, 403)
        self.assertEqual(log.http_version, "HTTP/2")
        self.assertEqual(log.source, "FORWARD_PROXY")
        self.assertEqual(log.request_body, "")

    def test_h2c_oversized_body_returns_413_without_forwarding(self):
        project = f"h2large-{uuid.uuid4().hex[:8]}"
        upstream_hits = {"count": 0}
        chunks = [b"A" * 800, b"B" * 800, b"C" * 800]  # 2400 bytes > 1024 limit

        async def upstream(reader, writer):
            upstream_hits["count"] += 1
            writer.close()

        async def scenario():
            srv = await asyncio.start_server(upstream, "127.0.0.1", 0)
            try:
                up_port = srv.sockets[0].getsockname()[1]
                proxy_port = _free_port()
                await fp.start_forward_proxy(host="127.0.0.1", port=proxy_port)
                try:
                    state = await _h2_exchange(
                        proxy_port,
                        [
                            (":method", "POST"),
                            (":scheme", "http"),
                            (":path", "/large"),
                            (":authority", f"127.0.0.1:{up_port}"),
                            ("content-type", "text/plain"),
                            ("x-proxsynth-project", project),
                        ],
                        chunks,
                    )
                    self.assertEqual(state["sent"], sum(len(c) for c in chunks))
                    await asyncio.sleep(0.05)
                    log = await _await_log(project, self._max_log_id)
                    await asyncio.sleep(0.15)
                    return state, log
                finally:
                    await fp.stop_forward_proxy()
            finally:
                srv.close()
                await srv.wait_closed()

        os.environ["PROXSYNTH_H2_MAX_BODY_SIZE"] = "1024"
        try:
            state, log = asyncio.run(scenario())
        finally:
            os.environ.pop("PROXSYNTH_H2_MAX_BODY_SIZE", None)
            _cleanup_project(project)

        self.assertEqual(state["headers"].get(":status"), "413")
        self.assertIn(b"too large", bytes(state["data"]).lower())
        self.assertEqual(upstream_hits["count"], 0)
        self.assertIsNotNone(log)
        self.assertEqual(log.project, project)
        self.assertEqual(log.status_code, 413)
        self.assertEqual(log.http_version, "HTTP/2")
        self.assertIn("exceeded limit", log.request_body)
        self.assertEqual(log.reasoning and "too large" in log.reasoning.lower(), True)

        # Declared Content-Length over limit is rejected on HEADERS too
        async def scenario_declared():
            srv = await asyncio.start_server(upstream, "127.0.0.1", 0)
            try:
                up_port = srv.sockets[0].getsockname()[1]
                proxy_port = _free_port()
                await fp.start_forward_proxy(host="127.0.0.1", port=proxy_port)
                try:
                    state = await _h2_exchange(
                        proxy_port,
                        [
                            (":method", "POST"),
                            (":scheme", "http"),
                            (":path", "/declared"),
                            (":authority", f"127.0.0.1:{up_port}"),
                            ("content-type", "text/plain"),
                            ("content-length", "5000"),
                            ("x-proxsynth-project", project),
                        ],
                        [b"x" * 1000] * 5,
                    )
                    await asyncio.sleep(0.05)
                    log = await _await_log(None, self._max_log_id)
                    await asyncio.sleep(0.1)
                    return state, log
                finally:
                    await fp.stop_forward_proxy()
            finally:
                srv.close()
                await srv.wait_closed()

        os.environ["PROXSYNTH_H2_MAX_BODY_SIZE"] = "1024"
        try:
            state2, log2 = asyncio.run(scenario_declared())
        finally:
            os.environ.pop("PROXSYNTH_H2_MAX_BODY_SIZE", None)
            _cleanup_project(project)
        self.assertEqual(state2["headers"].get(":status"), "413")
        self.assertEqual(upstream_hits["count"], 0)
        self.assertIsNotNone(log2)
        self.assertEqual(log2.status_code, 413)
        self.assertEqual(log2.project, project)

    def test_tls_alpn_h2_mitm_e2e_grpc_with_h2_upstream(self):
        from h2.connection import H2Connection
        from h2.config import H2Configuration
        from h2.events import RequestReceived, ResponseReceived, DataReceived, TrailersReceived, StreamEnded, StreamReset

        payload = b"\x00\x00\x00\x00\x03\x08\x96\x01"
        upstream_ssl = fp.get_ssl_context_for_host("127.0.0.1")
        seen = {}

        async def up_h2(reader, writer):
            conn = H2Connection(config=H2Configuration(client_side=False, header_encoding="utf-8"))
            conn.initiate_connection()
            writer.write(conn.data_to_send())
            await writer.drain()
            try:
                while True:
                    data = await reader.read(65536)
                    if not data:
                        break
                    for ev in conn.receive_data(data):
                        if isinstance(ev, RequestReceived):
                            seen["headers"] = dict(ev.headers)
                            sid = ev.stream_id
                            conn.send_headers(sid, [
                                (":status", "200"),
                                ("content-type", "application/grpc"),
                                ("grpc-status", "0"),
                            ], end_stream=False)
                            conn.send_data(sid, payload, end_stream=False)
                            conn.send_headers(sid, [
                                ("grpc-status", "0"),
                                ("grpc-message", "OK"),
                            ], end_stream=True)
                    out = conn.data_to_send()
                    if out:
                        writer.write(out)
                        await writer.drain()
            except Exception:
                pass
            finally:
                try:
                    writer.close()
                except Exception:
                    pass

        async def scenario():
            srv = await asyncio.start_server(up_h2, "127.0.0.1", 0, ssl=upstream_ssl)
            try:
                up_port = srv.sockets[0].getsockname()[1]
                proxy_port = _free_port()
                await fp.start_forward_proxy(host="127.0.0.1", port=proxy_port)
                writer = None
                twriter = None
                try:
                    reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
                    writer.write((
                        f"CONNECT 127.0.0.1:{up_port} HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{up_port}\r\n\r\n"
                    ).encode())
                    await writer.drain()
                    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5.0)
                    self.assertIn(b"200", head)

                    loop = asyncio.get_running_loop()
                    client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                    client_ctx.check_hostname = False
                    client_ctx.verify_mode = ssl.CERT_NONE
                    client_ctx.set_alpn_protocols(["h2"])
                    proto = writer._protocol
                    new_transport = await loop.start_tls(
                        writer.transport, proto, client_ctx,
                        server_hostname="127.0.0.1", ssl_handshake_timeout=5.0,
                    )
                    ssl_obj = new_transport.get_extra_info("ssl_object")
                    self.assertEqual(ssl_obj.selected_alpn_protocol(), "h2")
                    twriter = asyncio.StreamWriter(new_transport, proto, reader, loop)

                    conn = H2Connection(config=H2Configuration(client_side=True, header_encoding="utf-8"))
                    conn.initiate_connection()
                    twriter.write(conn.data_to_send())
                    await twriter.drain()
                    conn.send_headers(1, [
                        (":method", "POST"),
                        # Deliberately lie about :scheme; TLS MITM lane must force https.
                        (":scheme", "http"),
                        (":path", "/pkg.Svc/Method"),
                        (":authority", f"127.0.0.1:{up_port}"),
                        ("content-type", "application/grpc"),
                        ("te", "trailers"),
                    ], end_stream=False)
                    conn.send_data(1, b"\x00\x00\x00\x00\x00", end_stream=True)
                    twriter.write(conn.data_to_send())
                    await twriter.drain()

                    headers = {}
                    trailers = {}
                    data = bytearray()
                    done = False
                    for _ in range(20):
                        if done:
                            break
                        chunk = await asyncio.wait_for(reader.read(65536), timeout=5.0)
                        if not chunk:
                            break
                        for ev in conn.receive_data(chunk):
                            if isinstance(ev, ResponseReceived):
                                headers.update(dict(ev.headers))
                            elif isinstance(ev, DataReceived):
                                data.extend(ev.data)
                            elif isinstance(ev, TrailersReceived):
                                trailers.update(dict(ev.headers))
                            elif isinstance(ev, (StreamEnded, StreamReset)):
                                done = True
                        out = conn.data_to_send()
                        if out:
                            twriter.write(out)
                            await twriter.drain()
                    log = await _await_log(None, self._max_log_id)
                    await asyncio.sleep(0.15)
                    return headers, trailers, bytes(data), log
                finally:
                    for w in (twriter, writer):
                        if w is not None:
                            try:
                                w.close()
                            except Exception:
                                pass
                    await fp.stop_forward_proxy()
            finally:
                srv.close()
                await srv.wait_closed()

        headers, trailers, body, log = asyncio.run(scenario())
        self.assertEqual(headers.get(":status"), "200")
        self.assertEqual(body, payload)
        self.assertNotIn("grpc-status", headers)
        self.assertEqual(trailers.get("grpc-status"), "0")
        self.assertEqual(seen.get("headers", {}).get(":path"), "/pkg.Svc/Method")
        self.assertEqual(seen.get("headers", {}).get("content-type"), "application/grpc")
        self.assertIsNotNone(log)
        self.assertEqual(log.http_version, "HTTP/2")
        self.assertTrue(log.grpc_detected)
        # TLS lane forces https regardless of client :scheme pseudo-header
        self.assertTrue(log.url.startswith("https://"))
        self.assertEqual(log.url, f"https://127.0.0.1:{seen['headers'][':authority'].split(':')[-1]}/pkg.Svc/Method")
        summary = json.loads(log.response_body)
        self.assertEqual(summary["grpc_status"], "0")
        self.assertEqual(summary["frame_count"], 1)
        self.assertEqual(summary["trailers"].get("grpc-status"), "0")

    def test_h1_grpc_proxy_forwards_raw_binary_and_logs_summary(self):
        payload = _sample_protobuf()
        expected_body = _grpc_frame(payload) + _grpc_frame(b"\x08\x02\x12\x03\xff\xfe\xfd", compressed=True)

        async def scenario():
            async def grpc_server(reader, writer):
                try:
                    await reader.readuntil(b"\r\n\r\n")
                    writer.write(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/grpc\r\n"
                        b"grpc-status: 0\r\nGrpc-Message: OK\r\n"
                        + f"Content-Length: {len(expected_body)}\r\nConnection: close\r\n\r\n".encode()
                        + expected_body
                    )
                    await writer.drain()
                finally:
                    writer.close()

            srv = await asyncio.start_server(grpc_server, "127.0.0.1", 0)
            try:
                port = srv.sockets[0].getsockname()[1]
                proxy_port = _free_port()
                await fp.start_forward_proxy(host="127.0.0.1", port=proxy_port)
                try:
                    reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
                    req = (
                        f"POST http://127.0.0.1:{port}/pkg.Svc/Method HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{port}\r\nContent-Type: application/grpc\r\n"
                        "TE: trailers\r\nContent-Length: 5\r\nConnection: close\r\n\r\n"
                    ).encode() + b"\x00\x00\x00\x00\x00"
                    writer.write(req)
                    await writer.drain()
                    raw = await asyncio.wait_for(reader.read(), timeout=5.0)
                    writer.close()
                    head, _, body = raw.partition(b"\r\n\r\n")
                    log = await _await_log(None, self._max_log_id)
                    await asyncio.sleep(0.15)
                    return head, body, log
                finally:
                    await fp.stop_forward_proxy()
            finally:
                srv.close()
                await srv.wait_closed()

        head, forwarded, log = asyncio.run(scenario())
        head_text = head.decode("latin-1")
        self.assertIn("X-Proxsynth-Protocol: GRPC", head_text)
        self.assertEqual(forwarded, expected_body)
        self.assertIn(f"Content-Length: {len(expected_body)}", head_text)

        self.assertIsNotNone(log)
        self.assertEqual(log.source, "FORWARD_PROXY")
        self.assertTrue(log.grpc_detected)
        self.assertIn("[PROTOCOL: GRPC]", log.reasoning)
        summary = json.loads(log.response_body)
        self.assertEqual(summary["grpc_status"], "0")
        self.assertEqual(summary["grpc_message"], "OK")
        self.assertEqual(summary["frame_count"], 2)
        self.assertTrue(summary["stream"])
        self.assertEqual(summary["bytes"], len(expected_body))
        self.assertEqual(summary["trailers"].get("grpc-status"), "0")


class ProtocolLoggingIntegrationTests(_EnvMixin, unittest.TestCase):
    def test_repeater_logs_http2_and_grpc_summary(self):
        payload = _sample_protobuf()
        body = _grpc_frame(payload)

        class FakeResp:
            status_code = 200
            headers = {
                "content-type": "application/grpc",
                "grpc-status": "0",
                "grpc-message": "OK",
            }
            content = body
            text = body.decode("utf-8", "replace")
            http_version = "HTTP/2"
            extensions = {"httpcore.trailers": {"grpc-status": "0", "grpc-message": "OK"}}

        class FakeClient:
            async def request(self, **kwargs):
                return FakeResp()

        client = TestClient(app_module.app)
        with patch.object(app_module, "_get_repeater_client", new=AsyncMock(return_value=FakeClient())):
            r = client.post("/api/repeater/send", json={
                "project": "default",
                "method": "POST",
                "url": "https://grpc.example.test/pkg.Svc/Method",
                "headers": {"Content-Type": "application/grpc", "TE": "trailers"},
                "body": "",
            })
        self.assertEqual(r.status_code, 200, r.text)
        data = r.json()
        self.assertEqual(data["http_version"], "HTTP/2")
        self.assertTrue(data["grpc_detected"])
        self.assertEqual(data["status_code"], 200)
        summary = json.loads(data["response_body"])
        self.assertEqual(summary["grpc_status"], "0")
        self.assertEqual(summary["frame_count"], 1)
        self.assertEqual(summary["trailers"].get("grpc-status"), "0")
        self.assertNotIn("\ufffd", data["response_body"])

    def test_traffic_router_logs_http2_and_grpc_summary(self):
        from backend import cognitive_hexagon

        payload = _sample_protobuf()
        body = _grpc_frame(payload)

        class FakeResp:
            status_code = 200
            headers = {"content-type": "application/grpc", "grpc-status": "0", "grpc-message": "OK"}
            content = body
            text = body.decode("utf-8", "replace")
            http_version = "HTTP/2"
            extensions = {"http2.trailers": {"grpc-status": "0"}}

        class FakeClient:
            def __init__(self, *args, **kwargs):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

            async def request(self, **kwargs):
                return FakeResp()

        project = f"h2router-{uuid.uuid4().hex[:8]}"
        try:
            with patch.object(cognitive_hexagon.httpx, "AsyncClient", side_effect=lambda *a, **k: FakeClient()), \
                    patch.object(cognitive_hexagon, "async_check_scope", new=AsyncMock(return_value=(True, ""))), \
                    patch("backend.route_reality_filter.is_endpoint_observed_in_graph", return_value=(False, "not observed")):
                res = asyncio.run(cognitive_hexagon.traffic_intent_router(
                    url="https://grpc.example.test/pkg.Svc/Method",
                    action="send",
                    method="POST",
                    headers={"Content-Type": "application/grpc", "TE": "trailers"},
                    body="",
                    project=project,
                    allow_unobserved=True,
                ))
            self.assertEqual(res["status"], "success")
            self.assertEqual(res["http_version"], "HTTP/2")
            self.assertTrue(res["grpc_detected"])
            log = _latest_log(project)
            self.assertIsNotNone(log)
            self.assertEqual(log.http_version, "HTTP/2")
            self.assertTrue(log.grpc_detected)
            summary = json.loads(log.response_body)
            self.assertEqual(summary["grpc_status"], "0")
            self.assertEqual(summary["frame_count"], 1)
        finally:
            _cleanup_project(project)


class ProtocolBadgeStaticTests(_EnvMixin, unittest.TestCase):
    def test_index_has_protocol_badge_markers_and_stays_under_size_limit(self):
        raw = INDEX_HTML.read_bytes()
        self.assertLess(len(raw), 720_000)
        html = raw.decode("utf-8")
        self.assertIn("selectedLogDetail.http_version === 'HTTP/2'", html)
        self.assertIn("selectedLogDetail.grpc_detected", html)
        self.assertIn(">HTTP/2</span>", html)
        self.assertIn(">gRPC</span>", html)
        badge_lines = [ln for ln in html.splitlines() if "selectedLogDetail.http_version === 'HTTP/2'" in ln or "selectedLogDetail.grpc_detected" in ln]
        self.assertTrue(badge_lines)
        for ln in badge_lines:
            self.assertNotIn("innerHTML", ln)
            self.assertNotIn("<script", ln)
        self.assertNotIn("https://", "\n".join(badge_lines))


if __name__ == "__main__":
    unittest.main()
