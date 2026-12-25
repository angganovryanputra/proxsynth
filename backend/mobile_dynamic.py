"""MOBILE dynamic analysis (offline-first with fixture replay).

`run_dynamic` validates scope, records a MobileSession plus hash-verified
evidence, emits deterministic findings for fixture-provided device outputs
(am start, content query, frida, logcat) and updates MOBILE coverage cells.
Without a fixture it only runs when PROXSYNTH_LIVE=1 and adb is available;
otherwise it returns SKIPPED_OFFLINE without touching any device/network.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional

from backend.database import (
    SessionLocal,
    MobileApp,
    MobileSession,
)
from backend.evidence_store import EVIDENCE_ROOT, store_blob
from backend.mobile_static import (
    _emit_finding,
    _norm_project,
    _update_cells,
    WEBVIEW_PATTERNS,
)
from backend import scope_policy


class _Completed:
    def __init__(self, returncode: int = 0, stdout: str = "", stderr: str = ""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def _adb(args: List[str], serial: Optional[str] = None, timeout: int = 8) -> subprocess.CompletedProcess:
    cmd = ["adb"]
    if serial:
        cmd += ["-s", serial]
    cmd += args
    try:
        from backend import worker_exec
        if worker_exec.resolve_provider() == "docker":
            res = worker_exec.run(cmd, timeout=timeout, provider="docker")
            return _Completed(res.get("returncode", 1), res.get("stdout", ""), res.get("stderr", ""))
    except Exception:
        pass
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)


_FRIDA_SCRIPT_TEMPLATE = """// Proxsynth generated Frida instrumentation script (package: {package})
Java.perform(function () {{
  console.log("[proxsynth] attached");
  try {{
    var ActivityThread = Java.use("android.app.ActivityThread");
    console.log("[proxsynth] activity_thread_ready");
  }} catch (e) {{
    console.log("[proxsynth] activity_thread_unavailable: " + e);
  }}
  try {{
    var X509TrustManager = Java.use("javax.net.ssl.X509TrustManager");
    console.log("[proxsynth] trustmanager_handle_ready");
    try {{
      var TMImpl = Java.use("com.android.org.conscrypt.TrustManagerImpl");
      TMImpl.checkTrustedRecursive.implementation = function () {{
        console.log("[proxsynth] trustmanager_bypass_checkTrustedRecursive");
        return Java.use("java.util.ArrayList").$new();
      }};
    }} catch (e2) {{
      console.log("[proxsynth] trustmanager_impl_hook_skipped: " + e2);
    }}
    try {{
      var OkHttpPinner = Java.use("okhttp3.CertificatePinner");
      OkHttpPinner.check.overload("java.lang.String", "java.util.List").implementation = function (host, list) {{
        console.log("[proxsynth] okhttp_pinner_bypass: " + host);
      }};
    }} catch (e3) {{
      console.log("[proxsynth] okhttp_pinner_hook_skipped: " + e3);
    }}
  }} catch (e) {{
    console.log("[proxsynth] trustmanager_hook_skipped: " + e);
  }}
  try {{
    var WebView = Java.use("android.webkit.WebView");
    WebView.loadUrl.overload("java.lang.String").implementation = function (url) {{
      console.log("[proxsynth] webview_loadUrl: " + url);
      return this.loadUrl(url);
    }};
  }} catch (e) {{
    console.log("[proxsynth] webview_hook_skipped: " + e);
  }}
  try {{
    var Activity = Java.use("android.app.Activity");
    console.log("[proxsynth] activity_class_loaded");
  }} catch (e) {{
    console.log("[proxsynth] activity_class_unavailable: " + e);
  }}
}});
"""


def _frida_live(
    project: str,
    package: str,
    serial: Optional[str] = None,
    deeplink: Optional[str] = None,
    timeout: Optional[int] = None,
) -> Dict[str, Any]:
    """Runs a minimal Frida instrumentation session through the worker bridge.

    Writes the generated JS script under ``EVIDENCE_ROOT/_worker_out`` (mounted
    into the worker container) and invokes ``frida -U/-D ... -f package -l script``.
    """
    from backend.tool_provisioner import ensure

    try:
        cap = ensure("mob.frida", project=project)
    except Exception as ex:
        return {"ok": False, "reason": f"ENSURE_ERROR: {ex}", "output": "", "script": "", "script_path": ""}
    status = (cap or {}).get("status")
    if status not in ("ready", "installed"):
        return {"ok": False, "reason": status or "TOOL_UNAVAILABLE",
                "status": status or "missing", "output": "", "script": "", "script_path": ""}

    script_text = _FRIDA_SCRIPT_TEMPLATE.format(package=json.dumps(str(package or "")))
    sha12 = hashlib.sha256(f"{project}:{package}".encode("utf-8", errors="replace")).hexdigest()[:12]
    out_dir = Path(EVIDENCE_ROOT) / "_worker_out"
    host_path = out_dir / f"frida_{sha12}.js"
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
        host_path.write_text(script_text, encoding="utf-8")
    except Exception as ex:
        return {"ok": False, "reason": f"SCRIPT_WRITE_ERROR: {ex}", "output": "",
                "script": script_text, "script_path": str(host_path)}

    try:
        from backend import worker_exec
        worker_script = worker_exec.to_worker_path(str(host_path))
        if not worker_script:
            staged = worker_exec.stage_file(str(host_path))
            worker_script = staged.get("worker_path") or ""
        if not worker_script:
            return {"ok": False, "reason": "SCRIPT_NOT_MAPPED", "output": "",
                    "script": script_text, "script_path": str(host_path)}
    except Exception as ex:
        return {"ok": False, "reason": f"WORKER_PATH_ERROR: {ex}", "output": "",
                "script": script_text, "script_path": str(host_path)}

    raw_timeout = timeout
    if raw_timeout is None:
        raw_timeout = os.getenv("PROXSYNTH_FRIDA_TIMEOUT", "25")
    try:
        seconds = max(1, int(float(raw_timeout)))
    except Exception:
        seconds = 25

    cmd = ["frida"]
    if serial:
        cmd += ["-D", str(serial)]
    else:
        cmd += ["-U"]
    cmd += ["-f", str(package), "-l", worker_script, "--no-pause", "-q", "-t", str(seconds)]

    try:
        from backend import worker_exec
        res = worker_exec.run(cmd, timeout=seconds + 15)
    except Exception as ex:
        return {"ok": False, "reason": f"FRIDA_ERROR: {ex}", "output": "",
                "script": script_text, "script_path": str(host_path)}
    stdout = str((res or {}).get("stdout") or "")
    stderr = str((res or {}).get("stderr") or "")
    ok = bool((res or {}).get("ok")) or bool(stdout.strip())
    out: Dict[str, Any] = {
        "ok": ok,
        "output": stdout[:20000],
        "stderr": stderr[:4000],
        "script_path": str(host_path),
        "script": script_text,
        "provider": (res or {}).get("provider"),
    }
    if not ok:
        out["reason"] = stderr.strip()[:500] or f"FRIDA_RC_{(res or {}).get('returncode', 'UNKNOWN')}"
    return out


def _live_collect(project: str, package: str, deeplink: Optional[str], serial: Optional[str]) -> Dict[str, Any]:
    """Best-effort live adb collection. Returns a fixture-like dict."""
    from backend.tool_provisioner import ensure
    cap = ensure("mob.adb", project=project)
    if cap.get("status") not in ("ready", "installed"):
        return {"_skipped": "SKIPPED_NO_TOOL", "_detail": cap.get("status", "missing")}
    out: Dict[str, Any] = {"live": True}
    try:
        dev = _adb(["devices"], serial=None, timeout=5)
        lines = [ln.strip() for ln in (dev.stdout or "").splitlines() if ln.strip()]
        devices = []
        for ln in lines[1:]:
            parts = ln.split()
            if len(parts) >= 2 and parts[1] == "device":
                devices.append(parts[0])
        out["devices"] = devices
        eff = serial or (devices[0] if devices else "")
        if not eff:
            out["_skipped"] = "SKIPPED_NO_DEVICE"
            return out
        out["serial"] = eff
        if deeplink:
            try:
                started = _adb(
                    ["shell", "am", "start", "-a", "android.intent.action.VIEW", "-d", deeplink],
                    serial=eff, timeout=10,
                )
                out["am_start_output"] = (started.stdout or "") + (started.stderr or "")
            except Exception as ex:
                out["am_start_output"] = f"ERROR: {ex}"
        try:
            log = _adb(["logcat", "-d", "-t", "200"], serial=eff, timeout=10)
            out["logcat"] = log.stdout or ""
        except Exception:
            out["logcat"] = ""
        out["frida_output"] = ""
        try:
            fr = _frida_live(project, package, serial=eff, deeplink=deeplink)
            if fr.get("ok"):
                out["frida_output"] = str(fr.get("output") or "")
                if fr.get("script"):
                    out["frida_script"] = str(fr.get("script") or "")
                if fr.get("script_path"):
                    out["frida_script_path"] = str(fr.get("script_path") or "")
            else:
                out["frida_skipped"] = fr.get("reason") or "FRIDA_UNAVAILABLE"
                if fr.get("output"):
                    out["frida_output"] = str(fr.get("output") or "")
        except Exception as ex:
            out["frida_skipped"] = f"FRIDA_ERROR: {ex}"
    except Exception as ex:
        out["_skipped"] = "SKIPPED_DYNAMIC_ERROR"
        out["_detail"] = str(ex)
    return out


def run_dynamic(
    project: str,
    package: str,
    deeplink: Optional[str] = None,
    serial: Optional[str] = None,
    campaign_id: str = "",
    fixture: Optional[Dict[str, Any]] = None,
    db=None,
) -> Dict[str, Any]:
    proj = _norm_project(project)
    package = str(package or "").strip() or "unknown.package"

    live_used = False
    # Fail-closed scope/package/device gate BEFORE any adb/frida invocation.
    pre_scope = scope_policy.check(
        proj, package, "mobile_dynamic", package=package, device_serial=serial
    )
    if not pre_scope.get("allowed"):
        return {
            "status": "OUT_OF_SCOPE",
            "reason": pre_scope.get("reason", "OUT_OF_SCOPE"),
            "package": package,
            "serial": serial or "",
        }
    if fixture is None:
        from backend.worker_exec import is_live_mode
        if not is_live_mode(domain="mobile"):
            return {"status": "SKIPPED_OFFLINE", "package": package}
        collected = _live_collect(proj, package, deeplink, serial)
        if collected.get("_skipped"):
            return {"status": collected["_skipped"], "package": package,
                    "detail": collected.get("_detail", "")}
        fixture = collected
        live_used = True

    fx = dict(fixture or {})
    devices = fx.get("devices") or []
    effective_serial = (
        serial
        or fx.get("serial")
        or fx.get("device_serial")
        or (devices[0] if devices else "")
    )

    scope = scope_policy.check(
        proj, package, "mobile_dynamic", package=package, device_serial=effective_serial
    )
    if not scope.get("allowed"):
        return {
            "status": "OUT_OF_SCOPE",
            "reason": scope.get("reason", "OUT_OF_SCOPE"),
            "package": package,
            "serial": effective_serial or "",
        }
    if live_used and effective_serial != serial:
        post_scope = scope_policy.check(
            proj, package, "mobile_dynamic", package=package, device_serial=effective_serial
        )
        if not post_scope.get("allowed"):
            return {
                "status": "OUT_OF_SCOPE",
                "reason": post_scope.get("reason", "OUT_OF_SCOPE"),
                "package": package,
                "serial": effective_serial or "",
            }

    am_output = str(fx.get("am_start_output") or "")
    logcat = str(fx.get("logcat") or "")
    content_query = str(fx.get("content_query") or "")
    frida_output = str(fx.get("frida_output") or "")
    deeplink = deeplink or fx.get("deeplink") or fx.get("deep_link") or ""
    screenshot_path = str(fx.get("screenshot_path") or "")
    combined_low = "\n".join([am_output, logcat, content_query, frida_output]).lower()

    am_low = am_output.lower()
    deeplink_started = bool(
        fx.get("deeplink_started")
        or ("starting: intent" in am_low)
        or ("status: ok" in am_low)
        or (am_low.strip().startswith("status: ok"))
    )
    if content_query:
        content_query_rows = len([ln for ln in content_query.splitlines() if ln.strip()])
        if content_query_rows == 0:
            content_query_rows = 1
    else:
        try:
            content_query_rows = int(fx.get("content_query_rows") or 0)
        except Exception:
            content_query_rows = 0
    exported_indicator = bool(frida_output.strip()) or bool(fx.get("exported")) or bool(
        fx.get("frida_output_exported")
    )
    intent_redirect = bool(fx.get("intent_redirect")) or "intent redirect" in combined_low \
        or "redirected" in am_low
    pending_intent = bool(fx.get("pending_intent")) or "pendingintent" in combined_low
    cleartext = ("http://" in logcat.lower()) or bool(fx.get("cleartext")) \
        or ("cleartext" in logcat.lower())
    webview_unsafe = bool(fx.get("webview_unsafe")) or any(
        k.lower() in combined_low for k in WEBVIEW_PATTERNS
    )
    # scan any frida/log outputs for crypto token mentions too (informational marker)
    extra_files = {k: str(v) for k, v in fx.get("files", {}).items()} if isinstance(fx.get("files"), dict) else {}

    summary = {
        "verified": True,
        "package": package,
        "platform": "android",
        "serial": effective_serial or "",
        "live": live_used,
        "deeplink": deeplink or "",
        "deeplink_started": deeplink_started,
        "deeplink_exploit": deeplink_started,
        "content_query_rows": content_query_rows,
        "insecure_storage": content_query_rows > 0,
        "exported": exported_indicator,
        "intent_redirect": intent_redirect,
        "pending_intent": pending_intent,
        "cleartext": cleartext,
        "webview_unsafe": webview_unsafe,
    }

    payload = {
        "package": package,
        "serial": effective_serial or "",
        "deeplink": deeplink or "",
        "devices": devices,
        "am_start_output": am_output[:4000],
        "logcat": logcat[:4000],
        "content_query": content_query[:4000],
        "frida_output": frida_output[:4000],
        "frida_script_path": str(fx.get("frida_script_path") or ""),
        "frida_skipped": str(fx.get("frida_skipped") or ""),
        "screenshot_path": screenshot_path,
    }

    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        app = (
            db.query(MobileApp)
            .filter(MobileApp.project == proj, MobileApp.package == package)
            .first()
        )
        if not app:
            app = MobileApp(project=proj, campaign_id=campaign_id or "", package=package,
                            platform="android")
            db.add(app)
            db.commit()
            db.refresh(app)

        tool_ev = store_blob(
            proj,
            "TOOL_OUTPUT",
            json.dumps(payload, sort_keys=True, default=str),
            filename=f"mobile_dynamic_{package.replace('.', '_')}.json",
            campaign_id=campaign_id or "",
            platform="MOBILE",
            target_ref=package,
            summary=summary,
            raw_excerpt=json.dumps(payload, default=str)[:1000],
            tool="mob.adb" if live_used else "mobile_dynamic_fixture",
            created_by="mobile_dynamic",
            db=db,
        )
        tool_ev_id = tool_ev["evidence_id"]

        screenshot_ev_id = ""
        if screenshot_path and os.path.isfile(screenshot_path):
            try:
                shot_ev = store_blob(
                    proj,
                    "SCREENSHOT",
                    source_path=screenshot_path,
                    filename=os.path.basename(screenshot_path) or "screenshot.png",
                    campaign_id=campaign_id or "",
                    platform="MOBILE",
                    target_ref=package,
                    summary={"verified": True, "screenshot": True, "package": package},
                    tool="mob.adb" if live_used else "mobile_dynamic_fixture",
                    created_by="mobile_dynamic",
                    db=db,
                )
                screenshot_ev_id = shot_ev["evidence_id"]
            except Exception:
                screenshot_ev_id = ""

        session = MobileSession(
            project=proj,
            app_id=app.id,
            device_serial=effective_serial or "",
            device_mode=str(fx.get("device_mode") or (
                "emulator" if "emulator" in (effective_serial or "").lower() else "physical"
            )),
            frida_script=str(fx.get("frida_script") or ""),
            logcat_path=str(fx.get("logcat_path") or ""),
            screenshot_path=screenshot_path,
            evidence_id=tool_ev_id,
        )
        db.add(session)
        db.commit()
        db.refresh(session)

        findings_by_cat: Dict[str, List[Dict[str, Any]]] = {}
        evidence_by_cat: Dict[str, str] = {}
        all_findings: List[Dict[str, Any]] = []

        def add_finding(cat: str, **kwargs):
            f = _emit_finding(db, proj, campaign_id, category=cat, evidence_id=tool_ev_id, **kwargs)
            if f:
                findings_by_cat.setdefault(cat, []).append(f)
                evidence_by_cat.setdefault(cat, tool_ev_id)
                all_findings.append(f)
                return f
            return None

        if deeplink_started:
            add_finding(
                "DEEPLINK_EXPLOIT",
                title=f"Deep link successfully started: {deeplink or '(intent)'}",
                severity="HIGH",
                evidence_text=(am_output or "deeplink_started=true")[:1500],
                description="A crafted deep link/intent was accepted by the exported entry point.",
                remediation="Validate deep-link data and require user confirmation for sensitive actions.",
            )
        if exported_indicator:
            add_finding(
                "EXPORTED_COMPONENT",
                title="Exported component reachable during dynamic test",
                severity="HIGH",
                evidence_text=(frida_output or "exported=true")[:1500],
                description="Dynamic instrumentation reached an exported component without a permission guard.",
                remediation="Restrict exported components and enforce permission checks.",
            )
        if content_query_rows > 0:
            add_finding(
                "INSECURE_STORAGE",
                title="Content provider query returned rows without authorization",
                severity="HIGH",
                evidence_text=(content_query or f"content_query_rows={content_query_rows}")[:1500],
                description="Sensitive app data was readable via a content provider query.",
                remediation="Require permissions and validate caller identity on content providers.",
            )
        if intent_redirect:
            add_finding(
                "INTENT_REDIRECT",
                title="Intent redirection observed",
                severity="HIGH",
                evidence_text=(am_output or "intent_redirect=true")[:1500],
                description="The app forwarded an untrusted intent to an internal component.",
                remediation="Use explicit intents and validate wrapped intent extras.",
            )
        if pending_intent:
            add_finding(
                "PENDING_INTENT",
                title="Mutable pending intent / hijack indicator observed",
                severity="MEDIUM",
                evidence_text=(frida_output or "pending_intent=true")[:1500],
                description="A PendingIntent appears mutable or exposed to another app.",
                remediation="Use FLAG_IMMUTABLE and explicit intents for PendingIntent.",
            )
        if cleartext:
            add_finding(
                "CLEARTEXT_TRAFFIC",
                title="Cleartext HTTP traffic observed during dynamic run",
                severity="HIGH",
                evidence_text=(logcat or "cleartext=true")[:1500],
                description="Device logs show cleartext HTTP requests from the app.",
                remediation="Enforce HTTPS/TLS and disable cleartext traffic.",
            )
        if webview_unsafe:
            add_finding(
                "WEBVIEW_CONFIG",
                title="Unsafe WebView behavior observed dynamically",
                severity="HIGH",
                evidence_text=(logcat or "webview_unsafe=true")[:1500],
                description="Dynamic output indicates unsafe WebView settings (JS bridge/file access).",
                remediation="Disable file access and restrict JavaScript interfaces.",
            )

        checked = [
            "EXPORTED_COMPONENT", "DEEP_LINK", "INTENT_REDIRECT", "PENDING_INTENT",
            "WEBVIEW_CONFIG", "INSECURE_STORAGE", "CLEARTEXT_TRAFFIC",
            "DEEPLINK_EXPLOIT",
        ]
        _update_cells(db, proj, campaign_id, package, findings_by_cat, evidence_by_cat, checked)

        return {
            "status": "ok",
            "package": package,
            "serial": effective_serial or "",
            "live": live_used,
            "app_id": app.id,
            "session_id": session.id,
            "evidence_id": tool_ev_id,
            "screenshot_evidence_id": screenshot_ev_id,
            "frida_output": frida_output[:4000],
            "frida_script_path": str(fx.get("frida_script_path") or ""),
            "frida_skipped": str(fx.get("frida_skipped") or ""),
            "markers": summary,
            "findings": all_findings,
            "finding_categories": sorted(findings_by_cat),
        }
    finally:
        if close_db:
            db.close()
