"""Regression tests for Swiss-editorial PDF dossier generation (CLI, API, and UI shape)."""
from __future__ import annotations

import datetime as dt
import http.client
import json
import os
import re
import struct
import threading
import zlib
from pathlib import Path

import pytest

from tunnelscope import cli
from tunnelscope.api import server as S
from tunnelscope.report.pdf import (
    GRID_W,
    THEMES,
    VALID_LEVELS,
    VALID_THEMES,
    _FONTS_DIR,
    _WINANSI_MAP,
    _sanitize,
    _split_long_token,
    _text_width,
    _wrap_text,
    render_pdf,
    render_pdf_from_analysis,
)
from tunnelscope.report.report import analyze

CAP_DIR = Path(__file__).resolve().parents[1] / "testbed" / "captures"
CAP_DG = CAP_DIR / "pq-downgrade.pcap"
CAP_PQ = CAP_DIR / "pq-mlkem768.pcap"
CAP_CLS = CAP_DIR / "classical-baseline-6.1.0.pcap"


def _extract_pdf_streams(pdf_bytes: bytes) -> list[str]:
    assert pdf_bytes.startswith(b"%PDF-1.4\n")
    assert pdf_bytes.rstrip().endswith(b"%%EOF")
    streams = []
    # Match stream headers so embedded binary TrueType `/Length1` streams are separated from page content streams.
    for m in re.finditer(rb"(<<[^>]*>>)\s*stream\n(.*?)\nendstream", pdf_bytes, flags=re.S):
        if b"/Length1 " in m.group(1):
            continue
        streams.append(zlib.decompress(m.group(2)).decode("latin-1"))
    return streams


def _pdf_text(streams: list[str]) -> str:
    tokens: list[str] = []
    for st in streams:
        for m in re.finditer(r"\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*Tj", st):
            raw = m.group(1).replace(r"\(", "(").replace(r"\)", ")").replace(r"\\", "\\")
            tokens.append(raw)
    return "\n".join(tokens)


def test_render_pdf_structure_canonical_editorial_and_honesty():
    assert VALID_THEMES == ("editorial",)
    for level in VALID_LEVELS:
        pdf_bytes = render_pdf(str(CAP_DG), level=level, theme="editorial")
        streams = _extract_pdf_streams(pdf_bytes)
        assert len(streams) >= 1
        combined_ops = "\n".join(streams)
        text = _pdf_text(streams)

        # Canonical Swiss palette, OFL TTF embedding, faceted letterhead & 3D bas-relief tunnel shadings
        assert "0.0314 0.0314 0.0431 rg" in combined_ops
        assert b"/ShadingType 2" in pdf_bytes
        assert b"/ShadingType 3" in pdf_bytes
        assert b"/ExtGState" in pdf_bytes
        assert b"/BaseFont /Inter-Regular" in pdf_bytes
        assert b"/BaseFont /IBMPlexMono-Regular" in pdf_bytes

        # KPI cards contain concise values only (no verbose overflow descriptions)
        assert "DOWNGRADE" in text
        assert "TUNNELSCOPE" in text
        assert "TUNNELSCOPE DOSSIER" not in text
        assert "PQ NOT SELECTED" in text
        assert "DST-PQ-DOWNGRADE" in text
        assert "Absence of evidence is never compliance." in text
        assert f"PAGE 01 / {len(streams):02d}" in text

        if level in ("tech", "both"):
            assert "NOT OBSERVABLE" in text or "NOT_OBSERVABLE" in text
            assert "INDIAN REGULATORY CONTEXT" in text


def test_render_pdf_pq_and_zero_sa_honesty(tmp_path):
    pq_bytes = render_pdf(str(CAP_PQ), level="exec", theme="editorial")
    pq_text = _pdf_text(_extract_pdf_streams(pq_bytes))
    assert "PQ HYBRID" in pq_text

    # 0-SA case via direct normalized input
    empty_bytes = render_pdf_from_analysis({"filename": "empty.pcap", "sas": []})
    empty_text = _pdf_text(_extract_pdf_streams(empty_bytes))
    assert "No IPsec / IKE security associations were observed" in empty_text


def test_render_pdf_from_dashboard_analysis_json():
    a = analyze(str(CAP_DG))
    payload = S.analysis_json(a, "pq-downgrade.pcap")
    # Multi-SA list mimicking dashboard FleetRegister export
    multi_payload = {"filename": "fleet-export", "title": "Fleet Assessment Dossier", "sas": payload["sas"] * 2}
    pdf_bytes = render_pdf_from_analysis(multi_payload, level="both", theme="editorial")
    streams = _extract_pdf_streams(pdf_bytes)
    text = _pdf_text(streams)
    assert "Fleet Assessment Dossier" in text
    assert "SA 01" in text and "SA 02" in text
    assert "2 SA(S)" in text


def test_cli_pdf_subcommand_writes_valid_pdf(tmp_path, capsys):
    out_file = tmp_path / "dossier.pdf"
    rc = cli.main(["pdf", str(CAP_CLS), "-o", str(out_file), "--level", "both", "--theme", "editorial"])
    assert rc == 0
    assert out_file.is_file()
    data = out_file.read_bytes()
    streams = _extract_pdf_streams(data)
    text = _pdf_text(streams)
    assert "TUNNELSCOPE" in text
    captured_out = capsys.readouterr().out.lower()
    assert "wrote" in captured_out
    assert str(out_file).lower() in captured_out
    assert out_file.stat().st_size > 1000


def _http(port: int, method: str, path: str, body: bytes | None = None, headers: dict[str, str] | None = None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    c.request(method, path, body=body, headers=headers or {})
    r = c.getresponse()
    return r.status, dict(r.getheaders()), r.read()


def test_server_report_pdf_json_and_pcap_endpoints():
    srv = S.make_server(0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        port = srv.server_address[1]
        # 1. JSON payload from analyzed capture
        analyzed = S.analysis_json(analyze(str(CAP_DG)), "pq-downgrade.pcap")
        st, hdrs, raw = _http(
            port, "POST", "/api/report/pdf?name=pq-downgrade.pcap&level=both&theme=editorial",
            body=json.dumps(analyzed).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        assert st == 200
        assert hdrs.get("Content-Type") == "application/pdf"
        assert "pq-downgrade-tunnelscope.pdf" in hdrs.get("Content-Disposition", "")
        assert "DST-PQ-DOWNGRADE" in _pdf_text(_extract_pdf_streams(raw))

        # 2. Raw pcap upload endpoint (canonical editorial light theme)
        st2, hdrs2, raw2 = _http(
            port, "POST", "/api/report/pdf?name=mlkem.pcap&level=exec&theme=editorial",
            body=CAP_PQ.read_bytes(),
        )
        assert st2 == 200 and hdrs2.get("Content-Type") == "application/pdf"
        assert "PQ HYBRID" in _pdf_text(_extract_pdf_streams(raw2))

        # 3. Invalid params / payloads fail cleanly with 400
        st3, _, err3 = _http(
            port, "POST", "/api/report/pdf?theme=neon",
            body=b"{}", headers={"Content-Type": "application/json"},
        )
        assert st3 == 400 and "theme" in json.loads(err3)["error"]

        st4, _, err4 = _http(port, "POST", "/api/report/pdf?name=bad.pcap", body=b"NOTAPCAP")
        assert st4 == 400 and "magic" in json.loads(err4)["error"]
    finally:
        srv.shutdown()


def test_server_report_pdf_works_in_public_demo_with_size_limit(monkeypatch):
    monkeypatch.setenv(S.DEMO_ENV, "1")
    srv = S.make_server(0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        port = srv.server_address[1]
        analyzed = S.analysis_json(analyze(str(CAP_DG)), "pq-downgrade.pcap")
        st, hdrs, raw = _http(
            port, "POST", "/api/report/pdf?name=demo.pcap",
            body=json.dumps(analyzed).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        assert st == 200 and hdrs.get("Content-Type") == "application/pdf"
        _extract_pdf_streams(raw)

        # Oversized binary upload rejected before reading
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
        c.putrequest("POST", "/api/report/pdf?name=huge.pcap")
        c.putheader("Content-Length", str(S.DEMO_MAX_UPLOAD_BYTES + 1))
        c.endheaders()
        r = c.getresponse()
        assert r.status == 413
    finally:
        srv.shutdown()


def _inspect_ttf_winansi_outlines(ttf_path: Path) -> tuple[set[int], set[int]]:
    """Return (mapped_winansi_cps, non_empty_outline_cps) using pure stdlib struct."""
    data = ttf_path.read_bytes()
    _sfnt, num_tables = struct.unpack(">IH", data[:6])
    tables: dict[bytes, bytes] = {}
    for i in range(num_tables):
        off = 12 + i * 16
        tag, _csum, toff, tlen = struct.unpack(">4sIII", data[off : off + 16])
        tables[tag] = data[toff : toff + tlen]

    index_to_loc_fmt = struct.unpack(">h", tables[b"head"][50:52])[0]
    loca = tables[b"loca"]
    if index_to_loc_fmt == 0:
        offsets = [v * 2 for v in struct.unpack(f">{len(loca) // 2}H", loca)]
    else:
        offsets = list(struct.unpack(f">{len(loca) // 4}I", loca))

    cmap = tables[b"cmap"]
    num_sub = struct.unpack(">HH", cmap[:4])[1]
    sub_off = 0
    for i in range(num_sub):
        plat, enc, off = struct.unpack(">HHI", cmap[4 + i * 8 : 12 + i * 8])
        if (plat, enc) == (3, 1):
            sub_off = off
            break
    seg_cnt = struct.unpack(">H", cmap[sub_off + 6 : sub_off + 8])[0] // 2
    p = sub_off + 14
    ends = struct.unpack(f">{seg_cnt}H", cmap[p : p + 2 * seg_cnt])
    p += 2 * seg_cnt + 2
    starts = struct.unpack(f">{seg_cnt}H", cmap[p : p + 2 * seg_cnt])
    p += 2 * seg_cnt
    deltas = struct.unpack(f">{seg_cnt}h", cmap[p : p + 2 * seg_cnt])
    p += 2 * seg_cnt
    ranges = struct.unpack(f">{seg_cnt}H", cmap[p : p + 2 * seg_cnt])
    range_base = p

    def gid_for(cp: int) -> int:
        for i in range(seg_cnt):
            if starts[i] <= cp <= ends[i]:
                if ranges[i] == 0:
                    return (cp + deltas[i]) & 0xFFFF
                addr = range_base + 2 * i + ranges[i] + 2 * (cp - starts[i])
                g = struct.unpack(">H", cmap[addr : addr + 2])[0]
                return ((g + deltas[i]) & 0xFFFF) if g else 0
        return 0

    winansi_cps = set(range(0x20, 0x7F)) | {ord(ch) for ch in _WINANSI_MAP} | set(range(0xA0, 0x100))
    mapped: set[int] = set()
    non_empty: set[int] = set()
    for cp in winansi_cps:
        gid = gid_for(cp)
        if gid > 0:
            mapped.add(cp)
            if gid + 1 < len(offsets) and offsets[gid + 1] > offsets[gid]:
                non_empty.add(cp)
    return mapped, non_empty


def test_pdf_font_winansi_coverage_ofl_and_sanitization():
    ofl_txt = (_FONTS_DIR / "LICENSE-OFL.txt").read_text(encoding="utf-8")
    assert "SIL OPEN FONT LICENSE Version 1.1" in ofl_txt
    assert "PERMISSION & CONDITIONS" in ofl_txt

    for name in ("Inter-Regular.ttf", "Inter-Medium.ttf", "Inter-SemiBold.ttf"):
        mapped, non_empty = _inspect_ttf_winansi_outlines(_FONTS_DIR / name)
        assert len(mapped) == 218
        # All 216 printable non-space WinAnsi codepoints (excluding 0x20 and 0xA0) have glyph outlines
        assert len(non_empty) == 216

    for name in ("IBMPlexMono-Regular.ttf", "IBMPlexMono-SemiBold.ttf"):
        mapped, non_empty = _inspect_ttf_winansi_outlines(_FONTS_DIR / name)
        # IBM Plex Mono omits U+00A4 upstream; all other 217 WinAnsi codepoints are mapped with outlines
        assert len(mapped) == 217
        assert len(non_empty) == 215

    assert _sanitize("A\x00B\x07C\nD\r\nE\tF", preserve_newlines=True) == "ABC\nD\nE F"
    assert _wrap_text("Line1\nLine2\n\nLine3", 400.0, 8.0) == ["Line1", "Line2", "", "Line3"]
    for chunk in _split_long_token("aaaaaaaaaaaa,,,,,,,,,,,,,,,", 32.0, 8.0):
        assert _text_width(chunk, 8.0) <= 32.0 + 1e-6

    accented = "Café résumé naïve — §1 €100 ™ £ ¥ Š Œ ² ³ ¼ ½ ß"
    pdf_bytes = render_pdf_from_analysis(
        {
            "filename": "café-naïve.pcap",
            "title": accented + " ¤",
            "sas": [
                {
                    "src": "10.0.0.1",
                    "dst": "10.0.0.2",
                    "posture": "classical",
                    "findings": [
                        {
                            "attribute": "ike_encr",
                            "label": "Encryption",
                            "status": "OBSERVED",
                            "value": "AES-\u00a4-128",
                            "vantage": "T1",
                            "method": "wire",
                        }
                    ],
                }
            ],
        },
        source="test-\u00a4.pcap",
        level="both",
    )
    streams = _extract_pdf_streams(pdf_bytes)
    joined = "\n".join(streams)
    assert "Caf\\351 r\\351sum\\351 na\\357ve" in joined
    # Sans (Inter) keeps U+00A4 (\244), while Mono (IBMPlexMono, which lacks U+00A4) falls back to '?' (zero blank gaps)
    assert "\\244) Tj" in joined
    assert "test-?.pcap" in joined
    assert "AES-?-128" in joined
    # Invisible TUNNELSCOPE wordmark uses positive letter-spacing to match geometric vector width
    assert re.search(r"BT /SansBold 11\.40 Tf .*? 1\.[0-9]{3} Tc 3 Tr .*? \(TUNNELSCOPE\) Tj", streams[0])


def test_pdf_defensive_normalization_nan_inf_naive_tz_and_titles():
    malformed = {
        "filename": "/",
        "title": "   \t   ",
        "sas": [
            {
                "src": None,
                "dst": None,
                "ike_spi": None,
                "posture": None,
                "risk": {"threats": [{"id": "TH-01", "name": "Test", "status": None}], "risk": None, "confidence": None},
                "scores": {
                    "NONE_SC": None,
                    "NAN_SC": {"score": float("nan"), "coverage": float("inf"), "counts": None, "note": None},
                    "INF_SC": {"score": float("inf"), "coverage": None, "counts": {"pass": None, "fail": None}},
                },
                "verdicts": [
                    {"verdict": None, "rule_id": None, "baseline": None, "severity": None, "observed": {"label": "SSH", "probability": float("nan")}},
                    {"verdict": "FAIL", "rule_id": "R-2", "observed": float("inf")},
                ],
                "findings": [
                    {"attribute": "ike_version", "status": None, "value": float("nan"), "vantage": None, "method": None},
                ],
                "known_vulnerabilities": {
                    "products": [
                        {"implementation": "strongSwan", "counts": None, "sources": "nvd", "top": ["CVE-2024-0001"]},
                    ]
                },
            },
            {
                "risk": {"risk": {"score": None}},
            },
        ],
    }
    naive_dt = dt.datetime(2026, 1, 15, 12, 30)
    pdf_bytes = render_pdf_from_analysis(malformed, level="both", source="/", generated_at=naive_dt)
    streams = _extract_pdf_streams(pdf_bytes)
    text = _pdf_text(streams)
    assert "2026-01-15 12:30 UTC" in text
    assert "Security Assessment & Posture Dossier" in text
    assert "SOURCE capture" in text
    assert "N/A" in text
    assert "nan/100" not in text.lower()
    assert "inf/100" not in text.lower()

    # Over-2-line title adds ellipsis without clipping silently
    long_title = "Extremely Long Cryptographic Posture And Post-Quantum Downgrade Forensic Dossier Across Multiple Sites And Autonomous Systems"
    long_bytes = render_pdf_from_analysis({"filename": "a.pcap", "sas": []}, title=long_title)
    long_text = _pdf_text(_extract_pdf_streams(long_bytes))
    assert "..." in long_text


def test_pdf_long_sa_headers_clamped_chips_multipage_rows_and_cached_shadings():
    long_detail = " ".join(f"word{i:03d}" for i in range(420))
    long_brief = "\n".join(f"Brief paragraph {i}: evidence remains bounded to passive wire visibility." for i in range(95))
    long_gaps = [{"attribute": f"attr_{i}", "note": "not observable from this passive vantage point"} for i in range(90)]
    payload = {
        "filename": "fleet-stress.pcap",
        "sas": [
            {
                "src": "2001:0db8:85a3:0000:0000:8a2e:0370:7334",
                "dst": "2001:0db8:85a3:0000:0000:8a2e:0370:7335",
                "ike_spi": "0123456789abcdef" * 8,
                "posture": "DOWNGRADED",
                "risk": {
                    "risk": {"score": 80, "present": 1},
                    "confidence": {"score": 90},
                    "threats": [
                        {"id": "TH-01", "name": "Long Threat", "status": "EXTREMELY_LONG_CUSTOM_STATUS_PILL", "reason": long_detail}
                    ],
                },
                "explanation": {"headline": long_brief},
                "verdicts": [{"verdict": "FAIL", "rule_id": "R-LONG", "baseline": "TEST", "severity": "high", "message": long_detail}],
                "gaps": long_gaps,
            }
        ],
    }
    pdf_bytes = render_pdf_from_analysis(payload, level="both")
    streams = _extract_pdf_streams(pdf_bytes)
    assert len(streams) >= 5

    # Every non-footer text line stays above MARGIN_B (bottom-up PDF y >= 50.0)
    footer_txt = "Absence of evidence is never compliance."
    for st in streams:
        for m in re.finditer(r"1 0 0 1 ([0-9.-]+) ([0-9.-]+) Tm (\([^)]*\)) Tj", st):
            y_val = float(m.group(2))
            lit = m.group(3)
            if footer_txt in lit or "PAGE " in lit:
                assert y_val == pytest.approx(23.0, abs=0.1)
            else:
                assert y_val >= 50.0, f"Text {lit} overflowed into footer at y={y_val}"

    # Verify /Shading deduplication across multi-page fleet PDFs
    fleet_sa = {
        "src": "10.0.0.1",
        "dst": "10.0.0.2",
        "ike_spi": "aaaa_bbbb",
        "posture": "classical",
        "verdicts": [{"verdict": "PASS", "rule_id": f"R-{i}", "baseline": "B", "severity": "low", "message": "ok"} for i in range(12)],
    }
    fleet_bytes = render_pdf_from_analysis({"filename": "fleet.pcap", "sas": [fleet_sa] * 24}, level="both")
    fleet_streams = _extract_pdf_streams(fleet_bytes)
    assert len(fleet_streams) >= 12
    assert fleet_bytes.count(b"/ShadingType ") <= 16


def test_pdf_audience_levels_are_distinct_and_use_explain_output():
    exec_text = _pdf_text(_extract_pdf_streams(render_pdf(str(CAP_DG), level="exec", theme="editorial")))
    tech_text = _pdf_text(_extract_pdf_streams(render_pdf(str(CAP_DG), level="tech", theme="editorial")))
    both_text = _pdf_text(_extract_pdf_streams(render_pdf(str(CAP_DG), level="both", theme="editorial")))

    # Non-technical brief: plain-English summary/issues + regulatory summary, no wire/SPI/evidence/threat tables
    assert "Executive Cryptographic Posture Brief" in exec_text
    assert "EXECUTIVE BRIEF" in exec_text
    assert "KEY ISSUES" in exec_text
    assert "What was found:" in exec_text
    assert "DST-PQ-DOWNGRADE" in exec_text
    assert "INDIAN REGULATORY SUMMARY (CONTEXT ONLY)" in exec_text
    assert "IKE SPI" not in exec_text
    assert "EVIDENCE TRAIL" not in exec_text
    assert "RULE VERDICTS" not in exec_text
    assert "LIK / IMP" not in exec_text

    # Technical assessment: wire details, threats, verdicts, evidence trail, no executive brief prose
    assert "Technical Wire & Evidence Assessment" in tech_text
    assert "IKE SPI" in tech_text
    assert "EVIDENCE TRAIL" in tech_text
    assert "RULE VERDICTS" in tech_text
    assert "LIK / IMP" in tech_text
    assert "INDIAN REGULATORY CONTEXT (EVIDENCE ONLY)" in tech_text
    assert "EXECUTIVE BRIEF" not in tech_text
    assert "ANALYST BRIEF" not in tech_text

    # Combined dossier: includes plain-English brief, divider, and full technical sections
    assert "Security Assessment & Posture Dossier" in both_text
    assert "ANALYST BRIEF" in both_text
    assert "TECHNICAL ASSESSMENT" in both_text
    assert "IKE SPI" in both_text
    assert "EVIDENCE TRAIL" in both_text
    assert "RULE VERDICTS" in both_text
    assert "LIK / IMP" in both_text


def test_server_report_pdf_level_filenames():
    srv = S.make_server(0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        port = srv.server_address[1]
        analyzed = S.analysis_json(analyze(str(CAP_DG)), "pq-downgrade.pcap")
        body = json.dumps(analyzed).encode("utf-8")
        hdrs_in = {"Content-Type": "application/json"}

        for level, expected_name in (
            ("exec", "pq-downgrade-tunnelscope-non-technical.pdf"),
            ("tech", "pq-downgrade-tunnelscope-technical.pdf"),
            ("both", "pq-downgrade-tunnelscope.pdf"),
        ):
            st, hdrs, raw = _http(
                port, "POST", f"/api/report/pdf?name=pq-downgrade.pcap&level={level}&theme=editorial",
                body=body, headers=hdrs_in,
            )
            assert st == 200
            assert hdrs.get("Content-Type") == "application/pdf"
            assert f'filename="{expected_name}"' in hdrs.get("Content-Disposition", "")
            _extract_pdf_streams(raw)
    finally:
        srv.shutdown()
