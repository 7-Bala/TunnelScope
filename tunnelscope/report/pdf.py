"""Canonical Swiss-editorial light PDF dossier generator (zero runtime dependencies).

Implements TunnelScope's unified Swiss monograph template across CLI, API, and
dashboard exports:
- Cool-grey faceted architectural letterhead (`KuficaBold` vector wordmark only;
  no squircle logo in the header) uniform across every capture posture.
- Subtle 3D architectural 1-point perspective tunnel corridor watermark centered
  on every page, harmonized with the letterhead's faceted cool-grey lighting.
- Fixed left-rail section index (`01`..`06`) paired with cleanly centered KPI
  metrics (headline values only, zero box overflow), centered 4-column Baselines
  scorecard with sub-row notes, separated Threat cards (`6pt` vertical gap), and
  centered editorial tables preserving TunnelScope's epistemic evidence labels.
"""
from __future__ import annotations

import datetime as _dt
import functools
import hashlib
import math
import re
import struct
import unicodedata
import zlib
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from ..assess.context import _tally, _when, clause_evidence, load_context
from ..explain.explain import GLOSSARY, explain_sa
from .labels import label
from .report import analyze

# A4 portrait dimensions in PDF points (72 dpi).
PAGE_W = 595.28
PAGE_H = 841.89
MARGIN_L = 42.0
MARGIN_R = 42.0
MARGIN_T = 32.0
MARGIN_B = 50.0
CONTENT_W = PAGE_W - MARGIN_L - MARGIN_R  # 511.28 pt
RAIL_W = 104.0
GRID_X = MARGIN_L + RAIL_W                # 146.00 pt
GRID_W = CONTENT_W - RAIL_W               # 407.28 pt

_FONTS_DIR = Path(__file__).resolve().parent / "fonts"

# Canonical Light Editorial Monochrome & TunnelScope Accent Palette
_CANONICAL_PALETTE: dict[str, tuple[int, int, int]] = {
    "obsidian": (8, 8, 11),           # #08080B
    "ink": (20, 20, 26),              # #14141A
    "ink_muted": (82, 84, 96),        # #525460
    "ink_faint": (118, 120, 134),     # #767886
    "silver": (199, 202, 209),        # #C7CAD1
    "violet": (139, 92, 246),         # #8B5CF6
    "violet_text": (91, 33, 182),     # #5B21B6
    "violet_wash": (244, 240, 254),   # #F4F0FE
    "pos_text": (21, 128, 61),        # #15803D
    "pos_wash": (238, 250, 243),      # #EEFAF3
    "warn": (242, 179, 61),           # #F2B33D
    "warn_text": (161, 98, 7),        # #A16207
    "warn_wash": (254, 247, 234),     # #FEF7EA
    "neg_text": (185, 28, 28),        # #B91C1C
    "neg_wash": (253, 240, 240),      # #FDF0F0
    "mono_wash": (244, 245, 249),     # #F4F5F9
    "page_bg": (255, 255, 255),       # #FFFFFF
    "card_bg": (248, 249, 252),       # #F8F9FC
    "row_alt": (250, 250, 253),
    "rule": (224, 226, 234),          # #E0E2EA
    "rule_strong": (24, 24, 32),      # #181820
    # Faceted cool-grey header planes & 3D bas-relief shading stops
    "facet_a0": (234, 236, 243),
    "facet_a1": (247, 247, 250),
    "facet_b0": (223, 225, 235),
    "facet_b1": (245, 246, 249),
    "facet_c0": (229, 231, 240),
    "facet_c1": (250, 250, 252),
    "facet_edge": (212, 214, 224),
    "relief_shadow": (104, 110, 130),
    "relief_plane": (208, 212, 226),
    "relief_plane_soft": (222, 225, 236),
    "bot_stage": (236, 238, 244),
}

THEMES: dict[str, dict[str, tuple[int, int, int]]] = {
    "editorial": _CANONICAL_PALETTE,
}

VALID_THEMES = tuple(THEMES.keys())
VALID_LEVELS = ("exec", "tech", "both")

# Exact geometric vector outlines for KuficaBold wordmark "TUNNELSCOPE".
_KUFICA_WORDMARK: tuple[tuple[str, float, tuple[tuple[Any, ...], ...]], ...] = (
    ("T", 338.9, (("m", 324.2, 700.2), ("l", 324.2, 598.6), ("l", 222.2, 598.6), ("l", 222.2, 0), ("l", 116.7, 0), ("l", 116.7, 598.6), ("l", 14.6, 598.6), ("l", 14.6, 700.2), ("h",))),
    ("U", 342.3, (("m", 317.9, 700.2), ("l", 317.9, 0), ("l", 24.4, 0), ("l", 24.4, 700.2), ("l", 129.9, 700.2), ("l", 129.9, 101.6), ("l", 212.4, 101.6), ("l", 212.4, 700.2), ("h",))),
    ("N", 337.9, (("m", 24.4, 700.2), ("l", 201.7, 700.2), ("l", 313.5, 596.2), ("l", 313.5, 0), ("l", 208.0, 0), ("l", 208.0, 548.8), ("l", 155.3, 598.6), ("l", 129.9, 598.6), ("l", 129.9, 0), ("l", 24.4, 0), ("h",))),
    ("N", 337.9, (("m", 24.4, 700.2), ("l", 201.7, 700.2), ("l", 313.5, 596.2), ("l", 313.5, 0), ("l", 208.0, 0), ("l", 208.0, 548.8), ("l", 155.3, 598.6), ("l", 129.9, 598.6), ("l", 129.9, 0), ("l", 24.4, 0), ("h",))),
    ("E", 304.7, (("m", 267.1, 419.9), ("l", 267.1, 318.4), ("l", 129.9, 318.4), ("l", 129.9, 101.6), ("l", 290.0, 101.6), ("l", 290.0, 0), ("l", 24.4, 0), ("l", 24.4, 700.2), ("l", 290.0, 700.2), ("l", 290.0, 598.6), ("l", 129.9, 598.6), ("l", 129.9, 419.9), ("h",))),
    ("L", 292.5, (("m", 129.9, 101.6), ("l", 277.8, 101.6), ("l", 277.8, 0), ("l", 24.4, 0), ("l", 24.4, 700.2), ("l", 129.9, 700.2), ("h",))),
    ("S", 303.2, (("m", 278.8, 0), ("l", 24.4, 0), ("l", 24.4, 101.6), ("l", 173.3, 101.6), ("l", 173.3, 271.5), ("l", 24.4, 409.7), ("l", 24.4, 700.2), ("l", 278.8, 700.2), ("l", 278.8, 598.6), ("l", 129.9, 598.6), ("l", 129.9, 457.5), ("l", 278.8, 318.8), ("h",))),
    ("C", 327.1, (("m", 197.3, 509.3), ("l", 197.3, 598.6), ("l", 129.9, 598.6), ("l", 129.9, 101.6), ("l", 197.3, 101.6), ("l", 197.3, 190.9), ("l", 302.7, 190.9), ("l", 302.7, 0), ("l", 24.4, 0), ("l", 24.4, 700.2), ("l", 302.7, 700.2), ("l", 302.7, 509.3), ("h",))),
    ("O", 342.3, (("m", 24.4, 700.2), ("l", 317.9, 700.2), ("l", 317.9, 0), ("l", 24.4, 0), ("h",), ("m", 212.4, 101.6), ("l", 212.4, 598.6), ("l", 129.9, 598.6), ("l", 129.9, 101.6), ("h",))),
    ("P", 332.0, (("m", 24.4, 0), ("l", 24.4, 700.2), ("l", 307.6, 700.2), ("l", 307.6, 402.3), ("l", 129.9, 237.3), ("l", 129.9, 0), ("h",), ("m", 202.1, 449.2), ("l", 202.1, 598.6), ("l", 129.9, 598.6), ("l", 129.9, 382.3), ("h",))),
    ("E", 304.7, (("m", 267.1, 419.9), ("l", 267.1, 318.4), ("l", 129.9, 318.4), ("l", 129.9, 101.6), ("l", 290.0, 101.6), ("l", 290.0, 0), ("l", 24.4, 0), ("l", 24.4, 700.2), ("l", 290.0, 700.2), ("l", 290.0, 598.6), ("l", 129.9, 598.6), ("l", 129.9, 419.9), ("h",))),
)

_WINANSI_MAP: dict[str, int] = {
    "\u20ac": 0x80, "\u201a": 0x82, "\u0192": 0x83, "\u201e": 0x84,
    "\u2026": 0x85, "\u2020": 0x86, "\u2021": 0x87, "\u02c6": 0x88,
    "\u2030": 0x89, "\u0160": 0x8A, "\u2039": 0x8B, "\u0152": 0x8C,
    "\u017d": 0x8E, "\u2018": 0x91, "\u2019": 0x92, "\u201c": 0x93,
    "\u201d": 0x94, "\u2022": 0x95, "\u2013": 0x96, "\u2014": 0x97,
    "\u02dc": 0x98, "\u2122": 0x99, "\u0161": 0x9A, "\u203a": 0x9B,
    "\u0153": 0x9C, "\u017e": 0x9E, "\u0178": 0x9F,
}
_REVERSE_WINANSI = {v: ord(k) for k, v in _WINANSI_MAP.items()}
_ASCII_FALLBACKS = {
    "\u2194": "<->", "\u2192": "->", "\u2190": "<-",
    "\u2264": "<=", "\u2265": ">=", "\u2260": "!=",
    "\u2713": "OK", "\u2714": "OK", "\u2715": "X", "\u2717": "X", "\u2718": "X",
    "\u25cf": "\u2022", "\u25cb": "o", "\u25aa": "-",
    "\u2010": "-", "\u2011": "-", "\u2212": "-",
    "\u202f": " ", "\u200b": "", "\ufeff": "",
}
_BOILERPLATE_NOTE_RE = re.compile(
    r"^\d+/\d+ assessable rules pass \(severity-weighted\); 0 not assessable$"
)


@dataclass(frozen=True)
class _TTFMetrics:
    ps_name: str
    raw_bytes: bytes
    bbox: tuple[int, int, int, int]
    ascent: int
    descent: int
    cap_height: int
    stem_v: int
    flags: int
    widths: tuple[int, ...]
    supported: frozenset[int]


def _parse_ttf_metrics(ttf_path: Path, *, mono: bool = False, bold: bool = False) -> _TTFMetrics:
    data = ttf_path.read_bytes()
    _sfnt, num_tables = struct.unpack(">IH", data[:6])
    tables: dict[bytes, bytes] = {}
    for i in range(num_tables):
        off = 12 + i * 16
        tag, _csum, toff, tlen = struct.unpack(">4sIII", data[off : off + 16])
        tables[tag] = data[toff : toff + tlen]

    head = tables[b"head"]
    upm = struct.unpack(">H", head[18:20])[0]
    x_min, y_min, x_max, y_max = struct.unpack(">hhhh", head[36:44])
    hhea = tables[b"hhea"]
    ascent, descent = struct.unpack(">hh", hhea[4:8])
    num_hmetrics = struct.unpack(">H", hhea[34:36])[0]
    hmtx = tables[b"hmtx"]
    advances: list[int] = []
    last_adv = 0
    for i in range(num_hmetrics):
        adv = struct.unpack(">H", hmtx[i * 4 : i * 4 + 2])[0]
        advances.append(adv)
        last_adv = adv
    num_glyphs = struct.unpack(">H", tables[b"maxp"][4:6])[0]
    while len(advances) < num_glyphs:
        advances.append(last_adv)

    cmap = tables[b"cmap"]
    num_sub = struct.unpack(">HH", cmap[:4])[1]
    sub_off = 0
    for i in range(num_sub):
        plat, enc, off = struct.unpack(">HHI", cmap[4 + i * 8 : 12 + i * 8])
        if (plat, enc) == (3, 1):
            sub_off = off
            break
    seg_x2 = struct.unpack(">H", cmap[sub_off + 6 : sub_off + 8])[0]
    seg_cnt = seg_x2 // 2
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

    scale = 1000.0 / upm
    widths: list[int] = []
    supported: set[int] = set()
    for code in range(0x20, 0x100):
        cp = _REVERSE_WINANSI.get(code, code)
        gid = gid_for(cp)
        if gid > 0:
            supported.add(code)
        w = advances[gid] if gid < len(advances) else advances[0]
        widths.append(round(w * scale))

    cap_height = round(ascent * scale * 0.74)
    if b"OS/2" in tables and len(tables[b"OS/2"]) >= 90:
        cap_h = struct.unpack(">h", tables[b"OS/2"][88:90])[0]
        if cap_h > 0:
            cap_height = round(cap_h * scale)

    flags = 32 | (1 if mono else 0) | (1 << 18 if bold else 0)
    return _TTFMetrics(
        ps_name=ttf_path.stem.replace(" ", ""),
        raw_bytes=data,
        bbox=(round(x_min * scale), round(y_min * scale), round(x_max * scale), round(y_max * scale)),
        ascent=round(ascent * scale),
        descent=round(descent * scale),
        cap_height=cap_height,
        stem_v=118 if bold else 76,
        flags=flags,
        widths=tuple(widths),
        supported=frozenset(supported),
    )


@functools.lru_cache(maxsize=1)
def _load_fonts() -> dict[str, _TTFMetrics]:
    return {
        "Sans": _parse_ttf_metrics(_FONTS_DIR / "Inter-Regular.ttf"),
        "SansMed": _parse_ttf_metrics(_FONTS_DIR / "Inter-Medium.ttf"),
        "SansBold": _parse_ttf_metrics(_FONTS_DIR / "Inter-SemiBold.ttf", bold=True),
        "Mono": _parse_ttf_metrics(_FONTS_DIR / "IBMPlexMono-Regular.ttf", mono=True),
        "MonoBold": _parse_ttf_metrics(_FONTS_DIR / "IBMPlexMono-SemiBold.ttf", mono=True, bold=True),
    }


def _is_winansi_char(ch: str) -> bool:
    o = ord(ch)
    return 0x20 <= o <= 0x7E or ch in _WINANSI_MAP or 0xA0 <= o <= 0xFF


def _sanitize(text: Any, *, preserve_newlines: bool = False) -> str:
    s = "" if text is None else str(text)
    for src_ch, repl in _ASCII_FALLBACKS.items():
        if src_ch in s:
            s = s.replace(src_ch, repl)
    s = s.replace("\r\n", "\n").replace("\r", "\n")
    out: list[str] = []
    for ch in s:
        o = ord(ch)
        if ch == "\n":
            out.append("\n" if preserve_newlines else " ")
        elif ch == "\t":
            out.append(" ")
        elif o < 0x20 or o == 0x7F:
            continue
        elif _is_winansi_char(ch):
            out.append(ch)
        else:
            decomposed = [
                dc for dc in unicodedata.normalize("NFKD", ch)
                if not unicodedata.combining(dc) and _is_winansi_char(dc)
            ]
            if decomposed:
                out.extend(decomposed)
            elif unicodedata.category(ch) not in ("Cf", "Mn", "Mc", "Me"):
                out.append("?")
    return "".join(out)


def _to_winansi(text: str, font_key: str | None = None) -> bytes:
    supported = _load_fonts()[font_key].supported if font_key else None
    buf = bytearray()
    for ch in _sanitize(text):
        o = ord(ch)
        if o <= 0x7E:
            code = o
        elif ch in _WINANSI_MAP:
            code = _WINANSI_MAP[ch]
        elif 0xA0 <= o <= 0xFF:
            code = o
        else:
            code = ord("?")
        if supported is not None and code not in supported:
            code = ord("?")
        buf.append(code)
    return bytes(buf)


def _pdf_literal(text: str, font_key: str | None = None) -> str:
    raw = _to_winansi(text, font_key=font_key)
    parts: list[str] = []
    for b in raw:
        if b == ord("\\"):
            parts.append("\\\\")
        elif b == ord("("):
            parts.append("\\(")
        elif b == ord(")"):
            parts.append("\\)")
        elif 0x20 <= b <= 0x7E:
            parts.append(chr(b))
        else:
            parts.append(f"\\{b:03o}")
    return "(" + "".join(parts) + ")"


def _font_key(bold: bool, mono: bool, medium: bool = False) -> str:
    if mono:
        return "MonoBold" if bold else "Mono"
    if bold:
        return "SansBold"
    if medium:
        return "SansMed"
    return "Sans"


def _text_width(text: str, size: float, *, bold: bool = False, mono: bool = False,
                medium: bool = False, tracking: float = 0.0) -> float:
    fkey = _font_key(bold, mono, medium)
    m = _load_fonts()[fkey]
    b = _to_winansi(text, font_key=fkey)
    total = sum(m.widths[c - 0x20] if 0x20 <= c <= 0xFF else 500 for c in b) * (size / 1000.0)
    if tracking and len(b) > 1:
        total += tracking * (len(b) - 1)
    return total


def _split_long_token(token: str, max_w: float, size: float, *, bold: bool = False,
                      mono: bool = False, medium: bool = False, tracking: float = 0.0) -> list[str]:
    """Break an oversized unbroken token on natural delimiter runs before character chunking."""
    parts = re.findall(r"[^,/]+[,/]?", token)
    if len(parts) > 1 and all(_text_width(p, size, bold=bold, mono=mono, medium=medium, tracking=tracking) <= max_w for p in parts):
        out: list[str] = []
        acc = parts[0]
        for p in parts[1:]:
            cand = f"{acc}{p}"
            if _text_width(cand, size, bold=bold, mono=mono, medium=medium, tracking=tracking) <= max_w:
                acc = cand
            else:
                out.append(acc)
                acc = p
        if acc:
            out.append(acc)
        return out
    out = []
    chunk = ""
    for ch in token:
        if _text_width(chunk + ch, size, bold=bold, mono=mono, medium=medium, tracking=tracking) <= max_w or not chunk:
            chunk += ch
        else:
            out.append(chunk)
            chunk = ch
    if chunk:
        out.append(chunk)
    return out


def _ellipsize_text(text: str, max_w: float, size: float, *, bold: bool = False,
                    mono: bool = False, medium: bool = False, tracking: float = 0.0) -> str:
    clean = _sanitize(text)
    if _text_width(clean, size, bold=bold, mono=mono, medium=medium, tracking=tracking) <= max_w:
        return clean
    ell = "..."
    if _text_width(ell, size, bold=bold, mono=mono, medium=medium, tracking=tracking) > max_w:
        trimmed = clean
        while len(trimmed) > 1 and _text_width(trimmed, size, bold=bold, mono=mono, medium=medium, tracking=tracking) > max_w:
            trimmed = trimmed[:-1]
        return trimmed
    trimmed = clean.rstrip()
    while trimmed and _text_width(trimmed + ell, size, bold=bold, mono=mono, medium=medium, tracking=tracking) > max_w:
        trimmed = trimmed[:-1].rstrip()
    return (trimmed + ell) if trimmed else ell


def _fit_chip(label_txt: str, font_size: float, tracking: float, max_w: float | None = None) -> tuple[str, float]:
    txt = _sanitize(label_txt).upper()
    pad = 14.0
    if max_w is not None:
        avail = max(4.0, max_w - pad)
        if _text_width(txt, font_size, bold=True, mono=True, tracking=tracking) > avail:
            txt = _ellipsize_text(txt, avail, font_size, bold=True, mono=True, tracking=tracking)
    w = _text_width(txt, font_size, bold=True, mono=True, tracking=tracking) + pad
    if max_w is not None:
        w = min(w, max_w)
    return txt, w


def _wrap_text(text: str, max_w: float, size: float, *, bold: bool = False,
               mono: bool = False, medium: bool = False, tracking: float = 0.0) -> list[str]:
    clean = _sanitize(text, preserve_newlines=True).strip()
    if not clean:
        return ["--"]
    lines: list[str] = []
    for para in clean.split("\n"):
        words = para.split()
        if not words:
            lines.append("")
            continue
        first_chunks = (
            _split_long_token(words[0], max_w, size, bold=bold, mono=mono, medium=medium, tracking=tracking)
            if _text_width(words[0], size, bold=bold, mono=mono, medium=medium, tracking=tracking) > max_w
            else [words[0]]
        )
        lines.extend(first_chunks[:-1])
        cur = first_chunks[-1]
        for w in words[1:]:
            cand = f"{cur} {w}"
            if _text_width(cand, size, bold=bold, mono=mono, medium=medium, tracking=tracking) <= max_w:
                cur = cand
            else:
                lines.append(cur)
                if _text_width(w, size, bold=bold, mono=mono, medium=medium, tracking=tracking) <= max_w:
                    cur = w
                else:
                    w_chunks = _split_long_token(w, max_w, size, bold=bold, mono=mono, medium=medium, tracking=tracking)
                    lines.extend(w_chunks[:-1])
                    cur = w_chunks[-1]
        if cur:
            lines.append(cur)
    return lines or ["--"]


def _rgb(rgb: tuple[int, int, int]) -> str:
    return f"{rgb[0] / 255.0:.4f} {rgb[1] / 255.0:.4f} {rgb[2] / 255.0:.4f}"


def _round_rect_path(x: float, y: float, w: float, h: float, r: float) -> list[str]:
    """Build bottom-up PDF path commands for a rounded rectangle."""
    rr = min(r, abs(w) / 2.0, abs(h) / 2.0)
    if rr <= 0.0:
        return [f"{x:.2f} {y:.2f} {w:.2f} {h:.2f} re"]
    k = rr * 0.55228475
    x0, y0, x1, y1 = x, y, x + w, y + h
    return [
        f"{x0 + rr:.2f} {y0:.2f} m",
        f"{x1 - rr:.2f} {y0:.2f} l",
        f"{x1 - rr + k:.2f} {y0:.2f} {x1:.2f} {y0 + rr - k:.2f} {x1:.2f} {y0 + rr:.2f} c",
        f"{x1:.2f} {y1 - rr:.2f} l",
        f"{x1:.2f} {y1 - rr + k:.2f} {x1 - rr + k:.2f} {y1:.2f} {x1 - rr:.2f} {y1:.2f} c",
        f"{x0 + rr:.2f} {y1:.2f} l",
        f"{x0 + rr - k:.2f} {y1:.2f} {x0:.2f} {y1 - rr + k:.2f} {x0:.2f} {y1 - rr:.2f} c",
        f"{x0:.2f} {y0 + rr:.2f} l",
        f"{x0:.2f} {y0 + rr - k:.2f} {x0 + rr - k:.2f} {y0:.2f} {x0 + rr:.2f} {y0:.2f} c h",
    ]


class _Canvas:
    """Top-down A4 vector canvas emitting PDF 1.4 with Shadings, ExtGState, and OFL TTFs."""

    def __init__(self, theme: dict[str, tuple[int, int, int]]) -> None:
        self.t = theme
        self.pages: list[list[str]] = []
        self.y = 0.0
        self.shadings: dict[str, str] = {}
        self._shading_cache: dict[tuple[Any, ...], str] = {}
        self.gstates: dict[str, str] = {}
        self._sh_seq = 0
        self.new_page()

    @property
    def ops(self) -> list[str]:
        return self.pages[-1]

    def _pdf_y(self, top_y: float) -> float:
        return PAGE_H - top_y

    def _gs(self, fill_alpha: float = 1.0, stroke_alpha: float = 1.0) -> str:
        key = f"GS_{round(fill_alpha * 1000)}_{round(stroke_alpha * 1000)}"
        if key not in self.gstates:
            self.gstates[key] = f"<< /Type /ExtGState /ca {fill_alpha:.3f} /CA {stroke_alpha:.3f} >>"
        return key

    def axial_shading(self, x0: float, top_y0: float, c0: tuple[int, int, int],
                      x1: float, top_y1: float, c1: tuple[int, int, int]) -> str:
        key = ("axial", round(x0, 2), round(top_y0, 2), c0, round(x1, 2), round(top_y1, 2), c1)
        cached = self._shading_cache.get(key)
        if cached is not None:
            return cached
        self._sh_seq += 1
        name = f"Sh{self._sh_seq}"
        fn = f"<< /FunctionType 2 /Domain [0 1] /N 1 /C0 [{_rgb(c0)}] /C1 [{_rgb(c1)}] >>"
        self.shadings[name] = (
            f"<< /ShadingType 2 /ColorSpace /DeviceRGB "
            f"/Coords [{x0:.2f} {self._pdf_y(top_y0):.2f} {x1:.2f} {self._pdf_y(top_y1):.2f}] "
            f"/Function {fn} /Extend [true true] >>"
        )
        self._shading_cache[key] = name
        return name

    def radial_shading(self, cx: float, top_cy: float, r0: float, r1: float,
                       c0: tuple[int, int, int], c1: tuple[int, int, int]) -> str:
        key = ("radial", round(cx, 2), round(top_cy, 2), round(r0, 2), round(r1, 2), c0, c1)
        cached = self._shading_cache.get(key)
        if cached is not None:
            return cached
        self._sh_seq += 1
        name = f"Sh{self._sh_seq}"
        fn = f"<< /FunctionType 2 /Domain [0 1] /N 1 /C0 [{_rgb(c0)}] /C1 [{_rgb(c1)}] >>"
        cy = self._pdf_y(top_cy)
        self.shadings[name] = (
            f"<< /ShadingType 3 /ColorSpace /DeviceRGB "
            f"/Coords [{cx:.2f} {cy:.2f} {r0:.2f} {cx:.2f} {cy:.2f} {r1:.2f}] "
            f"/Function {fn} /Extend [true true] >>"
        )
        self._shading_cache[key] = name
        return name

    def poly_shade(self, pts_top: list[tuple[float, float]], sh_name: str, alpha: float = 1.0) -> None:
        self.ops.append("q")
        if alpha < 0.999:
            self.ops.append(f"/{self._gs(alpha, alpha)} gs")
        p0 = pts_top[0]
        self.ops.append(f"{p0[0]:.2f} {self._pdf_y(p0[1]):.2f} m")
        for px, py in pts_top[1:]:
            self.ops.append(f"{px:.2f} {self._pdf_y(py):.2f} l")
        self.ops.append(f"h W n /{sh_name} sh Q")

    def round_rect_shade(self, x: float, top_y: float, w: float, h: float, r: float,
                         sh_name: str, alpha: float = 1.0) -> None:
        py = PAGE_H - top_y - h
        self.ops.append("q")
        if alpha < 0.999:
            self.ops.append(f"/{self._gs(alpha, alpha)} gs")
        self.ops.extend(_round_rect_path(x, py, w, h, r))
        self.ops.append(f"W n /{sh_name} sh Q")

    def new_page(self) -> None:
        self.pages.append([])
        self.rect(0.0, 0.0, PAGE_W, PAGE_H, fill=self.t["page_bg"])
        self.y = MARGIN_T

    def rect(self, x: float, top_y: float, w: float, h: float,
             fill: tuple[int, int, int] | None = None,
             stroke: tuple[int, int, int] | None = None,
             lw: float = 0.5, alpha: float = 1.0) -> None:
        py = PAGE_H - top_y - h
        self.ops.append("q")
        if alpha < 0.999:
            self.ops.append(f"/{self._gs(alpha, alpha)} gs")
        if fill is not None:
            self.ops.append(f"{_rgb(fill)} rg")
        if stroke is not None:
            self.ops.append(f"{_rgb(stroke)} RG {lw:.2f} w")
        self.ops.append(f"{x:.2f} {py:.2f} {w:.2f} {h:.2f} re")
        if fill is not None and stroke is not None:
            self.ops.append("B")
        elif fill is not None:
            self.ops.append("f")
        elif stroke is not None:
            self.ops.append("S")
        self.ops.append("Q")

    def round_rect(self, x: float, top_y: float, w: float, h: float, r: float,
                   fill: tuple[int, int, int] | None = None,
                   stroke: tuple[int, int, int] | None = None,
                   lw: float = 0.5, alpha: float = 1.0) -> None:
        py = PAGE_H - top_y - h
        self.ops.append("q")
        if alpha < 0.999:
            self.ops.append(f"/{self._gs(alpha, alpha)} gs")
        if fill is not None:
            self.ops.append(f"{_rgb(fill)} rg")
        if stroke is not None:
            self.ops.append(f"{_rgb(stroke)} RG {lw:.2f} w")
        self.ops.extend(_round_rect_path(x, py, w, h, r))
        if fill is not None and stroke is not None:
            self.ops.append("B")
        elif fill is not None:
            self.ops.append("f")
        elif stroke is not None:
            self.ops.append("S")
        self.ops.append("Q")

    def line(self, x1: float, top_y1: float, x2: float, top_y2: float,
             color: tuple[int, int, int], lw: float = 0.5, alpha: float = 1.0) -> None:
        self.ops.append("q")
        if alpha < 0.999:
            self.ops.append(f"/{self._gs(alpha, alpha)} gs")
        self.ops.append(
            f"{_rgb(color)} RG {lw:.2f} w "
            f"{x1:.2f} {self._pdf_y(top_y1):.2f} m {x2:.2f} {self._pdf_y(top_y2):.2f} l S Q"
        )

    def text(self, x: float, top_y: float, text: str, size: float = 8.5,
             color: tuple[int, int, int] | None = None, bold: bool = False,
             mono: bool = False, medium: bool = False, align: str = "left",
             tracking: float = 0.0, alpha: float = 1.0, invisible: bool = False) -> None:
        col = color or self.t["ink"]
        clean = _sanitize(text)
        fkey = _font_key(bold, mono, medium)
        tx = x
        if align != "left":
            tw = _text_width(clean, size, bold=bold, mono=mono, medium=medium, tracking=tracking)
            tx = (x - tw) if align == "right" else (x - tw / 2.0)
        py = self._pdf_y(top_y)
        self.ops.append("q")
        if alpha < 0.999:
            self.ops.append(f"/{self._gs(alpha, alpha)} gs")
        tr_op = " 3 Tr" if invisible else ""
        self.ops.append(
            f"BT /{fkey} {size:.2f} Tf {_rgb(col)} rg {tracking:.3f} Tc{tr_op} "
            f"1 0 0 1 {tx:.2f} {py:.2f} Tm {_pdf_literal(clean, font_key=fkey)} Tj ET Q"
        )

    def draw_kufica_wordmark(self, x: float, top_baseline: float, height: float,
                             color: tuple[int, int, int], tracking_ratio: float = 0.28) -> float:
        """Render the exact geometric KuficaBold TUNNELSCOPE wordmark + invisible searchable text."""
        scale = height / 680.0
        base_py = self._pdf_y(top_baseline)
        cx = x
        vec_w = (
            sum(adv * scale for _, adv, _ in _KUFICA_WORDMARK)
            + height * tracking_ratio * (len(_KUFICA_WORDMARK) - 1)
        )
        inv_size = height * 0.95
        raw_w = _text_width("TUNNELSCOPE", inv_size, bold=True, tracking=0.0)
        inv_tracking = max(0.0, (vec_w - raw_w) / (len(_KUFICA_WORDMARK) - 1))
        self.text(x, top_baseline, "TUNNELSCOPE", size=inv_size, bold=True, tracking=inv_tracking, invisible=True)
        self.ops.append(f"q {_rgb(color)} rg")
        for idx, (_ch, adv, ops) in enumerate(_KUFICA_WORDMARK):
            if ops:
                self.ops.append(f"q {scale:.5f} 0 0 {scale:.5f} {cx:.2f} {base_py:.2f} cm")
                buf: list[str] = []
                for op in ops:
                    kind = op[0]
                    if kind == "m":
                        buf.append(f"{op[1]:.1f} {op[2]:.1f} m")
                    elif kind == "l":
                        buf.append(f"{op[1]:.1f} {op[2]:.1f} l")
                    elif kind == "h":
                        buf.append("h")
                buf.append("f*")
                self.ops.append(" ".join(buf))
                self.ops.append("Q")
            cx += adv * scale + (height * tracking_ratio if idx < len(_KUFICA_WORDMARK) - 1 else 0.0)
        self.ops.append("Q")
        return cx - x

    def draw_faceted_letterhead_backdrop(self, band_h: float = 128.0, *, compact: bool = False) -> None:
        """Draw the exp_b cool-grey faceted architectural ribbon and matching bottom vignette."""
        t = self.t
        if compact:
            sh_top = self.axial_shading(0.0, 0.0, t["facet_a0"], PAGE_W, band_h, t["facet_a1"])
            self.poly_shade([(0.0, 0.0), (PAGE_W, 0.0), (PAGE_W, band_h), (0.0, band_h)], sh_top, alpha=0.85)
            sh_diag = self.axial_shading(220.0, 0.0, t["facet_b0"], PAGE_W, band_h, t["facet_b1"])
            self.poly_shade([(220.0, 0.0), (PAGE_W, 0.0), (PAGE_W, band_h), (310.0, band_h)], sh_diag, alpha=0.65)
            sh_fade = self.axial_shading(0.0, band_h, t["facet_edge"], 0.0, band_h + 10.0, t["page_bg"])
            self.poly_shade([(0.0, band_h), (PAGE_W, band_h), (PAGE_W, band_h + 10.0), (0.0, band_h + 10.0)], sh_fade, alpha=0.35)
        else:
            sh1 = self.axial_shading(0.0, 0.0, t["facet_a0"], PAGE_W, band_h, t["facet_a1"])
            self.poly_shade([(0.0, 0.0), (PAGE_W, 0.0), (PAGE_W, band_h), (0.0, band_h)], sh1)
            sh2 = self.axial_shading(180.0, 0.0, t["facet_b0"], PAGE_W, band_h - 20.0, t["facet_b1"])
            self.poly_shade([(160.0, 0.0), (PAGE_W, 0.0), (PAGE_W, band_h), (310.0, band_h - 48.0)], sh2, alpha=0.85)
            sh3 = self.axial_shading(0.0, band_h - 50.0, t["facet_c0"], 320.0, 0.0, t["facet_c1"])
            self.poly_shade([(0.0, band_h - 42.0), (310.0, band_h - 48.0), (160.0, 0.0), (0.0, 0.0)], sh3, alpha=0.65)
            sh_fade = self.axial_shading(0.0, band_h, t["facet_edge"], 0.0, band_h + 16.0, t["page_bg"])
            self.poly_shade([(0.0, band_h), (PAGE_W, band_h), (PAGE_W, band_h + 16.0), (0.0, band_h + 16.0)], sh_fade, alpha=0.45)

        sh_bot = self.axial_shading(0.0, PAGE_H - 40.0, t["page_bg"], 0.0, PAGE_H, t["bot_stage"])
        self.poly_shade([(0.0, PAGE_H - 40.0), (PAGE_W, PAGE_H - 40.0), (PAGE_W, PAGE_H), (0.0, PAGE_H)], sh_bot, alpha=0.88)

    def draw_tunnel_watermark(self, cx: float = PAGE_W / 2.0, cy: float = PAGE_H / 2.0 + 16.0,
                              size: float = 252.0) -> None:
        """Render an ultra-subtle 3D faceted architectural tunnel corridor centered on the page.

        Harmonizes with the cool-grey faceted letterhead via receding rounded-square
        portals along an off-axis 3D vanishing vector (+12pt, -14pt), gossamer perspective
        corner rays, and soft clipped cool-grey wall/floor gradient planes.
        """
        t = self.t
        outer = size
        inner = 34.0
        hx0, hy0 = cx - outer / 2.0, cy - outer / 2.0
        hx1, hy1 = cx + outer / 2.0, cy + outer / 2.0
        vx, vy = cx + 12.0, cy - 14.0
        ix0, iy0 = vx - inner / 2.0, vy - inner / 2.0
        ix1, iy1 = vx + inner / 2.0, vy + inner / 2.0

        # Clip corridor planes inside the outermost rounded portal to avoid hard bounding seams.
        py_outer = PAGE_H - hy0 - outer
        self.ops.append("q")
        self.ops.extend(_round_rect_path(hx0, py_outer, outer, outer, outer * 0.25))
        self.ops.append("W n")

        wall_l = self.axial_shading(hx0, cy, t["page_bg"], ix0, vy, t["relief_plane"])
        self.poly_shade([(hx0, hy0), (ix0, iy0), (ix0, iy1), (hx0, hy1)], wall_l, alpha=0.44)
        wall_r = self.axial_shading(hx1, cy, t["page_bg"], ix1, vy, t["relief_plane_soft"])
        self.poly_shade([(hx1, hy0), (hx1, hy1), (ix1, iy1), (ix1, iy0)], wall_r, alpha=0.30)
        floor_s = self.axial_shading(cx, hy1, t["page_bg"], vx, iy1, t["relief_plane"])
        self.poly_shade([(hx0, hy1), (ix0, iy1), (ix1, iy1), (hx1, hy1)], floor_s, alpha=0.50)
        ceil_s = self.axial_shading(cx, hy0, t["page_bg"], vx, iy0, t["relief_plane_soft"])
        self.poly_shade([(hx0, hy0), (hx1, hy0), (ix1, iy0), (ix0, iy0)], ceil_s, alpha=0.22)

        core_mist = self.radial_shading(vx, vy, 4.0, inner * 1.15, t["relief_plane"], t["page_bg"])
        self.round_rect_shade(vx - inner * 1.2, vy - inner * 1.2, inner * 2.4, inner * 2.4, inner * 0.5, core_mist, alpha=0.34)
        self.ops.append("Q")

        ink = t["relief_shadow"]
        for sx, sy, ex, ey in (
            (hx0 + outer * 0.11, hy0 + outer * 0.11, ix0 + inner * 0.11, iy0 + inner * 0.11),
            (hx1 - outer * 0.11, hy0 + outer * 0.11, ix1 - inner * 0.11, iy0 + inner * 0.11),
            (hx0 + outer * 0.11, hy1 - outer * 0.11, ix0 + inner * 0.11, iy1 - inner * 0.11),
            (hx1 - outer * 0.11, hy1 - outer * 0.11, ix1 - inner * 0.11, iy1 - inner * 0.11),
        ):
            self.line(sx, sy, ex, ey, ink, lw=0.52, alpha=0.24)

        steps = (0.0, 0.17, 0.34, 0.50, 0.65, 0.78, 0.89, 1.0)
        for idx, f in enumerate(steps):
            w = outer * (1.0 - f) + inner * f
            pcx = cx * (1.0 - f) + vx * f
            pcy = cy * (1.0 - f) + vy * f
            rad = w * 0.25
            alpha = 0.13 + 0.17 * math.sin(math.pi * (0.12 + 0.78 * f))
            lw = 0.85 - idx * 0.055
            self.round_rect(pcx - w / 2.0, pcy - w / 2.0, w, w, rad, stroke=ink, lw=lw, alpha=alpha)

    def draw_status_chip(self, x: float, top_y: float, label_txt: str,
                         fg: tuple[int, int, int], wash: tuple[int, int, int],
                         h: float = 14.5, font_size: float = 6.2,
                         tracking: float = 0.45, max_w: float | None = None) -> float:
        txt, w = _fit_chip(label_txt, font_size, tracking, max_w)
        self.round_rect(x, top_y, w, h, 2.0, fill=wash)
        self.rect(x, top_y, 2.0, h, fill=fg)
        self.text(x + 7.5, top_y + h / 2.0 + font_size * 0.35, txt, size=font_size,
                  color=fg, bold=True, mono=True, tracking=tracking)
        return w

    def to_bytes(self, title: str) -> bytes:
        fonts = _load_fonts()
        objs: list[bytes] = []

        def add_obj(body: bytes | str) -> int:
            objs.append(body.encode("latin-1") if isinstance(body, str) else body)
            return len(objs)

        font_refs: dict[str, int] = {}
        for alias, m in fonts.items():
            comp = zlib.compress(m.raw_bytes, 6)
            ff_id = add_obj(
                f"<< /Length {len(comp)} /Length1 {len(m.raw_bytes)} /Filter /FlateDecode >>\nstream\n".encode("latin-1")
                + comp + b"\nendstream"
            )
            fd_id = add_obj(
                f"<< /Type /FontDescriptor /FontName /{m.ps_name} /Flags {m.flags} "
                f"/FontBBox [{m.bbox[0]} {m.bbox[1]} {m.bbox[2]} {m.bbox[3]}] "
                f"/ItalicAngle 0 /Ascent {m.ascent} /Descent {m.descent} "
                f"/CapHeight {m.cap_height} /StemV {m.stem_v} /FontFile2 {ff_id} 0 R >>"
            )
            w_str = " ".join(str(w) for w in m.widths)
            font_refs[alias] = add_obj(
                f"<< /Type /Font /Subtype /TrueType /BaseFont /{m.ps_name} "
                f"/FirstChar 32 /LastChar 255 /Widths [{w_str}] "
                f"/FontDescriptor {fd_id} 0 R /Encoding /WinAnsiEncoding >>"
            )

        sh_entries = [f"/{k} {add_obj(v)} 0 R" for k, v in self.shadings.items()]
        gs_entries = [f"/{k} {add_obj(v)} 0 R" for k, v in self.gstates.items()]
        font_dict = " ".join(f"/{k} {v} 0 R" for k, v in font_refs.items())
        res_parts = [f"/Font << {font_dict} >>"]
        if sh_entries:
            res_parts.append("/Shading << " + " ".join(sh_entries) + " >>")
        if gs_entries:
            res_parts.append("/ExtGState << " + " ".join(gs_entries) + " >>")
        res_id = add_obj("<< " + " ".join(res_parts) + " >>")

        total = len(self.pages)
        pages_id = len(objs) + 1 + total * 2
        catalog_id = pages_id + 1
        info_id = pages_id + 2
        page_ids: list[int] = []

        for idx, ops in enumerate(self.pages, 1):
            footer = [
                "q",
                f"{_rgb(self.t['rule'])} RG 0.45 w {MARGIN_L:.2f} 38.0 m {PAGE_W - MARGIN_R:.2f} 38.0 l S Q",
                f"q BT /Sans 6.80 Tf {_rgb(self.t['ink_muted'])} rg 0.000 Tc "
                f"1 0 0 1 {MARGIN_L:.2f} 23.0 Tm "
                f"{_pdf_literal('Absence of evidence is never compliance. Findings are labelled observed / inferred / measured / not-observable / contradictory.')} Tj ET Q",
            ]
            pg_txt = f"PAGE {idx:02d} / {total:02d}"
            pw = _text_width(pg_txt, 6.8, bold=True, mono=True, tracking=0.6)
            footer.append(
                f"q BT /MonoBold 6.80 Tf {_rgb(self.t['obsidian'])} rg 0.600 Tc "
                f"1 0 0 1 {PAGE_W - MARGIN_R - pw:.2f} 23.0 Tm {_pdf_literal(pg_txt)} Tj ET Q"
            )
            raw = ("\n".join(ops + footer)).encode("latin-1")
            comp = zlib.compress(raw, 6)
            c_id = add_obj(
                f"<< /Length {len(comp)} /Filter /FlateDecode >>\nstream\n".encode("latin-1")
                + comp + b"\nendstream"
            )
            page_ids.append(add_obj(
                f"<< /Type /Page /Parent {pages_id} 0 R /MediaBox [0 0 {PAGE_W:.2f} {PAGE_H:.2f}] "
                f"/Resources {res_id} 0 R /Contents {c_id} 0 R >>"
            ))

        kids = " ".join(f"{pid} 0 R" for pid in page_ids)
        add_obj(f"<< /Type /Pages /Count {total} /Kids [{kids}] >>")
        add_obj(f"<< /Type /Catalog /Pages {pages_id} 0 R >>")
        add_obj(
            f"<< /Title {_pdf_literal(title)} "
            f"/Producer {_pdf_literal('TunnelScope Passive IPsec/PQ Telemetry (pure-Python Swiss monograph)')} "
            f"/Creator {_pdf_literal('TunnelScope')} >>"
        )

        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offs = [0]
        for i, body in enumerate(objs, 1):
            offs.append(len(out))
            out.extend(f"{i} 0 obj\n".encode("latin-1"))
            out.extend(body)
            out.extend(b"\nendobj\n")
        xref = len(out)
        out.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("latin-1"))
        for o in offs[1:]:
            out.extend(f"{o:010d} 00000 n \n".encode("latin-1"))
        out.extend(
            f"trailer\n<< /Size {len(objs) + 1} /Root {catalog_id} 0 R /Info {info_id} 0 R >>\n"
            f"startxref\n{xref}\n%%EOF\n".encode("latin-1")
        )
        return bytes(out)


def _safe_float(val: Any, default: float = 0.0) -> float:
    if isinstance(val, bool) or val is None:
        return default
    try:
        f = float(val)
    except (TypeError, ValueError):
        return default
    return f if math.isfinite(f) else default


def _safe_int(val: Any, default: int = 0) -> int:
    if isinstance(val, bool) or val is None:
        return default
    try:
        f = float(val)
    except (TypeError, ValueError):
        return default
    return int(round(f)) if math.isfinite(f) else default


def _format_score(sc_raw: Any) -> tuple[str, bool]:
    if isinstance(sc_raw, bool) or sc_raw is None:
        return "N/A", False
    try:
        f = float(sc_raw)
    except (TypeError, ValueError):
        return "N/A", False
    if not math.isfinite(f):
        return "N/A", False
    if f.is_integer():
        return f"{int(f)}/100", True
    return f"{sc_raw}/100", True


def _normalize_risk_block(raw_risk: Any) -> dict[str, Any]:
    default_rk = {"score": 0, "band": "none observed", "present": 0, "assessable": 0, "total": 0, "note": ""}
    default_cf = {"score": 0, "observed": 0, "inferred": 0, "not_visible": 0}
    risk_dict = raw_risk if isinstance(raw_risk, dict) else {}
    rk_in = risk_dict.get("risk") if isinstance(risk_dict.get("risk"), dict) else {}
    cf_in = risk_dict.get("confidence") if isinstance(risk_dict.get("confidence"), dict) else {}
    rk = {**default_rk, **rk_in}
    cf = {**default_cf, **cf_in}
    rk["score"] = _safe_int(rk.get("score"), 0)
    rk["present"] = _safe_int(rk.get("present"), 0)
    cf["score"] = _safe_int(cf.get("score"), 0)
    raw_threats = risk_dict.get("threats")
    threats = [th for th in raw_threats if isinstance(th, dict)] if isinstance(raw_threats, list) else []
    return {"threats": threats, "risk": rk, "confidence": cf}


def _normalize_finding_value(val: Any) -> str:
    if val is None:
        return "--"
    if isinstance(val, float) and not math.isfinite(val):
        return "--"
    if isinstance(val, dict):
        if "label" in val:
            lbl = "--" if val.get("label") is None else str(val["label"])
            prob = val.get("probability")
            if isinstance(prob, (int, float)) and not isinstance(prob, bool):
                fprob = float(prob)
                if math.isfinite(fprob):
                    return f"{lbl} ({max(0, min(99, round(100 * fprob)))}%)"
            return lbl
        if "verdict" in val:
            return "--" if val.get("verdict") is None else str(val["verdict"])
        return ", ".join(f"{k}={v}" for k, v in val.items())
    if isinstance(val, list):
        return ", ".join(map(str, val)) if val else "--"
    return str(val)


def _normalize_report_data(data: dict[str, Any], source_override: str | None = None) -> dict[str, Any]:
    """Normalize either `report.analyze()` output or dashboard `analysis_json()` payload."""
    data = data if isinstance(data, dict) else {}
    raw_sas = data.get("sas")
    if not isinstance(raw_sas, list):
        raw_sas = []
    src = source_override or data.get("filename") or data.get("pcap") or "capture"
    src_name = Path(str(src)).name or "capture"
    norm_sas: list[dict[str, Any]] = []
    all_verdicts_ns: list[SimpleNamespace] = []

    cbom = data.get("cbom") if isinstance(data.get("cbom"), dict) else {}
    cbom_summary = cbom.get("tunnelscope_sa_summary")
    if not isinstance(cbom_summary, list):
        cbom_summary = []

    for idx, sa in enumerate(raw_sas):
        if not isinstance(sa, dict):
            continue
        if "record" in sa:
            r = sa["record"]
            posture = (cbom_summary[idx]["quantum_posture"]
                       if idx < len(cbom_summary) and isinstance(cbom_summary[idx], dict) else "UNKNOWN")
            findings = [
                {
                    "attribute": attr,
                    "label": label(attr),
                    "status": f.status.value,
                    "value": f.value,
                    "confidence": f.confidence,
                    "vantage": f.vantage.value,
                    "method": f.method,
                    "note": f.note,
                }
                for attr, f in r.findings.items()
            ]
            verdicts = [
                {
                    "verdict": v.verdict,
                    "baseline": v.baseline,
                    "authority": v.authority,
                    "rule_id": v.rule_id,
                    "title": getattr(v, "title", v.rule_id),
                    "severity": v.severity,
                    "attribute": getattr(v, "attribute", ""),
                    "observed": v.observed,
                    "message": v.message,
                }
                for v in (sa.get("verdicts") or [])
            ]
            sa_dict: dict[str, Any] = {
                "id": f"{src}#{idx + 1}",
                "source": src_name,
                "src": r.src,
                "dst": r.dst,
                "ike_spi": r.key(),
                "posture": posture,
                "fails": [v for v in verdicts if v.get("verdict") == "FAIL"],
                "verdicts": verdicts,
                "findings": findings,
                "scores": dict(sa.get("scores") or {}) if isinstance(sa.get("scores"), dict) else {},
                "score_stability": (sa.get("sensitivity") or {}).get("verdict", "stable") if isinstance(sa.get("sensitivity"), dict) else "stable",
                "gaps": cbom_summary[idx].get("gaps", []) if idx < len(cbom_summary) and isinstance(cbom_summary[idx], dict) else [],
                "risk": _normalize_risk_block(sa.get("risk")),
                "anomaly": sa.get("anomaly"),
            }
            sa_dict["explanation"] = explain_sa(sa_dict, sa_dict["anomaly"])
            if isinstance(sa.get("known_vulnerabilities"), dict):
                sa_dict["known_vulnerabilities"] = sa["known_vulnerabilities"]
            else:
                try:
                    from ..intel.lookup import known_vulnerabilities
                    sa_dict["known_vulnerabilities"] = known_vulnerabilities(r.findings)
                except Exception:
                    sa_dict["known_vulnerabilities"] = None
        else:
            raw_verdicts = sa.get("verdicts")
            verdicts = [v for v in raw_verdicts if isinstance(v, dict)] if isinstance(raw_verdicts, list) else []
            raw_fails = sa.get("fails")
            fails = (
                [v for v in raw_fails if isinstance(v, dict)]
                if isinstance(raw_fails, list)
                else [v for v in verdicts if v.get("verdict") == "FAIL"]
            )
            raw_findings = sa.get("findings")
            findings = [f for f in raw_findings if isinstance(f, dict)] if isinstance(raw_findings, list) else []
            raw_scores = sa.get("scores")
            scores = dict(raw_scores) if isinstance(raw_scores, dict) else {}
            raw_gaps = sa.get("gaps")
            gaps = [g for g in raw_gaps if isinstance(g, dict)] if isinstance(raw_gaps, list) else []
            sa_dict = {
                "id": sa.get("id") or f"{src}#{idx + 1}",
                "source": sa.get("source") or src_name,
                "src": sa.get("src") or "?",
                "dst": sa.get("dst") or "?",
                "ike_spi": sa.get("ike_spi") or "?_?",
                "posture": sa.get("posture") or "UNKNOWN",
                "fails": fails,
                "verdicts": verdicts,
                "findings": findings,
                "scores": scores,
                "score_stability": sa.get("score_stability") or "stable",
                "gaps": gaps,
                "risk": _normalize_risk_block(sa.get("risk")),
                "anomaly": sa.get("anomaly"),
                "explanation": sa.get("explanation") if isinstance(sa.get("explanation"), dict) else None,
                "known_vulnerabilities": sa.get("known_vulnerabilities"),
            }
        norm_sas.append(sa_dict)
        for v in sa_dict["verdicts"]:
            all_verdicts_ns.append(SimpleNamespace(
                rule_id=str(v.get("rule_id") or ""),
                verdict=str(v.get("verdict") or "UNKNOWN"),
            ))

    india_rows: list[dict[str, Any]] = []
    india_disclaimer = ""
    try:
        ctx = load_context("india")
        india_disclaimer = ctx.get("disclaimer", "")
        for clause in clause_evidence(ctx, all_verdicts_ns):
            india_rows.append({
                "authority": clause["authority"],
                "when": _when(clause),
                "tally": _tally(clause),
                "failing": clause["failing"],
            })
    except Exception:
        pass

    return {
        "source": str(src),
        "source_label": src_name,
        "sas": norm_sas,
        "india_rows": india_rows,
        "india_disclaimer": india_disclaimer,
    }


def _short_doc_ref(source: str, sas: list[dict[str, Any]]) -> str:
    h = hashlib.sha256()
    h.update(source.encode("utf-8", errors="replace"))
    for s in sas:
        h.update(f"|{s.get('src')}|{s.get('dst')}|{s.get('ike_spi')}|{s.get('posture')}".encode("utf-8"))
    return f"TS-{h.hexdigest()[:8].upper()}"


def _posture_style(posture: str, t: dict[str, tuple[int, int, int]]) -> tuple[str, str, tuple[int, int, int], tuple[int, int, int]]:
    """Return (chip_label, kpi_headline, fg_color, wash_color)."""
    p = posture or ""
    if "DOWNGRAD" in p:
        return "PQ NOT SELECTED", "DOWNGRADE", t["neg_text"], t["neg_wash"]
    if p.startswith("post-quantum"):
        return "PQ HYBRID", "ML-KEM", t["pos_text"], t["pos_wash"]
    if p.startswith("classical"):
        return "CLASSICAL", "CLASSICAL", t["warn_text"], t["warn_wash"]
    return "NOT SEEN", "NOT SEEN", t["ink_muted"], t["mono_wash"]


def _status_style(status: str, t: dict[str, tuple[int, int, int]]) -> tuple[tuple[int, int, int], tuple[int, int, int]]:
    s = (status or "").upper()
    if s in ("OBSERVED", "MEASURED"):
        return t["violet_text"], t["violet_wash"]
    if s == "INFERRED":
        return t["ink_muted"], t["mono_wash"]
    if s in ("CONTRADICTORY", "FAIL", "PRESENT"):
        return t["neg_text"], t["neg_wash"]
    if s in ("PASS", "MITIGATED"):
        return t["pos_text"], t["pos_wash"]
    return t["ink_faint"], t["mono_wash"]


def _clean_baseline_note(note: str) -> str:
    s = (note or "").strip()
    if not s or _BOILERPLATE_NOTE_RE.match(s):
        return ""
    s = s.replace(" (severity-weighted); 0 not assessable", "")
    s = s.replace("; 0 not assessable", "")
    return s


def _render_editorial_pdf(norm: dict[str, Any], level: str = "both", theme_name: str = "editorial",
                          title: str | None = None, generated_at: _dt.datetime | None = None) -> bytes:
    if level not in VALID_LEVELS:
        raise ValueError(f"invalid PDF report level {level!r}; expected one of {VALID_LEVELS}")
    if theme_name not in THEMES:
        raise ValueError(f"invalid PDF theme {theme_name!r}; expected one of {VALID_THEMES}")

    t = THEMES[theme_name]
    c = _Canvas(t)
    sas: list[dict[str, Any]] = norm["sas"]
    doc_ref = _short_doc_ref(norm["source"], sas)
    ts = generated_at or _dt.datetime.now(_dt.timezone.utc)
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=_dt.timezone.utc)
    stamp = ts.astimezone(_dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    raw_title = _sanitize(title).strip() if isinstance(title, str) else ""
    report_title = raw_title or (
        "Executive Cryptographic Posture Brief" if level == "exec" else
        "Technical Wire & Evidence Assessment" if level == "tech" else
        "Security Assessment & Posture Dossier"
    )
    report_subtitle = (
        "Plain-English tunnel posture, risk summary, key issues, and regulatory context." if level == "exec" else
        "Wire-level negotiation details, threat matrix, cited verdicts, and verifiable blind spots." if level == "tech" else
        "Executive plain-English brief followed by wire-level evidence, threats, and cited standards."
    )

    def start_first_page() -> None:
        c.draw_faceted_letterhead_backdrop(band_h=128.0, compact=False)
        c.draw_tunnel_watermark()

        # Minimal Swiss letterhead: essential KuficaBold wordmark left + clean docket metadata right
        top = 32.0
        c.draw_kufica_wordmark(MARGIN_L, top + 15.0, 12.0, t["obsidian"], tracking_ratio=0.28)
        c.text(PAGE_W - MARGIN_R, top + 7.5, doc_ref,
               size=7.0, color=t["ink"], bold=True, mono=True, align="right", tracking=0.7)
        c.text(PAGE_W - MARGIN_R, top + 18.5,
               f"{norm['source_label'][:28]}  ·  {stamp}  ·  {len(sas)} SA(S)",
               size=6.4, color=t["ink_muted"], mono=True, align="right")

        tlines = _wrap_text(report_title, CONTENT_W, 20.0, bold=True)
        if len(tlines) == 1:
            c.text(MARGIN_L, 84.0, tlines[0], size=20.0, color=t["obsidian"], bold=True)
            sub_y = 102.0
        else:
            tlines = _wrap_text(report_title, CONTENT_W, 17.5, bold=True)
            if len(tlines) == 1:
                c.text(MARGIN_L, 84.0, tlines[0], size=17.5, color=t["obsidian"], bold=True)
                sub_y = 102.0
            else:
                line2 = tlines[1]
                if len(tlines) > 2:
                    line2 = _ellipsize_text(f"{line2}...", CONTENT_W, 17.5, bold=True)
                c.text(MARGIN_L, 77.0, tlines[0], size=17.5, color=t["obsidian"], bold=True)
                c.text(MARGIN_L, 95.5, line2, size=17.5, color=t["obsidian"], bold=True)
                sub_y = 111.0
        c.text(MARGIN_L, sub_y,
               report_subtitle,
               size=8.8, color=t["ink_muted"])
        c.y = 148.0

    def start_cont_page() -> None:
        c.new_page()
        c.draw_faceted_letterhead_backdrop(band_h=34.0, compact=True)
        c.draw_tunnel_watermark()
        # Minimal uniform continuation header (wordmark left, doc ref & capture right)
        c.draw_kufica_wordmark(MARGIN_L, 21.5, 8.6, t["obsidian"], tracking_ratio=0.26)
        c.text(PAGE_W - MARGIN_R, 20.5, f"{doc_ref}  ·  {norm['source_label'][:36]}",
               size=6.7, color=t["ink_muted"], mono=True, align="right", tracking=0.4)
        c.y = 54.0

    def ensure_space(needed_h: float) -> None:
        if c.y + needed_h > PAGE_H - MARGIN_B:
            start_cont_page()

    def draw_rail(num: str, label1: str, label2: str = "") -> None:
        c.text(MARGIN_L, c.y + 11.0, num, size=14.0, color=t["violet_text"], bold=True, mono=True)
        c.text(MARGIN_L, c.y + 23.0, label1.upper(), size=6.6, color=t["ink_muted"], mono=True, tracking=0.65)
        if label2:
            c.text(MARGIN_L, c.y + 33.0, label2.upper(), size=6.4, color=t["ink_faint"], mono=True, tracking=0.55)

    def draw_callout_panel(
        heading: str,
        lines: list[str],
        *,
        bar_color: tuple[int, int, int],
        heading_color: tuple[int, int, int],
        heading_size: float,
        heading_tracking: float,
        body_size: float,
        line_h: float,
    ) -> None:
        if not lines:
            return
        mid_x = GRID_X + GRID_W / 2.0
        cont_cap = PAGE_H - MARGIN_B - 54.0
        full_h = 22.0 + len(lines) * line_h
        if full_h + 12.0 <= cont_cap and c.y + full_h + 10.0 > PAGE_H - MARGIN_B:
            start_cont_page()

        idx = 0
        chunk_num = 0
        while idx < len(lines):
            min_h = 22.0 + line_h
            if c.y + min_h > PAGE_H - MARGIN_B:
                start_cont_page()
            avail = (PAGE_H - MARGIN_B) - c.y
            max_fit = max(1, int((avail - 22.0) // line_h))
            chunk = lines[idx : idx + max_fit]
            idx += len(chunk)
            panel_h = 22.0 + len(chunk) * line_h
            c.round_rect(GRID_X, c.y, GRID_W, panel_h, 2.5, fill=t["card_bg"], stroke=t["rule"], lw=0.4, alpha=0.58)
            c.rect(GRID_X, c.y, 2.2, panel_h, fill=bar_color)
            hdr_txt = heading if chunk_num == 0 else f"{heading} (CONT.)"
            c.text(mid_x, c.y + 13.0, hdr_txt, size=heading_size, color=heading_color,
                   bold=True, mono=True, align="center", tracking=heading_tracking)
            ty = c.y + 24.5
            for ln in chunk:
                c.text(mid_x, ty, ln, size=body_size, color=t["ink_muted"], align="center")
                ty += line_h
            c.y += panel_h + (8.0 if idx < len(lines) else 12.0)
            chunk_num += 1
            if idx < len(lines):
                start_cont_page()

    def draw_centered_lines(
        lines: list[str],
        *,
        size: float,
        color: tuple[int, int, int],
        line_h: float,
        top_pad: float = 4.0,
        bottom_pad: float = 8.0,
    ) -> None:
        if not lines:
            return
        mid_x = GRID_X + GRID_W / 2.0
        cont_cap = PAGE_H - MARGIN_B - 54.0
        full_h = len(lines) * line_h + top_pad + bottom_pad
        if full_h <= cont_cap and c.y + full_h > PAGE_H - MARGIN_B:
            start_cont_page()
        ty = c.y + top_pad
        for ln in lines:
            if ty > PAGE_H - MARGIN_B:
                start_cont_page()
                ty = c.y + top_pad
            c.text(mid_x, ty, ln, size=size, color=color, align="center")
            ty += line_h
        c.y = ty + bottom_pad

    def draw_centered_table(
        headers: list[tuple[str, float]],
        rows: list[list[dict[str, Any]]],
        *,
        row_pad_y: float = 5.0,
        row_gap: float = 0.0,
        card_rows: bool = False,
        x0: float = GRID_X,
        table_w: float = GRID_W,
    ) -> None:
        """Render a Swiss table in the right column with every header & cell centered cleanly."""
        if not rows:
            return
        hdr_h = 19.0
        cont_cap = PAGE_H - MARGIN_B - 54.0 - hdr_h - (row_gap if card_rows else 0.0)

        def _draw_header() -> None:
            c.line(x0, c.y, x0 + table_w, c.y, t["rule_strong"], lw=0.85)
            cx = x0
            for col_title, cw in headers:
                mid_x = cx + cw / 2.0
                c.text(mid_x, c.y + 12.2, col_title, size=6.2, color=t["ink_muted"], bold=True, mono=True, align="center", tracking=0.6)
                cx += cw
            c.line(x0, c.y + hdr_h, x0 + table_w, c.y + hdr_h, t["rule"], lw=0.45)
            c.y += hdr_h + (row_gap if card_rows else 0.0)

        ensure_space(hdr_h + 28.0)
        _draw_header()

        for r_idx, cells in enumerate(rows):
            wrapped: list[list[str]] = []
            max_lines = 1
            left_bar_col: tuple[int, int, int] | None = None
            row_wash: tuple[int, int, int] | None = None
            sub_note = ""

            for (_ht, cw), cell in zip(headers, cells):
                if cell.get("row_alert"):
                    left_bar_col = cell.get("fg")
                    row_wash = cell.get("wash")
                if cell.get("sub_note"):
                    sub_note = str(cell["sub_note"])
                if cell.get("badge"):
                    wrapped.append([str(cell.get("text") or "")])
                    continue
                is_mono = bool(cell.get("mono"))
                fsize = float(cell.get("size", 7.4))
                lines = _wrap_text(
                    cell.get("text", ""), max(18.0, cw - 10.0), fsize,
                    bold=bool(cell.get("bold")), mono=is_mono, medium=bool(cell.get("medium")),
                )
                wrapped.append(lines)
                max_lines = max(max_lines, len(lines))

            sub_lines = _wrap_text(sub_note, table_w - 20.0, 6.9) if sub_note else []
            line_h = 9.8
            sub_h = (len(sub_lines) * 9.0 + 4.0) if sub_lines else 0.0
            full_rh = max(21.0, row_pad_y * 2.0 + max_lines * line_h + sub_h)

            if full_rh <= cont_cap and c.y + full_rh > PAGE_H - MARGIN_B:
                start_cont_page()
                _draw_header()

            line_idx = 0
            sub_idx = 0
            first_slice = True
            while first_slice or line_idx < max_lines or sub_idx < len(sub_lines):
                min_slice_h = max(21.0, row_pad_y * 2.0 + line_h)
                if c.y + min_slice_h > PAGE_H - MARGIN_B:
                    start_cont_page()
                    _draw_header()

                avail = (PAGE_H - MARGIN_B) - c.y
                max_body = max(1, int((avail - row_pad_y * 2.0) // line_h))
                col_slices = [
                    [] if cell.get("badge") else lines[line_idx : line_idx + max_body]
                    for cell, lines in zip(cells, wrapped)
                ]
                slice_lines = max((len(s) for s in col_slices), default=0)
                if not col_slices or slice_lines == 0:
                    slice_lines = 1 if first_slice else 0
                line_idx += max_body

                sub_slice: list[str] = []
                if line_idx >= max_lines and sub_idx < len(sub_lines):
                    rem_for_sub = avail - (row_pad_y * 2.0 + slice_lines * line_h + 4.0)
                    max_sub = max(0, int(rem_for_sub // 9.0))
                    if slice_lines == 0 and max_sub == 0:
                        max_sub = max(1, int((avail - row_pad_y * 2.0 - 4.0) // 9.0))
                    if max_sub > 0:
                        sub_slice = sub_lines[sub_idx : sub_idx + max_sub]
                        sub_idx += len(sub_slice)

                slice_sub_h = (len(sub_slice) * 9.0 + 4.0) if sub_slice else 0.0
                rh = max(21.0, row_pad_y * 2.0 + slice_lines * line_h + slice_sub_h)

                if card_rows:
                    fill_c = row_wash if row_wash is not None else t["card_bg"]
                    c.round_rect(x0, c.y, table_w, rh, 2.5, fill=fill_c, stroke=t["rule"], lw=0.35, alpha=0.58)
                    bar_c = left_bar_col or t["silver"]
                    c.rect(x0, c.y + 2.0, 2.2, rh - 4.0, fill=bar_c)
                else:
                    if row_wash is not None:
                        c.rect(x0, c.y, table_w, rh, fill=row_wash, alpha=0.45)
                    elif r_idx % 2 == 1:
                        c.rect(x0, c.y, table_w, rh, fill=t["row_alt"], alpha=0.48)
                    if left_bar_col is not None:
                        c.rect(x0, c.y + 1.5, 2.2, rh - 3.0, fill=left_bar_col)
                    c.line(x0, c.y + rh, x0 + table_w, c.y + rh, t["rule"], lw=0.35)

                cx = x0
                for (_ht, cw), cell, s_lines in zip(headers, cells, col_slices):
                    mid_x = cx + cw / 2.0
                    if cell.get("badge"):
                        if first_slice:
                            fg = cell.get("fg", t["ink_muted"])
                            bg = cell.get("wash", t["mono_wash"])
                            max_chip_w = max(20.0, cw - 4.0)
                            _, bw = _fit_chip(str(cell.get("text") or ""), 6.0, 0.4, max_chip_w)
                            c.draw_status_chip(
                                mid_x - bw / 2.0, c.y + row_pad_y - 1.0, str(cell.get("text") or ""),
                                fg=fg, wash=bg, h=14.0, font_size=6.0, tracking=0.4, max_w=max_chip_w,
                            )
                    else:
                        col = cell.get("color", t["ink"])
                        is_mono = bool(cell.get("mono"))
                        fsize = float(cell.get("size", 7.4))
                        ty = c.y + row_pad_y + 7.4
                        for ln in s_lines:
                            c.text(mid_x, ty, ln, size=fsize, color=col, bold=bool(cell.get("bold")),
                                   mono=is_mono, medium=bool(cell.get("medium")), align="center")
                            ty += line_h
                    cx += cw

                if sub_slice:
                    sy = c.y + row_pad_y * 1.4 + slice_lines * line_h + 6.5
                    for sl in sub_slice:
                        c.text(x0 + table_w / 2.0, sy, sl, size=6.9, color=t["ink_muted"], align="center")
                        sy += 9.0

                c.y += rh
                first_slice = False
                if line_idx < max_lines or sub_idx < len(sub_lines):
                    start_cont_page()
                    _draw_header()
            c.y += row_gap
        c.y += (12.0 - row_gap) if card_rows else 12.0

    def _brief_lines(exp_obj: dict[str, Any], *, skip_fail_points: bool = False) -> list[str]:
        """Collect plain-English explanation lines from either explain_sa() or legacy headline/bullets shape."""
        items: list[str] = []
        summary = exp_obj.get("summary_rephrased") or exp_obj.get("summary") or exp_obj.get("headline")
        if summary:
            items.append(str(summary))
        raw_points = exp_obj.get("points")
        if isinstance(raw_points, list):
            for pt in raw_points[:5]:
                if isinstance(pt, dict):
                    if skip_fail_points and pt.get("kind") == "fail":
                        continue
                    pt_txt = pt.get("text_rephrased") or pt.get("text")
                    if pt_txt:
                        items.append(f"• {pt_txt}")
                elif pt:
                    items.append(f"• {pt}")
        elif isinstance(exp_obj.get("bullets"), list):
            items.extend(f"• {b}" for b in exp_obj["bullets"][:4] if b)
        out: list[str] = []
        for idx, entry in enumerate(items):
            if idx > 0:
                out.append("")
            out.extend(_wrap_text(entry, GRID_W - 26.0, 7.4))
        return out

    def _plain_issue_text(fail_item: dict[str, Any]) -> str:
        rid = str(fail_item.get("rule_id") or "")
        gloss = GLOSSARY.get(rid)
        if gloss:
            what, why, action = gloss
            return f"What was found: {what}. Why it matters: {why}. Next step: {action}."
        return str(fail_item.get("message") or fail_item.get("title") or "This security check did not pass.")

    # --- Render document body ---
    start_first_page()

    if not sas:
        ensure_space(74.0)
        draw_rail("01", "ASSESSMENT", "NO SAs FOUND")
        c.round_rect(GRID_X, c.y, GRID_W, 56.0, 3.0, fill=t["card_bg"], stroke=t["rule"], lw=0.5)
        c.rect(GRID_X, c.y, 2.5, 56.0, fill=t["warn"])
        c.text(GRID_X + GRID_W / 2.0, c.y + 22.0,
               "No IPsec / IKE security associations were observed in this capture.",
               size=9.5, color=t["ink"], bold=True, align="center")
        c.text(GRID_X + GRID_W / 2.0, c.y + 39.0,
               "Absence of handshake or ESP/AH frames is reported honestly and never scored as compliant.",
               size=7.6, color=t["ink_muted"], align="center")
        c.y += 72.0

    for sa_idx, sa in enumerate(sas, 1):
        mid_grid = GRID_X + GRID_W / 2.0
        post_lbl, kpi_posture, post_fg, post_wash = _posture_style(str(sa.get("posture") or ""), t)

        # Centered SA identity block (wrapped cleanly inside GRID_W - 12.0); omit raw IKE SPI in exec brief
        sa_title = f"SA {sa_idx:02d}  ·  {sa.get('src', '?')} <-> {sa.get('dst', '?')}"
        title_lines = _wrap_text(sa_title, GRID_W - 12.0, 11.0, bold=True)
        meta_text = (
            f"SOURCE  {sa.get('source', 'capture')}"
            if level == "exec"
            else f"SOURCE  {sa.get('source', 'capture')}   ·   IKE SPI  {sa.get('ike_spi', '?_?')}"
        )
        meta_lines = _wrap_text(meta_text, GRID_W - 12.0, 6.9, mono=True)
        hdr_block_h = 58.0 + (len(title_lines) - 1) * 13.0 + (len(meta_lines) - 1) * 9.5
        if hdr_block_h + 74.0 <= PAGE_H - MARGIN_B - 54.0:
            ensure_space(hdr_block_h + 74.0)
        else:
            ensure_space(80.0)
        if level == "exec":
            draw_rail("01", "EXECUTIVE SUMMARY", "PLAIN ENGLISH")
        elif level == "tech":
            draw_rail("01", "WIRE SUMMARY", "POSTURE + RISK")
        else:
            draw_rail("01", "ASSESSMENT SUMMARY", "POSTURE + RISK")

        ty = c.y + 10.5
        for ln in title_lines:
            if ty > PAGE_H - MARGIN_B:
                start_cont_page()
                ty = c.y + 10.5
            c.text(mid_grid, ty, ln, size=11.0, color=t["obsidian"], bold=True, align="center")
            ty += 13.0
        my = ty - 0.5
        for ln in meta_lines:
            if my > PAGE_H - MARGIN_B:
                start_cont_page()
                my = c.y + 10.0
            c.text(mid_grid, my, ln, size=6.9, color=t["ink_muted"], mono=True, align="center")
            my += 9.5
        chip_y = my - 3.5
        if chip_y + 29.0 > PAGE_H - MARGIN_B:
            start_cont_page()
            chip_y = c.y + 4.0
        _, chip_w = _fit_chip(post_lbl, 6.2, 0.45, GRID_W - 12.0)
        c.draw_status_chip(mid_grid - chip_w / 2.0, chip_y, post_lbl, fg=post_fg, wash=post_wash, h=14.5, font_size=6.2, tracking=0.45, max_w=GRID_W - 12.0)
        c.line(GRID_X, chip_y + 21.0, GRID_X + GRID_W, chip_y + 21.0, t["rule"], lw=0.5)
        c.y = chip_y + 29.0

        # 3 Centered KPI Cards — strictly value-only (zero overflow descriptions!)
        risk_obj = sa.get("risk") if isinstance(sa.get("risk"), dict) else {}
        rk = risk_obj.get("risk") if isinstance(risk_obj.get("risk"), dict) else {}
        cf = risk_obj.get("confidence") if isinstance(risk_obj.get("confidence"), dict) else {}
        box_gap = 10.0
        box_w = (GRID_W - 2.0 * box_gap) / 3.0
        box_h = 48.0
        ensure_space(box_h + 16.0)

        rk_score = _safe_int(rk.get("score"), 0)
        cf_score = _safe_int(cf.get("score"), 0)
        rk_col = t["neg_text"] if rk_score >= 45 else (t["warn_text"] if rk_score >= 20 else t["pos_text"])
        kpis = (
            ("THREAT RISK SCORE", f"{rk_score}/100", rk_col),
            ("EVIDENCE CONFIDENCE", f"{cf_score}%", t["obsidian"]),
            ("PQ & IKE POSTURE", kpi_posture, post_fg),
        )
        for ci, (klbl, kval, kcol) in enumerate(kpis):
            bx = GRID_X + ci * (box_w + box_gap)
            bm = bx + box_w / 2.0
            c.round_rect(bx, c.y, box_w, box_h, 2.5, fill=t["card_bg"], stroke=t["rule"], lw=0.45, alpha=0.58)
            c.text(bm, c.y + 15.0, klbl, size=6.1, color=t["ink_faint"], bold=True, mono=True, align="center", tracking=0.5)
            c.text(bm, c.y + 35.5, kval, size=14.0, color=kcol, bold=True, mono=True, align="center")
        c.y += box_h + 18.0

        exp = sa.get("explanation") if isinstance(sa.get("explanation"), dict) else {}
        if level in ("exec", "both"):
            wrapped_brief = _brief_lines(exp, skip_fail_points=(level == "exec"))
            if wrapped_brief:
                draw_callout_panel(
                    "EXECUTIVE BRIEF" if level == "exec" else "ANALYST BRIEF",
                    wrapped_brief,
                    bar_color=t["violet"],
                    heading_color=t["violet_text"],
                    heading_size=6.2,
                    heading_tracking=0.7,
                    body_size=7.4,
                    line_h=10.2,
                )

        # Section 02: Centered Baselines 4-col Scorecard + clean sub-row NOTE layout
        b_rows: list[list[dict[str, Any]]] = []
        scores_map = sa.get("scores") if isinstance(sa.get("scores"), dict) else {}
        for bname, sc in scores_map.items():
            if not isinstance(sc, dict):
                sc = {}
            cnt = sc.get("counts") if isinstance(sc.get("counts"), dict) else {}
            sc_val, has_score = _format_score(sc.get("score"))
            cov_f = _safe_float(sc.get("coverage"), 0.0)
            cov = f"{int(round(100 * cov_f))}%"
            n_pass = _safe_int(cnt.get("pass"), 0)
            n_fail = _safe_int(cnt.get("fail"), 0)
            n_unk = _safe_int(cnt.get("unknown"), 0) + _safe_int(cnt.get("not_observable"), 0)
            tally = f"{n_pass} pass / {n_fail} fail / {n_unk} unk"
            sc_col = t["ink_faint"] if not has_score else (t["pos_text"] if n_fail == 0 else t["neg_text"])
            clean_note = _clean_baseline_note(str(sc.get("note") or ""))
            b_rows.append([
                {"text": str(bname), "bold": True, "size": 7.6, "sub_note": clean_note},
                {"text": sc_val, "mono": True, "bold": True, "color": sc_col, "size": 7.6},
                {"text": cov, "mono": True, "color": t["ink"], "size": 7.5},
                {"text": tally, "mono": True, "color": t["ink_muted"], "size": 7.2},
            ])
        if b_rows:
            ensure_space(70.0)
            draw_rail("02", "BASELINES", "STANDARDS")
            draw_centered_table(
                [("BASELINE", 118.0), ("SCORE", 72.0), ("COVERAGE", 70.0), ("VERDICT TALLY", GRID_W - 260.0)],
                b_rows,
            )

        if sa.get("score_stability") == "fragile":
            ensure_space(24.0)
            c.round_rect(GRID_X, c.y, GRID_W, 19.0, 2.0, fill=t["warn_wash"])
            c.rect(GRID_X, c.y, 2.2, 19.0, fill=t["warn_text"])
            c.text(mid_grid, c.y + 12.2,
                   "Sensitivity note: baseline scores rest on few rules and shift under re-weighting.",
                   size=7.0, color=t["warn_text"], medium=True, align="center")
            c.y += 26.0

        if level == "exec":
            fails_list = [f for f in (sa.get("fails") or []) if isinstance(f, dict)]
            ensure_space(64.0)
            draw_rail("03", "KEY ISSUES", f"{len(fails_list)} OPEN" if fails_list else "NONE SEEN")
            if fails_list:
                f_rows = [
                    [
                        {"text": "HIGH" if str(f.get("severity") or "") == "high" else ("MED" if str(f.get("severity") or "") == "medium" else "INFO"),
                         "badge": True,
                         "fg": t["neg_text"] if str(f.get("severity") or "") == "high" else (t["warn_text"] if str(f.get("severity") or "") == "medium" else t["ink_muted"]),
                         "wash": t["neg_wash"] if str(f.get("severity") or "") == "high" else (t["warn_wash"] if str(f.get("severity") or "") == "medium" else t["mono_wash"]),
                         "row_alert": (str(f.get("severity") or "") == "high")},
                        {"text": _plain_issue_text(f), "color": t["ink"], "size": 7.2},
                        {"text": str(f.get("rule_id") or ""), "mono": True, "color": t["ink_faint"], "size": 6.6},
                    ]
                    for f in fails_list
                ]
                draw_centered_table(
                    [("PRIORITY", 54.0), ("WHAT IT MEANS & RECOMMENDED ACTION", GRID_W - 146.0), ("REFERENCE", 92.0)],
                    f_rows, row_gap=5.0, card_rows=True,
                )
            else:
                draw_callout_panel(
                    "NO FAILED CHECKS REPORTED",
                    _wrap_text(
                        "No security check failed against the loaded standards. That is not a guarantee that the "
                        "tunnel is safe: items that cannot be verified from a passive capture are summarized below.",
                        GRID_W - 26.0, 7.3,
                    ),
                    bar_color=t["ink_faint"],
                    heading_color=t["ink_muted"],
                    heading_size=6.2,
                    heading_tracking=0.6,
                    body_size=7.3,
                    line_h=10.0,
                )

            unseen_items = [str(u) for u in (exp.get("unseen") or []) if u]
            if not unseen_items:
                raw_gaps = [g for g in (sa.get("gaps") or []) if isinstance(g, dict)]
                unseen_items = [str(g.get("attribute") or "").replace("_", " ") for g in raw_gaps if g.get("attribute")]
            if unseen_items:
                blind_summary = (
                    "Because this review reads encrypted network traffic passively without VPN keys, the following "
                    "items could not be confirmed: " + "; ".join(unseen_items[:12])
                    + (f"; and {len(unseen_items) - 12} more." if len(unseen_items) > 12 else ".")
                )
                draw_callout_panel(
                    "WHAT COULD NOT BE CHECKED",
                    _wrap_text(blind_summary, GRID_W - 26.0, 7.2),
                    bar_color=t["ink_faint"],
                    heading_color=t["ink_faint"],
                    heading_size=6.0,
                    heading_tracking=0.55,
                    body_size=7.2,
                    line_h=9.8,
                )
            continue

        if level == "both":
            ensure_space(34.0)
            c.line(GRID_X, c.y + 6.0, GRID_X + GRID_W, c.y + 6.0, t["rule_strong"], lw=0.7)
            c.text(mid_grid, c.y + 18.0,
                   "TECHNICAL ASSESSMENT  ·  WIRE EVIDENCE & CITED STANDARDS",
                   size=6.4, color=t["violet_text"], bold=True, mono=True, align="center", tracking=0.75)
            c.y += 28.0

        kv = sa.get("known_vulnerabilities") if isinstance(sa.get("known_vulnerabilities"), dict) else {}
        kv_products = kv.get("products") if isinstance(kv.get("products"), list) else []
        if kv_products:
            kv_rows = []
            for prod in kv_products:
                if not isinstance(prod, dict):
                    continue
                cnts = prod.get("counts") if isinstance(prod.get("counts"), dict) else {}
                raw_sources = prod.get("sources")
                if isinstance(raw_sources, dict):
                    srcs = ", ".join(f"{k}:{v}" for k, v in raw_sources.items())
                elif isinstance(raw_sources, list):
                    srcs = ", ".join(map(str, raw_sources))
                elif raw_sources:
                    srcs = str(raw_sources)
                else:
                    srcs = ""
                raw_top = prod.get("top") if isinstance(prod.get("top"), list) else []
                top_parts: list[str] = []
                for e in raw_top[:4]:
                    if isinstance(e, dict):
                        eid = str(e.get("id") or "")
                        if eid:
                            top_parts.append(f"{eid}{'*' if e.get('kev') else ''}")
                    elif e is not None:
                        top_parts.append(str(e))
                top_ids = ", ".join(top_parts)
                total_cves = _safe_int(cnts.get("total"), 0)
                kev_cves = _safe_int(cnts.get("kev"), 0)
                filt_cves = _safe_int(cnts.get("version_filtered_out"), 0)
                sw_label = str(prod.get("implementation") or "unknown")
                if prod.get("version"):
                    sw_label += f" v{prod['version']}"
                cve_text = f"{total_cves} CVEs ({kev_cves} KEV" + (f", {filt_cves} filt." if filt_cves else "") + ")"
                kv_rows.append([
                    {"text": sw_label, "bold": True},
                    {"text": "INFERRED", "badge": True, "fg": t["ink_muted"], "wash": t["mono_wash"]},
                    {"text": cve_text, "mono": True,
                     "color": t["neg_text"] if kev_cves else t["ink_muted"]},
                    {"text": f"{srcs}  {('[' + top_ids + ']') if top_ids else ''}".strip(), "mono": True, "size": 6.8, "color": t["ink_muted"]},
                ])
            if kv_rows:
                draw_centered_table(
                    [("SOFTWARE", 82.0), ("STATUS", 64.0), ("KNOWN CVES", 88.0), ("REFERENCES", GRID_W - 234.0)],
                    kv_rows,
                )

        # Section 03: Threats Matrix — discrete cards with 6pt vertical gaps + centered columns
        threats = risk_obj.get("threats") if isinstance(risk_obj.get("threats"), list) else []
        if threats:
            ensure_space(76.0)
            draw_rail("03", "THREATS", f"{_safe_int(rk.get('present'), 0)} PRESENT")
            th_rows = []
            for th in threats:
                if not isinstance(th, dict):
                    continue
                st = str(th.get("status") or "not_assessable")
                fg_c, wash_c = _status_style(st, t)
                th_rows.append([
                    {"text": f"{th.get('id') or ''} {th.get('name') or ''}".strip(), "bold": (st == "present"), "medium": (st != "present"), "size": 7.3},
                    {"text": st.replace("_", " "), "badge": True, "fg": fg_c, "wash": wash_c, "row_alert": (st == "present")},
                    {"text": f"{th.get('likelihood_label') or '-'}/{th.get('impact_label') or '-'}", "mono": True, "size": 6.9, "color": t["ink_muted"]},
                    {"text": str(th.get("reason") or ""), "color": t["ink_muted"], "size": 7.1},
                ])
            draw_centered_table(
                [("THREAT", 112.0), ("STATUS", 78.0), ("LIK / IMP", 56.0), ("EVIDENCE & RATIONALE", GRID_W - 246.0)],
                th_rows, row_gap=6.0, card_rows=True,
            )

        # Section 04: Rule Verdicts & Cited Authorities
        order = {"FAIL": 0, "CONTRADICTORY": 1, "UNKNOWN": 2, "NOT_OBSERVABLE": 3, "PASS": 4}
        verdicts_list = [v for v in (sa.get("verdicts") or []) if isinstance(v, dict)]
        sorted_verdicts = sorted(
            verdicts_list,
            key=lambda x: (order.get(str(x.get("verdict") or "UNKNOWN"), 9), str(x.get("rule_id") or "")),
        )
        if sorted_verdicts:
            ensure_space(74.0)
            draw_rail("04", "RULE VERDICTS", f"{len(sorted_verdicts)} CHECKS")
            v_rows = []
            for v in sorted_verdicts:
                res = str(v.get("verdict") or "UNKNOWN")
                v_fg, v_wash = _status_style(res, t)
                detail = v.get("message") or (
                    f"observed {_normalize_finding_value(v['observed'])}" if v.get("observed") is not None else str(v.get("title") or "")
                )
                sev_raw = str(v.get("severity") or "")
                sev_disp = "info" if sev_raw == "informational" else sev_raw
                v_rows.append([
                    {"text": res.replace("_", " "), "badge": True, "fg": v_fg, "wash": v_wash, "row_alert": (res in ("FAIL", "CONTRADICTORY"))},
                    {"text": str(v.get("rule_id") or ""), "mono": True, "bold": True, "size": 6.8},
                    {"text": str(v.get("baseline") or ""), "color": t["ink_muted"], "size": 6.8},
                    {"text": sev_disp, "mono": True, "color": t["neg_text"] if sev_raw == "high" and res == "FAIL" else t["ink_faint"], "size": 6.9},
                    {"text": str(detail or ""), "color": t["ink"], "size": 7.1},
                ])
            draw_centered_table(
                [("RESULT", 52.0), ("RULE ID", 122.0), ("BASELINE", 82.0), ("SEV", 42.0), ("DETAIL", GRID_W - 298.0)],
                v_rows, row_gap=4.0, card_rows=True,
            )
            auths = sorted({str(v.get("authority") or "") for v in sorted_verdicts if v.get("authority")})
            if auths:
                auth_lines = _wrap_text("Cited Authorities: " + " | ".join(auths), GRID_W - 12.0, 6.9)
                draw_centered_lines(auth_lines, size=6.9, color=t["ink_faint"], line_h=9.5, top_pad=4.0, bottom_pad=8.0)

        # Section 05: Evidence Trail & Blind Spots
        findings_list = [f for f in (sa.get("findings") or []) if isinstance(f, dict)]
        if findings_list:
            ensure_space(74.0)
            draw_rail("05", "EVIDENCE TRAIL", f"{len(findings_list)} ATTRS")
            e_rows = []
            for f in findings_list:
                st = str(f.get("status") or "UNKNOWN")
                f_fg, f_wash = _status_style(st, t)
                val_txt = _normalize_finding_value(f.get("value")) if st not in ("UNKNOWN", "NOT_OBSERVABLE") else "--"
                e_rows.append([
                    {"text": str(f.get("label") or label(str(f.get("attribute") or ""))), "medium": True, "size": 7.1},
                    {"text": st.replace("_", " "), "badge": True, "fg": f_fg, "wash": f_wash},
                    {"text": val_txt, "mono": True, "size": 6.9},
                    {"text": str(f.get("vantage") or ""), "mono": True, "color": t["ink_faint"], "size": 6.9},
                    {"text": str(f.get("method") or ""), "color": t["ink_muted"], "size": 6.9},
                ])
            draw_centered_table(
                [("ATTRIBUTE", 84.0), ("STATUS", 76.0), ("VALUE", 120.0), ("TIER", 30.0), ("METHOD", GRID_W - 310.0)],
                e_rows,
            )

        gaps = [
            g for g in (sa.get("gaps") or []) if isinstance(g, dict)
        ] or [
            {"attribute": f.get("label") or f.get("attribute", ""), "note": f.get("note", "")}
            for f in findings_list
            if f.get("status") in ("UNKNOWN", "NOT_OBSERVABLE")
        ]
        if gaps:
            gap_lines: list[str] = []
            for g in gaps:
                line = f"{g.get('attribute') or ''}: {g.get('note') or 'not observable at this vantage'}"
                gap_lines.extend(_wrap_text(line, GRID_W - 24.0, 7.2))
            draw_callout_panel(
                "NOT OBSERVABLE FROM THIS VANTAGE (HONESTY BOUNDARY)",
                gap_lines,
                bar_color=t["ink_faint"],
                heading_color=t["ink_faint"],
                heading_size=6.0,
                heading_tracking=0.5,
                body_size=7.2,
                line_h=9.8,
            )

    # Section 06 (04 in exec brief): Indian Regulatory Context
    if norm["india_rows"]:
        ensure_space(78.0)
        draw_rail("04" if level == "exec" else "06", "REGULATORY", "INDIA CONTEXT")
        mid_grid = GRID_X + GRID_W / 2.0
        reg_heading = (
            "INDIAN REGULATORY SUMMARY (CONTEXT ONLY)"
            if level == "exec"
            else "INDIAN REGULATORY CONTEXT (EVIDENCE ONLY)"
        )
        c.text(mid_grid, c.y + 9.0, reg_heading,
               size=7.6, color=t["obsidian"], bold=True, align="center", tracking=0.5)
        c.y += 16.0
        if norm["india_disclaimer"]:
            d_lines = _wrap_text(norm["india_disclaimer"], GRID_W - 14.0, 7.1)
            draw_centered_lines(d_lines, size=7.1, color=t["ink_muted"], line_h=9.8, top_pad=4.0, bottom_pad=6.0)
        ind_rows = []
        for r in norm["india_rows"]:
            if level == "exec":
                summary_txt = (
                    f"{len(r['failing'])} open issue(s) to address ({', '.join(r['failing'])})"
                    if r["failing"]
                    else "No failed evidence rules seen for this clause"
                )
                ind_rows.append([
                    {"text": r["authority"], "bold": True, "size": 7.1},
                    {"text": r["when"], "mono": True, "size": 6.8, "color": t["ink_faint"]},
                    {"text": summary_txt, "size": 7.1,
                     "color": t["neg_text"] if r["failing"] else t["ink_muted"]},
                ])
            else:
                f_txt = f"failing: {', '.join(r['failing'])}" if r["failing"] else "no failing evidence rules"
                ind_rows.append([
                    {"text": r["authority"], "bold": True, "size": 7.1},
                    {"text": r["when"], "mono": True, "size": 6.8, "color": t["ink_faint"]},
                    {"text": f"{r['tally']} ({f_txt})", "mono": True, "size": 6.8,
                     "color": t["neg_text"] if r["failing"] else t["ink_muted"]},
                ])
        col3_title = "PLAIN-ENGLISH STATUS" if level == "exec" else "WIRE EVIDENCE TALLY"
        draw_centered_table([("INSTRUMENT / CLAUSE", 142.0), ("STATUS", 92.0), (col3_title, GRID_W - 234.0)], ind_rows)

    return c.to_bytes(f"TunnelScope — {norm['source_label']}")


def render_pdf_from_analysis(data: dict[str, Any], level: str = "both", theme: str = "editorial",
                             source: str | None = None, title: str | None = None,
                             generated_at: _dt.datetime | None = None) -> bytes:
    """Render the canonical Swiss-editorial PDF from `report.analyze()` or `/api/analyze` JSON."""
    norm = _normalize_report_data(data, source_override=source)
    if isinstance(title, str) and title.strip():
        eff_title: str | None = title.strip()
    elif isinstance(data, dict) and isinstance(data.get("title"), str) and data["title"].strip():
        eff_title = data["title"].strip()
    else:
        eff_title = None
    return _render_editorial_pdf(norm, level=level, theme_name=theme, title=eff_title, generated_at=generated_at)


def render_pdf(pcap: str, level: str = "both", theme: str = "editorial",
               title: str | None = None, generated_at: _dt.datetime | None = None,
               profiles: list[str] | None = None, full: bool = False,
               telemetry: dict | str | None = None, config_path: str | None = None) -> bytes:
    """Analyze a `.pcap`/`.pcapng` capture and render the canonical Swiss-editorial PDF dossier."""
    a = analyze(pcap, profiles=profiles, full=full, telemetry=telemetry, config_path=config_path)
    return render_pdf_from_analysis(a, level=level, theme=theme, source=pcap, title=title, generated_at=generated_at)
