"""Zero-hardcode dynamic product/CPE resolver, CycloneDX SBOM parser, and CSAF/VEX reader.

Contains ZERO hardcoded CVE IDs and ZERO hardcoded vendor-CVE tables.
Uses only Python stdlib plus `tunnelscope.net` (which obeys `TUNNELSCOPE_NETWORK=off`).
"""
from __future__ import annotations

import json
import os
import re
import tempfile
import urllib.parse
from pathlib import Path
from typing import Any

from .. import net

NVD_CPE_API = "https://services.nvd.nist.gov/rest/json/cpes/2.0"


def _registry_path() -> Path:
    base = Path(os.environ.get("TUNNELSCOPE_INTEL_DIR") or Path.home() / ".tunnelscope-intel")
    return base / "dynamic_registry.json"


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
            fh.write("\n")
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def load_registry(path: Path | None = None) -> dict[str, dict[str, Any]]:
    p = path or _registry_path()
    if not p.is_file():
        return {}
    try:
        loaded = json.loads(p.read_text(encoding="utf-8"))
        return loaded if isinstance(loaded, dict) else {}
    except (OSError, ValueError):
        return {}


def register_product(
    name: str,
    *,
    cpe_prefix: str,
    nvd_keyword: str | None = None,
    euvd_vendor: str | None = None,
    kev_vendor: str | None = None,
    path: Path | None = None,
) -> dict[str, Any]:
    """Persist any vendor/product mapping into the local dynamic registry (zero code edits)."""
    p = path or _registry_path()
    reg = load_registry(p)
    norm_kw = (nvd_keyword or name).strip().lower()
    entry = {
        "name": name.strip(),
        "cpe": cpe_prefix.strip().lower(),
        "nvd_keyword": norm_kw,
        "euvd_vendor": (euvd_vendor or norm_kw.split()[0]).strip().lower(),
        "kev": [(kev_vendor or norm_kw.split()[0]).strip().lower(), None],
    }
    reg[name.strip().lower()] = entry
    _atomic_write_json(p, reg)
    return entry


def _extract_vendor_product_from_cpe(cpe_name: str) -> str | None:
    parts = cpe_name.split(":")
    if len(parts) >= 5 and parts[0] == "cpe" and parts[1] == "2.3":
        return f":{parts[3]}:{parts[4]}:"
    return None


def resolve_product_dynamically(
    product_query: str,
    *,
    registry_path: Path | None = None,
    timeout: float = 15.0,
) -> dict[str, Any] | None:
    """Resolve ANY product string via local registry first, then NVD CPE API 2.0 when online."""
    key = product_query.strip().lower()
    if not key:
        return None
    reg = load_registry(registry_path)
    if key in reg:
        return {**reg[key], "source": "dynamic_registry"}
    if not net.network_enabled():
        return None
    headers = {}
    api_key = os.environ.get("TUNNELSCOPE_NVD_API_KEY")
    if api_key:
        headers["apiKey"] = api_key
    q = urllib.parse.urlencode({"keywordSearch": product_query.strip(), "resultsPerPage": 10})
    try:
        data = net.http_json(f"{NVD_CPE_API}?{q}", headers=headers, timeout=timeout)
    except (net.NetworkDisabled, net.HttpError, OSError, ValueError):
        return None
    for item in data.get("products") or []:
        cpe_name = ((item.get("cpe") or {}).get("cpeName")) or ""
        prefix = _extract_vendor_product_from_cpe(cpe_name)
        if prefix:
            saved = register_product(product_query.strip(), cpe_prefix=prefix, path=registry_path)
            return {**saved, "source": "nvd_cpe_api"}
    return None


def parse_cyclonedx_sbom(sbom_doc: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract normalized component records ({name, version, cpe, purl}) from a CycloneDX JSON SBOM."""
    out: list[dict[str, Any]] = []
    meta_comp = ((sbom_doc.get("metadata") or {}).get("component"))
    candidates = ([meta_comp] if isinstance(meta_comp, dict) else []) + list(sbom_doc.get("components") or [])
    for c in candidates:
        if not isinstance(c, dict):
            continue
        name = str(c.get("name") or "").strip()
        ver = str(c.get("version") or "").strip()
        if not name:
            continue
        out.append({
            "name": name,
            "version": ver or None,
            "cpe": str(c.get("cpe") or "").strip().lower() or None,
            "purl": str(c.get("purl") or "").strip() or None,
        })
    return out


def parse_csaf_vex(vex_doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Parse CSAF 2.0 / OpenVEX status declarations into {cve_id: {status, justification, products}}.

    Supports both:
      - CSAF 2.0 (`vulnerabilities[].{cve, product_status.{known_not_affected, fixed, known_affected}}`)
      - OpenVEX (`statements[].{vulnerability.name, status, justification, products}`)
    """
    out: dict[str, dict[str, Any]] = {}
    # CSAF 2.0
    for v in vex_doc.get("vulnerabilities") or []:
        if not isinstance(v, dict):
            continue
        cid = str(v.get("cve") or "").strip().upper()
        if not cid:
            continue
        ps = v.get("product_status") or {}
        if ps.get("known_not_affected"):
            out[cid] = {
                "status": "not_affected",
                "justification": "csaf_known_not_affected",
                "products": list(ps["known_not_affected"]),
            }
        elif ps.get("fixed"):
            out[cid] = {
                "status": "fixed",
                "justification": "csaf_fixed",
                "products": list(ps["fixed"]),
            }
        elif ps.get("known_affected"):
            out[cid] = {
                "status": "affected",
                "justification": "csaf_known_affected",
                "products": list(ps["known_affected"]),
            }
    # OpenVEX
    for st in vex_doc.get("statements") or []:
        if not isinstance(st, dict):
            continue
        vuln = st.get("vulnerability") or {}
        cid = str(vuln.get("name") if isinstance(vuln, dict) else vuln).strip().upper()
        if not cid:
            continue
        status = str(st.get("status") or "").strip().lower()
        if status in ("not_affected", "fixed", "affected", "under_investigation"):
            out[cid] = {
                "status": status,
                "justification": str(st.get("justification") or st.get("impact_statement") or status),
                "products": list(st.get("products") or []),
            }
    return out


_VER_TOKEN_RE = re.compile(r"\d+(?:\.\d+)*")


def parse_version_tuple(ver: str) -> tuple[int, ...] | None:
    m = _VER_TOKEN_RE.search(ver or "")
    if not m:
        return None
    return tuple(int(x) for x in m.group(0).split("."))


def cpe_matches_component(cve: dict[str, Any], comp: dict[str, Any]) -> bool | None:
    """Return True if CVE CPE range matches component, False if excluded, None if indeterminate."""
    c_ver = parse_version_tuple(str(comp.get("version") or ""))
    c_cpe = (comp.get("cpe") or "").lower()
    c_name = (comp.get("name") or "").lower().replace("-", "").replace("_", "")
    matches = cve.get("cpe_matches") or []
    if not matches or c_ver is None:
        return None
    saw_product = False
    for m in matches:
        crit = str(m.get("criteria") or "").lower()
        if not crit.startswith("cpe:2.3:"):
            continue
        parts = crit.split(":")
        if len(parts) < 6:
            continue
        prod_tok = parts[4].replace("-", "").replace("_", "")
        prefix = f":{parts[3]}:{parts[4]}:"
        if (c_cpe and prefix in c_cpe) or (c_name and (prod_tok == c_name or c_name in prod_tok)):
            saw_product = True
            ok = True
            si = parse_version_tuple(str(m.get("versionStartIncluding") or ""))
            se = parse_version_tuple(str(m.get("versionStartExcluding") or ""))
            ei = parse_version_tuple(str(m.get("versionEndIncluding") or ""))
            ee = parse_version_tuple(str(m.get("versionEndExcluding") or ""))
            exact = parse_version_tuple(parts[5]) if parts[5] not in ("*", "-", "") else None
            if exact is not None:
                if c_ver == exact:
                    return True
                continue
            if si is not None and c_ver < si:
                ok = False
            if se is not None and c_ver <= se:
                ok = False
            if ei is not None and c_ver > ei:
                ok = False
            if ee is not None and c_ver >= ee:
                ok = False
            if ok and any(x is not None for x in (si, se, ei, ee)):
                return True
    return False if saw_product else None
