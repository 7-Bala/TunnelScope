"""T-130 / DEC-040: known vulnerabilities for the IKE implementation TunnelScope fingerprinted (T-127).

Online (TUNNELSCOPE_NETWORK=on): NVD, EUVD and CISA KEV are queried and cached in TUNNELSCOPE_INTEL_DIR
(default ~/.tunnelscope-intel). Offline: the same directory filled by `tunnelscope intel-bundle` on a connected
machine and copied over; stale data is used and labelled stale, never silently.

What this can and cannot say: traffic reveals WHICH implementation, never its version, so every entry is
"a known vulnerability in some version of <implementation>", labelled INFERRED, never "this box is vulnerable".
Only product names leave the machine; never a capture, an address or a configuration."""
from __future__ import annotations

import json
import math
import os
import re
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path

from .. import net
from .sources import EXTRA_PRODUCTS, PRODUCTS, SOURCES, product_meta

TTL_S = 24 * 3600
IPSEC_WORDS = re.compile(r"\b(ike|ikev1|ikev2|ipsec|isakmp|charon|pluto|esp|l2tp|xfrm|vpn)\b", re.I)


def cache_dir() -> Path:
    return Path(os.environ.get("TUNNELSCOPE_INTEL_DIR") or Path.home() / ".tunnelscope-intel")


def _path(key: str) -> Path:
    return cache_dir() / (re.sub(r"[^a-z0-9_.-]+", "_", key.lower()) + ".json")


# Default per-call network timeout (seconds). CLI lookups keep the long default; the automatic lookup on every
# analysis (DEC-045) passes a short one so a slow source never holds an analysis up.
DEFAULT_TIMEOUT_S = 60.0
# After a failed fetch, the same source is not retried for RETRY_AFTER_S (served stale/unavailable meanwhile), so a
# source that is down costs one timeout, not one per analysis.
RETRY_AFTER_S = 300
_FAILED: dict[str, float] = {}
_FAILED_LOCK = threading.Lock()


def _read_cache(path: Path) -> dict | None:
    """Read and validate a cached JSON file; return None if missing or corrupt."""
    if not path.is_file():
        return None
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(loaded, dict) or not isinstance(loaded.get("data"), (dict, list)):
        return None
    ft = loaded.get("fetched_at")
    if isinstance(ft, bool) or not isinstance(ft, (int, float)) or not math.isfinite(ft):
        return None
    return loaded


def _atomic_write_text(path: Path, text: str) -> None:
    """Write text atomically via a same-directory temp file and os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        try:
            fh = os.fdopen(fd, "w", encoding="utf-8")
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            raise
        with fh:
            fh.write(text)
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _cached(key: str, fetch):
    """-> (data, status, fetched_at, reason). Fresh cache wins; else fetch if the network is on; else stale cache."""
    p = _path(key)
    old = _read_cache(p)
    if old is not None and time.time() - old["fetched_at"] < TTL_S:
        return old["data"], "cached", old["fetched_at"], None
    with _FAILED_LOCK:
        recent = _FAILED.get(key)
    if recent is not None and time.time() - recent < RETRY_AFTER_S and net.network_enabled():
        why = f"the last attempt failed {time.time() - recent:.0f} s ago; retrying after {RETRY_AFTER_S} s"
        return ((old["data"], "stale-error", old["fetched_at"], why) if old is not None else (None, "unavailable", None, why))
    try:
        if not net.network_enabled():         # decided here, not left to the network layer to refuse
            raise net.NetworkDisabled(f"network is off ({net.ENV}=on fetches fresh data)")
        data = fetch()
    except net.NetworkDisabled as e:
        return ((old["data"], "stale-offline", old["fetched_at"], str(e)) if old is not None else (None, "unavailable", None, str(e)))
    except (net.HttpError, OSError, ValueError) as e:
        with _FAILED_LOCK:
            _FAILED[key] = time.time()
        reason = f"{type(e).__name__}: {e}"[:200]
        return ((old["data"], "stale-error", old["fetched_at"], reason) if old is not None else (None, "unavailable", None, reason))
    with _FAILED_LOCK:
        _FAILED.pop(key, None)
    now = time.time()
    _atomic_write_text(p, json.dumps({"fetched_at": now, "key": key, "data": data}))
    return data, "fresh", now, None


def _nvd(keyword: str, timeout: float = DEFAULT_TIMEOUT_S):
    items, start = [], 0
    key = os.environ.get(SOURCES["nvd"]["key_env"])
    headers = {SOURCES["nvd"]["key_header"]: key} if key else {}
    while True:
        q = urllib.parse.urlencode({"keywordSearch": keyword, "resultsPerPage": 2000, "startIndex": start})
        d = net.http_json(f"{SOURCES['nvd']['api']}?{q}", headers=headers, timeout=timeout)
        for v in d.get("vulnerabilities", []):
            c = v["cve"]
            desc = next((x["value"] for x in c.get("descriptions", []) if x.get("lang") == "en"), "")
            m = c.get("metrics", {})
            best = next((m[k][0]["cvssData"] for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")
                         if m.get(k)), {})
            cpe_nodes = [m for cfg in c.get("configurations", []) for n in cfg.get("nodes", [])
                         for m in n.get("cpeMatch", []) if m.get("vulnerable")]
            cpes = sorted({m["criteria"] for m in cpe_nodes if m.get("criteria")})
            cpe_matches = []
            seen_bounds = set()
            for m in cpe_nodes:
                crit = m.get("criteria", "")
                if not crit:
                    continue
                entry = {
                    "criteria": crit,
                    "v_start": m.get("versionStartIncluding"),
                    "v_start_ex": m.get("versionStartExcluding"),
                    "v_end": m.get("versionEndIncluding"),
                    "v_end_ex": m.get("versionEndExcluding"),
                }
                sig = (crit, entry["v_start"], entry["v_start_ex"], entry["v_end"], entry["v_end_ex"])
                if sig not in seen_bounds:
                    seen_bounds.add(sig)
                    cpe_matches.append(entry)
            items.append({"id": c["id"], "description": desc, "published": c.get("published", "")[:10], "cpes": cpes,
                          "cpe_matches": cpe_matches,
                          "cvss": best.get("baseScore"), "cvss_version": best.get("version"),
                          "severity": best.get("baseSeverity")})
        start += d.get("resultsPerPage", 0) or 1
        if start >= d.get("totalResults", 0):
            return items
        time.sleep(1 if key else 6)          # stay inside NVD's documented rate limit


def _euvd(vendor: str, timeout: float = DEFAULT_TIMEOUT_S):
    items, page = [], 0
    while True:
        q = urllib.parse.urlencode({"vendor": vendor, "size": 100, "page": page})
        d = net.http_json(f"{SOURCES['euvd']['api']}/search?{q}", timeout=timeout)
        for it in d.get("items", []):
            cves = [a for a in (it.get("aliases") or "").split() if a.startswith("CVE-")]
            items.append({"euvd_id": it.get("id"), "cves": cves, "epss": it.get("epss"),
                          "cvss": it.get("baseScore"), "description": it.get("description", "")})
        page += 1
        if not d.get("items") or len(items) >= d.get("total", 0) or page > 20:
            return items


def _kev(timeout: float = DEFAULT_TIMEOUT_S):
    d = net.http_json(SOURCES["cisa_kev"]["api"], timeout=timeout)
    return [{"cve": v["cveID"], "vendor": v["vendorProject"], "product": v["product"], "added": v.get("dateAdded"),
             "due": v.get("dueDate"), "ransomware": v.get("knownRansomwareCampaignUse"), "name": v.get("vulnerabilityName")}
            for v in d.get("vulnerabilities", [])]


_VER_RE = re.compile(r"(\d+(?:\.\d+)+)")
_PRERELEASE_RE = re.compile(r"(?:^|[-_.~]|\d)(?:rc|alpha|beta|pre|dev)\d*\b", re.I)


def _prod_cpe_match(prod: dict, criteria: str) -> bool:
    """True when `criteria` matches the product's primary CPE prefix or any explicit alias."""
    c = criteria or ""
    if prod["cpe"] in c:
        return True
    return any(alias in c for alias in prod.get("cpe_aliases", ()))


def _ver_tuple(ver: str | None) -> tuple[int, ...] | None:
    """Parse a release version such as '6.1.0' or 'libreswan-5.4-5.fc46' into an integer tuple."""
    if not isinstance(ver, str):
        return None
    m = _VER_RE.search(ver.strip())
    if m:
        return tuple(int(p) for p in m.group(1).split("."))
    m1 = re.search(r"\b(\d+)\b", ver.strip())
    return (int(m1.group(1)),) if m1 else None


def _is_prerelease(ver: str | None) -> bool:
    return isinstance(ver, str) and bool(_PRERELEASE_RE.search(ver))


def _cmp_ver(a: tuple[int, ...], b: tuple[int, ...]) -> int:
    n = max(len(a), len(b))
    pa = a + (0,) * (n - len(a))
    pb = b + (0,) * (n - len(b))
    return -1 if pa < pb else (1 if pa > pb else 0)


def _cpe_version_matches(cpe_matches: list[dict], cpes: list[str], prod_cpe: str | dict, target_ver: str) -> bool | None:
    """Check whether `target_ver` satisfies any vulnerable CPE version constraint for `prod_cpe`.

    Returns True if a concrete version/range matches, False if bounded product CPE rules exist
    and all exclude `target_ver`, or None if only unbounded wildcard CPEs are available.
    """
    tv = _ver_tuple(target_ver)
    if tv is None or _is_prerelease(target_ver):
        # Pre-release builds (e.g. 6.1.0-rc1) must not be falsely excluded by final-release bounds.
        return None
    matches_prod = ((lambda c: _prod_cpe_match(prod_cpe, c))
                    if isinstance(prod_cpe, dict)
                    else (lambda c: prod_cpe in (c or "")))
    relevant = [m for m in (cpe_matches or []) if matches_prod(m.get("criteria") or "")]
    if not relevant:
        relevant = [{"criteria": c} for c in (cpes or []) if matches_prod(c)]
    if not relevant:
        return None

    saw_bound = False
    for m in relevant:
        crit = m.get("criteria") or ""
        parts = crit.split(":")
        cpe_ver = parts[5] if len(parts) > 5 else "*"
        cpe_update = parts[6] if len(parts) > 6 else "*"
        bounds = (m.get("v_start"), m.get("v_start_ex"), m.get("v_end"), m.get("v_end_ex"))
        if any(bounds):
            saw_bound = True
            ok = True
            for val, fn in (
                (m.get("v_start"), lambda t, b: _cmp_ver(t, b) >= 0),
                (m.get("v_start_ex"), lambda t, b: _cmp_ver(t, b) > 0),
                (m.get("v_end"), lambda t, b: _cmp_ver(t, b) <= 0),
                (m.get("v_end_ex"), lambda t, b: _cmp_ver(t, b) < 0),
            ):
                if val:
                    bv = _ver_tuple(str(val))
                    if bv is None or not fn(tv, bv):
                        ok = False
                        break
            if ok:
                return True
        elif cpe_ver not in ("", "*", "-"):
            if cpe_update not in ("", "*", "-"):
                # Update-qualified CPEs (e.g. 6.1.0:rc1, 6.1.0:p1) cannot be equated blindly to bare 6.1.0.
                return None
            saw_bound = True
            bv = _ver_tuple(cpe_ver)
            if bv is not None and _cmp_ver(tv, bv) == 0:
                return True
        else:
            # Wildcard CPE without range bounds cannot rule out the target version.
            return None
    return False if saw_bound else None


def _nvd_lacks_cpe_ranges(items: list | None) -> int:
    """Count NVD cache entries predating the `cpe_matches` range-bounds schema."""
    return sum(1 for it in (items or []) if isinstance(it, dict) and "cpe_matches" not in it)


def lookup(implementation: str, timeout: float | None = None, version: str | None = None) -> dict:
    """Known vulnerabilities for one fingerprinted implementation, merged by CVE across NVD, EUVD and CISA KEV."""
    eff_timeout = DEFAULT_TIMEOUT_S if timeout is None else timeout
    prod = product_meta(implementation)
    if not prod:
        return {"implementation": implementation, "cves": [], "sources": {},
                "note": "no product mapping for this implementation"}
    status, cves = {}, {}
    excluded_ids: set[str] = set()
    nvd_key = f"nvd2-{prod['nvd_keyword']}"
    nvd, st, at, why = _cached(nvd_key, lambda: _nvd(prod["nvd_keyword"], timeout=eff_timeout))
    legacy_missing = _nvd_lacks_cpe_ranges(nvd)
    if version and st == "cached" and legacy_missing and net.network_enabled():
        with _FAILED_LOCK:
            recent = _FAILED.get(nvd_key)
        if recent is None or time.time() - recent >= RETRY_AFTER_S:
            try:
                refreshed = _nvd(prod["nvd_keyword"], timeout=eff_timeout)
                now = time.time()
                _atomic_write_text(_path(nvd_key), json.dumps({"fetched_at": now, "key": nvd_key, "data": refreshed}))
                with _FAILED_LOCK:
                    _FAILED.pop(nvd_key, None)
                nvd, st, at, why = refreshed, "fresh", now, None
                legacy_missing = _nvd_lacks_cpe_ranges(nvd)
            except (net.NetworkDisabled, net.HttpError, OSError, ValueError) as e:
                with _FAILED_LOCK:
                    _FAILED[nvd_key] = time.time()
                st, why = "stale-error", f"legacy cache lacks CPE ranges; refresh failed: {type(e).__name__}: {e}"[:200]
    status["nvd"] = {"status": st, "fetched_at": at, "reason": why}
    for it in nvd or []:
        cpes = it.get("cpes", [])
        cpe_matches = it.get("cpe_matches", [])
        cpe = any(_prod_cpe_match(prod, c) for c in cpes)
        v_status = "unbounded"
        if version and cpe:
            affected = _cpe_version_matches(cpe_matches, cpes, prod, version)
            if affected is False:
                excluded_ids.add(it["id"])
                continue
            v_status = "matched" if affected is True else "unbounded"
        cves[it["id"]] = {"id": it["id"], "description": it["description"], "published": it["published"],
                          "cvss": it["cvss"], "severity": it["severity"], "kev": False, "epss": None, "sources": ["nvd"],
                          # "cpe": NVD lists this product as vulnerable; "keyword": only the text mentions it (e.g. a
                          # management tool FOR strongSwan), weaker
                          "match": "cpe" if cpe else "keyword", "version_status": v_status}
    euvd, st, at, why = _cached(f"euvd-{prod['euvd_vendor']}", lambda: _euvd(prod["euvd_vendor"], timeout=eff_timeout))
    status["euvd"] = {"status": st, "fetched_at": at, "reason": why}
    for it in euvd or []:
        for cid in it["cves"]:
            if cid in excluded_ids:
                continue
            e = cves.setdefault(cid, {"id": cid, "description": it["description"], "published": None,
                                      "cvss": it["cvss"], "severity": None, "kev": False, "epss": None, "sources": [],
                                      "match": "vendor", "version_status": "unbounded"})
            e["epss"], e["euvd_id"] = it["epss"], it["euvd_id"]
            if "euvd" not in e["sources"]:
                e["sources"].append("euvd")
    kev, st, at, why = _cached("cisa-kev", lambda: _kev(timeout=eff_timeout))
    status["cisa_kev"] = {"status": st, "fetched_at": at, "reason": why}
    vendor, product = prod["kev"]
    for k in kev or []:
        if vendor in k["vendor"].lower() and (product is None or product in k["product"].lower()):
            if k["cve"] in excluded_ids:
                continue
            e = cves.setdefault(k["cve"], {"id": k["cve"], "description": k["name"], "published": None, "cvss": None,
                                           "severity": None, "kev": False, "epss": None, "sources": [],
                                           "match": "vendor", "version_status": "unbounded"})
            e.update(kev=True, kev_added=k["added"], kev_due=k["due"], ransomware=k["ransomware"])
            if e["match"] == "keyword":
                e["match"] = "vendor"
            if "cisa_kev" not in e["sources"]:
                e["sources"].append("cisa_kev")
    excluded_by_version = len(excluded_ids)
    for e in cves.values():
        e["ipsec_related"] = bool(IPSEC_WORDS.search(e.get("description") or ""))
    rank = {"cpe": 0, "vendor": 1, "keyword": 2}
    ordered = sorted(cves.values(), key=lambda e: (not e["kev"], rank[e["match"]], not e["ipsec_related"],
                                                   -(float(e["cvss"] or 0))))
    attrs = ", ".join(SOURCES[s]["attribution"] for s in ("nvd", "euvd", "cisa_kev"))
    if version:
        legacy_note = (f" WARNING: {legacy_missing} cached NVD entries lack CPE version ranges; re-fetch online to enable version filtering."
                       if legacy_missing else "")
        note = (f"known vulnerabilities filtered against {implementation} {version} "
                f"({excluded_by_version} excluded outside NVD CPE version bounds; unbounded/EUVD/KEV entries kept for check).{legacy_note} "
                f"Sources: {attrs}")
    else:
        note = (f"known vulnerabilities in SOME version of {implementation}: traffic shows the implementation, never "
                "its version, so none of these is confirmed on this tunnel. Version needs the configuration or "
                f"endpoint data. Sources: {attrs}")
    counts = {"total": len(ordered), "kev": sum(e["kev"] for e in ordered),
              "product_listed": sum(e["match"] != "keyword" for e in ordered),
              "ipsec_related": sum(e["ipsec_related"] for e in ordered),
              "version_filtered_out": excluded_by_version}
    if legacy_missing:
        counts["legacy_cache_no_ranges"] = legacy_missing
    return {"implementation": implementation, "version": version, "status": "INFERRED", "cves": ordered, "sources": status,
            "counts": counts,
            "note": note}


def bundle(out_dir: str) -> dict:
    """Fill a directory with everything lookup() needs, for an air-gapped install (copy it and set
    TUNNELSCOPE_INTEL_DIR). Also stores the full ATT&CK and CAPEC catalogues."""
    prev = os.environ.get("TUNNELSCOPE_INTEL_DIR")
    os.environ["TUNNELSCOPE_INTEL_DIR"] = out_dir
    try:
        report = {}
        for impl in (*PRODUCTS, *EXTRA_PRODUCTS):
            r = lookup(impl)
            report[impl] = {s: v["status"] for s, v in r["sources"].items()} | {"cves": r["counts"]["total"]}
        for sid in ("mitre_attack", "mitre_capec"):
            _, st, _, why = _cached(sid, lambda s=sid: net.http_json(SOURCES[s]["api"], timeout=300))
            report[sid] = st if not why else f"{st}: {why}"
        manifest = {"created_at": time.time(), "sources": {k: {x: v[x] for x in ("name", "owner", "licence",
                    "licence_verified", "redistributable", "attribution")} for k, v in SOURCES.items()},
                    "report": report,
                    "warning": "Sources with redistributable=false may be used on the machine that fetched them; check "
                               "their terms before giving this bundle to anyone else."}
        _atomic_write_text(Path(out_dir, "MANIFEST.json"), json.dumps(manifest, indent=1))
        return manifest
    finally:
        if prev is None:
            os.environ.pop("TUNNELSCOPE_INTEL_DIR", None)
        else:
            os.environ["TUNNELSCOPE_INTEL_DIR"] = prev


# ------------------------------------------------------------------ DEC-045: on every analysis

AUTO_TIMEOUT_S = float(os.environ.get("TUNNELSCOPE_INTEL_TIMEOUT", "8"))
TOP_N = 10


def _finding_sv(findings: dict, attr: str):
    f = findings.get(attr)
    if isinstance(f, dict):
        return f.get("status"), f.get("value")
    if f is not None:
        return getattr(f.status, "value", f.status), f.value
    return None, None


def known_vulnerabilities(findings: dict, version: str | dict | None = None) -> dict:
    """The known-vulnerability block attached to every analysed tunnel (DEC-045), next to the rule verdicts; it
    never changes a verdict or the risk score. `findings` maps attribute -> {"status", "value"} (or Finding)."""
    status, value = _finding_sv(findings, "implementation")
    if status == "CONTRADICTORY":
        return {"status": "UNKNOWN", "products": [],
                "note": "passive fingerprinting and endpoint telemetry disagreed on which VPN software is running, "
                        "so no vulnerability lookup was pinned to one vendor"}
    if status not in ("OBSERVED", "INFERRED") or not isinstance(value, dict):
        return {"status": "UNKNOWN", "products": [],
                "note": "the VPN software was not identified from this capture, so no vulnerability lookup was made"}
    _, ver_finding = _finding_sv(findings, "implementation_version")
    ends: dict[str, list[str]] = {}
    for end, impl in value.items():
        if isinstance(impl, str) and product_meta(impl):
            ends.setdefault(impl, []).append(end)
    known_names = (*PRODUCTS, *EXTRA_PRODUCTS)
    products = []
    for impl, where in ends.items():
        ver = None
        if isinstance(version, dict):
            ver = version.get(impl) or next((version.get(e) for e in where if version.get(e)), None)
        elif isinstance(version, str) and version.strip():
            ver = version.strip()
        elif isinstance(ver_finding, dict):
            ver = ver_finding.get(impl) or next((ver_finding.get(e) for e in where if ver_finding.get(e)), None)
        elif isinstance(ver_finding, str) and ver_finding.strip():
            raw_v = ver_finding.strip()
            low_v = raw_v.lower()
            named_others = [p for p in known_names if p != impl and p.split()[0].lower() in low_v]
            if impl.split()[0].lower() in low_v or (len(ends) == 1 and not named_others):
                ver = raw_v
        r = lookup(impl, timeout=AUTO_TIMEOUT_S, version=ver)
        products.append({"implementation": impl, "version": ver, "ends": sorted(where), "counts": r.get("counts", {}),
                         "sources": {k: v["status"] for k, v in r.get("sources", {}).items()},
                         "top": [{k: e.get(k) for k in ("id", "cvss", "severity", "kev", "match", "ipsec_related", "version_status")}
                                 | {"description": (e.get("description") or "")[:200]} for e in r.get("cves", [])[:TOP_N]],
                         "note": r.get("note")})
    if not products:
        return {"status": "UNKNOWN", "products": [],
                "note": "the identified software has no product mapping for vulnerability lookups yet"}
    has_ver = any(p.get("version") for p in products)
    return {"status": "INFERRED", "products": products,
            "note": ("Known vulnerabilities filtered using endpoint version data where supplied (NVD, ENISA EUVD, CISA KEV); "
                     "unbounded entries still require manual verification." if has_ver else
                     "Known vulnerabilities in some version of the identified software (NVD, ENISA EUVD, CISA KEV). "
                     "The version is not visible in traffic, so none is confirmed on this tunnel; verdicts and the risk "
                     "score do not use them.")}
