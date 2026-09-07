#!/usr/bin/env python
"""Temporal re-check: re-query every volatile source *today* against the pinned
snapshot and report what moved (Threats to Validity, "Temporal validity").

Nothing under data/raw/<snapshot>/ or data/interim/ is modified. Everything is
written to data/recheck/<today>/:

  kev_today.json, epss_today.json          CISA KEV catalog and FIRST EPSS scores today
  nvd_now/<system>.json                    NVD re-query with the pipeline's own matcher
  depvulns_now/<system>.json               OSV re-query for the *same* pinned SBOM components
  interim_now_dependencies.json,
  interim_now_shared_dependencies.json     dependency graph rebuilt from the re-query
  scorecard_api/<owner>__<repo>.json       public OpenSSF Scorecard API results (no token)
  summary.json                             then-vs-now numbers used in the paper

Usage:  .venv/bin/python scripts/temporal_recheck.py            (from the repo root)
"""
from __future__ import annotations

import csv
import datetime as dt
import json
import os
import statistics
import sys
import urllib.request
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.chdir(ROOT)

from src.common import config, provenance                      # noqa: E402
from src.common.http import nvd_client, osv_client, deps_dev_client  # noqa: E402
from src.common.repos import parse_repo                        # noqa: E402
from src.acquire import cve_nvd, deps_dev                      # noqa: E402
from src.transform import dependency_graph as dg               # noqa: E402

TODAY = dt.date.today().isoformat()
SNAP = config.snapshot_date()
OUT = ROOT / "data" / "recheck" / TODAY
OUT.mkdir(parents=True, exist_ok=True)
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss?cve="
SC_API = "https://api.securityscorecards.dev/projects/github.com/"
EPSS_HIGH = 0.5


def _get_json(url: str, timeout: int = 90):
    with urllib.request.urlopen(url, timeout=timeout) as fh:
        return json.load(fh)


def _write(name: str, obj) -> None:
    (OUT / name).parent.mkdir(parents=True, exist_ok=True)
    (OUT / name).write_text(json.dumps(obj, indent=1))


def _cve_aliases(vid: str, extra_cache: Path) -> set[str]:
    if vid.startswith("CVE-"):
        return {vid}
    for p in (extra_cache / f"{vid}.json", provenance.raw_path("osv_vulns", f"{vid}.json")):
        if p.exists():
            j = json.loads(p.read_text())
            out = {a for a in (j.get("aliases") or []) if str(a).startswith("CVE-")}
            if str(j.get("id", "")).startswith("CVE-"):
                out.add(j["id"])
            return out
    return set()


def main() -> int:
    systems = config.load_systems()
    summary: dict = {"snapshot_date": SNAP, "recheck_date": TODAY}

    # ---- 1. NVD --------------------------------------------------------------
    nvd = nvd_client()
    nvd_rows = {}
    for s in systems:
        then = provenance.load_or_none("nvd", f"{s.id}.json") or {}
        now = cve_nvd.collect_system(nvd, s)
        _write(f"nvd_now/{s.id}.json", now)
        nvd_rows[s.id] = {"then": then.get("n_total"), "now": now.get("n_total"),
                          "then_high": then.get("n_high"), "now_high": now.get("n_high")}
        print("nvd", s.id, nvd_rows[s.id], flush=True)
    summary["nvd"] = nvd_rows

    # ---- 2. OSV against the same pinned SBOM components ----------------------
    osv, dd = osv_client(), deps_dev_client()
    cache = OUT / "osv_vulns_now"
    cache.mkdir(exist_ok=True)
    orig_write, orig_load = deps_dev.provenance.write_json, deps_dev.provenance.load_or_none

    def _w(source, name, obj):          # keep the dated snapshot pristine
        p = cache / name if source == deps_dev.VULN_CACHE else OUT / source / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(obj))
        return str(p)

    def _l(source, name):
        if source == deps_dev.VULN_CACHE and (cache / name).exists():
            return json.loads((cache / name).read_text())
        return orig_load(source, name)

    deps_dev.provenance.write_json, deps_dev.provenance.load_or_none = _w, _l
    try:
        for s in systems:
            now = deps_dev.collect_system(osv, dd, s)
            _write(f"depvulns_now/{s.id}.json", now)
            print("osv", s.id, "vulnerable packages", now["n_vulnerable"], flush=True)
    finally:
        deps_dev.provenance.write_json, deps_dev.provenance.load_or_none = orig_write, orig_load

    # ---- 3. dependency graph rebuilt from the re-query (same exclusions) -----
    orig_dg_load, orig_dg_wi = dg.provenance.load_or_none, dg.provenance.write_interim_json

    def _dgl(source, name):
        if source == "depvulns":
            p = OUT / "depvulns_now" / name
            return json.loads(p.read_text()) if p.exists() else None
        return orig_dg_load(source, name)

    def _dgw(name, obj):
        _write(f"interim_now_{name}", obj)
        return str(OUT / f"interim_now_{name}")

    dg.provenance.load_or_none, dg.provenance.write_interim_json = _dgl, _dgw
    try:
        all_now, shared_now = dg.build()
    finally:
        dg.provenance.load_or_none, dg.provenance.write_interim_json = orig_dg_load, orig_dg_wi
    all_then = provenance.read_interim_json("dependencies.json")
    shared_then = provenance.read_interim_json("shared_dependencies.json")

    def _vuln(deps):  # the paper's rule: max_severity != none, unique purl
        seen: dict[str, set] = {}
        for d in deps:
            if d.get("max_severity", "none") != "none":
                seen.setdefault(d["system_id"], set()).add(d["purl"])
        return {k: len(v) for k, v in sorted(seen.items())}

    def _spof(shared):
        sv = [x for x in shared if x["is_vulnerable"]]
        rs = [x for x in sv if x["n_reachable"] >= 2]
        clusters: dict = {}
        for x in rs:
            clusters.setdefault(f"{x['ecosystem']}:{'+'.join(x['reachable_systems'])}", []).append(x["package"])
        return {"shared_vulnerable": len(sv), "reachable_spofs": len(rs),
                "clusters": {k: sorted(v) for k, v in clusters.items()}}

    summary["vulnerable_dependencies"] = {"then": _vuln(all_then), "now": _vuln(all_now)}
    summary["spofs"] = {"then": _spof(shared_then), "now": _spof(shared_now)}

    # ---- 4. KEV + EPSS today over the CVE universe ---------------------------
    kev_today = _get_json(KEV_URL)
    _write("kev_today.json", kev_today)
    kev_then = {v["cveID"] for v in provenance.read_json("kev", "known_exploited_vulnerabilities.json")["vulnerabilities"]}
    kev_now = {v["cveID"] for v in kev_today["vulnerabilities"]}
    epss_then = provenance.read_json("epss", "epss.json").get("scores", {})

    disclosed = {r["cve"] for r in csv.DictReader(open("data/processed/exploit_exposure.csv")) if r["scope"] == "disclosed"}
    spof_rows = [r for r in csv.DictReader(open("data/processed/exploit_exposure.csv")) if r["scope"] == "shared_spof"]
    dep_then = set().union(*(_cve_aliases(v, cache) for d in all_then for v in (d.get("vuln_ids") or [])))
    dep_now = set().union(*(_cve_aliases(v, cache) for d in all_now for v in (d.get("vuln_ids") or [])))
    universe = sorted(disclosed | {r["cve"] for r in spof_rows} | dep_then | dep_now)

    epss_now: dict[str, dict] = {}
    for i in range(0, len(universe), 100):
        for rec in _get_json(EPSS_URL + ",".join(universe[i:i + 100])).get("data", []):
            epss_now[rec["cve"]] = {"epss": float(rec["epss"]), "percentile": float(rec["percentile"])}
    _write("epss_today.json", epss_now)

    def _ge(cves, table):
        return sorted(c for c in cves if float((table.get(c) or {}).get("epss") or 0) >= EPSS_HIGH)

    pk_then = {r["package"] for r in spof_rows if float((epss_then.get(r["cve"]) or {}).get("epss") or 0) >= EPSS_HIGH}
    pk_now = {r["package"] for r in spof_rows if (epss_now.get(r["cve"]) or {}).get("epss", 0) >= EPSS_HIGH}
    deltas = [abs(epss_now[c]["epss"] - float((epss_then.get(c) or {}).get("epss") or 0))
              for c in universe if c in epss_now and c in epss_then]
    summary["kev"] = {"catalog_then": len(kev_then), "catalog_now": len(kev_now),
                      "core_scope_kev_then": sorted((disclosed | dep_then) & kev_then),
                      "core_scope_kev_now": sorted((disclosed | dep_now) & kev_now)}
    summary["epss"] = {"disclosed_ge_0.5_then": len(_ge(disclosed, epss_then)),
                       "disclosed_ge_0.5_now": len(_ge(disclosed, epss_now)),
                       "spof_packages_ge_0.5_then": sorted(pk_then), "spof_packages_ge_0.5_now": sorted(pk_now),
                       "median_abs_change": round(statistics.median(deltas), 4) if deltas else None,
                       "max_abs_change": round(max(deltas), 3) if deltas else None, "n_scored": len(deltas)}

    # ---- 5. Scorecard via the public API (no token; not every repo is indexed)
    then_cells: dict[str, list] = {}
    for r in csv.DictReader(open("data/processed/practice_scores.csv")):
        if r["assessable"] == "True" and r["score"] not in ("", None):
            then_cells.setdefault(r["system_id"], []).append((r["repo"], r["check_name"], float(r["score"])))
    api: dict[str, dict] = {}
    for s in systems:
        for repo_str in s.core_repos:
            repo = parse_repo(repo_str)
            if not repo.is_github:
                continue
            try:
                api[repo.host_full] = _get_json(SC_API + repo.full_name)
                _write(f"scorecard_api/{repo.slug}.json", api[repo.host_full])
            except Exception as exc:  # noqa: BLE001
                print("scorecard api unavailable for", repo.full_name, str(exc)[:80], flush=True)
    sc = {"repos_available": sorted(api), "comparable_cells": 0, "changed_cells": 0,
          "restricted_mean_then": {}, "restricted_mean_now": {}, "changes": []}
    for sid, cells in then_cells.items():
        tv, nv = [], []
        for rp, ck, v in cells:
            j = api.get(rp)
            if not j:
                continue
            scores = {c["name"]: c["score"] for c in j.get("checks", [])}
            if ck in scores and scores[ck] is not None and scores[ck] >= 0:
                tv.append(v); nv.append(float(scores[ck])); sc["comparable_cells"] += 1
                if scores[ck] != v:
                    sc["changed_cells"] += 1
                    sc["changes"].append({"system": sid, "repo": rp, "check": ck, "then": v, "now": scores[ck]})
        if tv:
            sc["restricted_mean_then"][sid] = round(statistics.mean(tv), 2)
            sc["restricted_mean_now"][sid] = round(statistics.mean(nv), 2)
    summary["scorecard"] = sc

    _write("summary.json", summary)
    print(json.dumps(summary, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
