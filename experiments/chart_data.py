"""Chart-ready aggregates of the unified run (runs/v4) for the paper: one JSON on stdout, without account or
delegate addresses. Verdicts in the aggregate count an ALLOW code whose trace replay (M5) found a missing
edge outside a reverting tail as UNDECIDED; the counts before that rule are kept next to them.

    python -m experiments.chart_data /datastore/$USER/delegavet runs/v4 > chart_data.json
"""
import csv, glob, json, math, os, re, statistics, sys, time
from collections import Counter, defaultdict

DV, ROOT = sys.argv[1], sys.argv[2]
R = f"{DV}/{ROOT}"
CH = {"op": 10, "arb": 42161, "base": 8453, "eth": 1, "bsc": 56}
ADDR = re.compile(r"0x[0-9a-fA-F]{40}")
missing = []


def load(p):
    try:
        return json.load(open(p))
    except Exception:
        return None


def pct(xs, q):
    if not xs:
        return None
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(q * (len(xs) - 1) + 0.5))]


def logbins(xs, n=20):
    xs = [x for x in xs if x is not None and x > 0]
    if not xs:
        return None
    lo, hi = math.log10(min(xs)), math.log10(max(xs))
    if hi - lo < 1e-9:
        hi = lo + 1
    step = (hi - lo) / n
    edges = [round(10 ** (lo + i * step), 4) for i in range(n + 1)]
    cnt = [0] * n
    for x in xs:
        i = min(n - 1, int((math.log10(x) - lo) / step))
        cnt[i] += 1
    return {"edges": edges, "counts": cnt}


def short(h):
    return h.replace("sha3_", "").replace("sha3:", "")[:10]


def duck():
    import duckdb
    con = duckdb.connect()
    con.execute("SET threads=4")
    con.execute("SET memory_limit='12GB'")
    return con


ZERO = "0x" + "0" * 40
out = {"generated": time.strftime("%Y-%m-%d"), "chains": {}}
perf_all = {"analysis_ms": [], "decomp_s": [], "bytes": []}
for key, c in CH.items():
    print("chain", key, flush=True, file=sys.stderr)
    d = f"{R}/chain_{c}"
    dv = d
    o = {}
    s = load(f"{dv}/rq4/summary.json") or {}
    bv = s.get("by_verdict", {})
    o["n_codes"] = sum(s.get("distinct_codes_by_verdict", {}).values()) or None
    o["verdict_codes"] = s.get("distinct_codes_by_verdict")
    o["verdict_units_with_empty_code"] = (s.get("with_empty_code") or {}).get("units_by_verdict")
    o["reject_pct_codes"] = s.get("reject_pct_codes")
    o["block_only_pct_codes"] = s.get("block_only_pct_codes")
    o["by_verdict_delegates_auths_accounts"] = bv
    o["revocations"] = bv.get("revocation")
    o["empty_code"] = {k: v for k, v in (s.get("empty_code") or {}).items() if k != "reason"}
    o["undecided_reasons"] = s.get("undecided_reasons")
    o["call_string_mode"] = s.get("call_strings")
    o["block_range"] = s.get("blocks")
    # per-code results
    recs = {}
    for line in open(f"{dv}/results.jsonl"):
        if line.strip():
            r = json.loads(line)
            recs[r["name"].replace("sha3_", "sha3:")] = r
    o["commits"] = sorted({r.get("commit") for r in recs.values()})
    o["verdict_codes_before_m5"] = dict(Counter(r.get("verdict_code", r["verdict"]) for r in recs.values()))
    o["allow_to_undecided_by_m5"] = sum(bool(r.get("m5_missing_edge")) for r in recs.values())
    root, chain_dir = d.rstrip("/").rsplit("/", 1)
    m5 = [json.loads(l) for f in glob.glob(f"{root}/m5_causes/{chain_dir.removeprefix('chain_')}.*.jsonl") for l in open(f) if l.strip()]
    lost = [[b for b in m.get("lost_blocks", []) if not b["cloned"]] for m in m5]
    o["m5"] = {"codes": len(m5), "errors": sum("error" in m for m in m5),
               "executed_edges": sum(m.get("executed_edges", 0) for m in m5),
               "missing": sum(m.get("missing", 0) for m in m5), "codes_with_missing": sum(m.get("missing", 0) > 0 for m in m5),
               "false_alarms_of_the_first_projection": dict(Counter(e["cause"] for m in m5 for e in m.get("edges", []) if e["cause"])),
               "executed_blocks_absent_from_graph": sum(map(len, lost)), "codes_with_absent_blocks": sum(map(bool, lost))}
    # BLOCK reasons (first reason kind) and audit classes
    br = Counter()
    for r in recs.values():
        if r.get("verdict") == "block":
            kinds = {re.sub(r" at .*", "", x).strip() for x in (r.get("reasons") or ["-"])}
            for k in kinds:
                br[ADDR.sub("<addr>", k)[:60]] += 1
    o["block_reason_kinds_codes"] = dict(br.most_common(15))
    aud = list(csv.DictReader(open(f"{d}/audit.csv"))) if os.path.exists(f"{d}/audit.csv") else []
    if aud:
        o["block_audit"] = {
            "classes": dict(Counter(a["class"] for a in aud)),
            "effect_kinds_codes": {
                "value_call": sum(int(a["value_calls"] or 0) > 0 for a in aud),
                "balance_drain": sum(int(a["balance_drain"] or 0) > 0 for a in aud),
                "token_op": sum(bool(a["token_ops"]) and a["token_ops"] != "-" for a in aud),
                "selfdestruct": sum(int(a["selfdestruct"] or 0) > 0 for a in aud),
                "delegatecall": sum(int(a["delegatecall"] or 0) > 0 for a in aud),
                "create": sum(int(a["create"] or 0) > 0 for a in aud),
                "origin_guard": sum(int(a["origin_guard"] or 0) > 0 for a in aud),
                "const_operator": sum(int(a["const_operator"] or 0) > 0 for a in aud),
            },
            "token_ops": dict(Counter(a["token_ops"] for a in aud).most_common(8)),
        }
    # labels
    rq3 = load(f"{d}/rq3/summary.json")
    if rq3:
        f = rq3["full"]
        o["labeled"] = {"malicious": f["malicious"], "benign": f["benign"]}
        # ablation transitions from verdicts.csv
        full, var = {}, defaultdict(dict)
        for row in csv.DictReader(open(f"{d}/rq3/verdicts.csv")):
            if row["variant"] == "full":
                full[row["code"]] = row["verdict"]
            else:
                var[row["variant"]][row["code"]] = row["verdict"]
        abl = {}
        for v, m in var.items():
            tr = Counter(f"{full[k]}->{x}" for k, x in m.items() if k in full and full[k] != x)
            abl[v] = {"changed": sum(tr.values()), "transitions": dict(tr), "counts": rq3[v]["codes"],
                      "malicious_allowed": rq3[v]["malicious_allowed"], "timed_out": rq3[v].get("timed_out", 0)}
        o["rq3_ablation"] = {"full_counts": f["codes"], "full_malicious_allowed": f["malicious_allowed"], "variants": abl}
    else:
        missing.append(f"{key}: rq3 summary")
    # monthly
    mon = defaultdict(Counter)
    mp = f"{dv}/rq4/monthly.csv"
    if os.path.exists(mp):
        for row in csv.DictReader(open(mp)):
            mon[row["month"]][row["verdict"]] += int(row["authorizations"])
        series = []
        for m in sorted(mon):
            cn = mon[m]
            tot = sum(v for k, v in cn.items() if k != "revocation")
            series.append({"month": m, "auths": tot, "revocations": cn.get("revocation", 0),
                           **{f"frac_{k}": round(cn.get(k, 0) / tot, 4) if tot else None
                              for k in ("block", "block_empty_code", "undecided", "allow", "missing")}})
        o["monthly"] = series
    # e2
    files = sorted(glob.glob(f"{d}/e2_real/e2_real.*.jsonl"))
    if files:
        st = defaultdict(Counter)
        first_eff, calls_all = [], []
        for fn in files:
            for line in open(fn):
                if not line.strip():
                    continue
                r = json.loads(line)
                k = r["verdict"]
                now = recs.get(r["name"].replace("sha3_", "sha3:")) or {}
                if k == "allow" and now.get("verdict") != "allow":  # tested as ALLOW, demoted afterwards
                    k = "undecided_by_m5" if now.get("m5_missing_edge") else "undecided_by_dead_end"
                st[k]["tested"] += 1
                st[k]["effect"] += bool(r["effects"])
                st[k]["value_moved"] += bool(r.get("value_moved"))
                st[k]["flagged_pc"] += bool(r.get("flagged_pc"))
                if r.get("mode"):
                    st[k]["mode_" + r["mode"]] += 1
                n = (r.get("calls") or 0) + (r.get("guided_calls") or 0)
                calls_all.append(n)
                if r["effects"]:
                    first_eff.append(n)
        bins = [1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000, 10000, 20000, 50000]
        h = Counter()
        for x in first_eff:
            for b in bins:
                if x <= b:
                    h[f"<={b}"] += 1
                    break
            else:
                h[">50000"] += 1
        o["e2_real"] = {"allow": dict(st["allow"]), "undecided_by_m5": dict(st["undecided_by_m5"]),
                        "undecided_by_dead_end": dict(st["undecided_by_dead_end"]),
                        "block": dict(st["block"]), "budget_allow_random": 20000,
                        "budget_block_random": 2000, "calls_per_code_median": pct(calls_all, 0.5),
                        "calls_to_first_effect_hist": dict(h), "calls_to_first_effect_median": pct(first_eff, 0.5)}
    else:
        o["e2_real"] = None
        missing.append(f"{key}: e2_real not run")
    tri = load(f"{d}/e2_triage/summary.json")
    if tri:
        rows = [json.loads(l) for l in open(f"{d}/e2_triage/triage.jsonl") if l.strip()]
        o["triage"] = {"unconfirmed": tri["unconfirmed"], "classes": tri["classes"], "by_bucket": tri["by_bucket"],
                       "stopped_before_guard_features": dict(Counter(f for r in rows if r["class"] == "stopped_before"
                                                                     for f in (r.get("features") or ["none"])))}
    # performance
    ams = [r["analysis_ms"] for r in recs.values() if r.get("analysis_ms") is not None]
    gh = {}
    for fn in glob.glob(f"{d}/shard_*/gigahorse.json"):
        try:
            for e in json.load(open(fn)):
                gh[e[0].removesuffix(".hex").replace("sha3_", "sha3:")] = e[3]
        except Exception:
            pass
    dec = [g.get("decomp_time", 0) + g.get("disassemble_time", 0) + g.get("inline_time", 0) for g in gh.values()]
    cli = [g.get("client_time") for g in gh.values() if g.get("client_time") is not None]
    size = {k: g.get("bytecode_size") for k, g in gh.items() if g.get("bytecode_size")}
    if not size:
        hexd = f"{DV}/data/chains/{c}/code/hex"
        for k in recs:
            p = f"{hexd}/{k.replace('sha3:', 'sha3_')}.hex"
            if os.path.exists(p):
                size[k] = (os.path.getsize(p) - 2) // 2
    tmo = sum(1 for r in recs.values() if any("CLIENT TIMEOUT" in x for x in (r.get("reasons") or [])))
    o["_extra"] = {"analysis_ge_30s": sum(1 for x in ams if x >= 30000), "safety_net": (s.get("call_strings") or {}).get("safety_net", 0),
        "call_strings_share": round(sum(v for k, v in (s.get("call_strings") or {}).items() if k.startswith("call_strings")) / max(1, len(recs)), 4),
        "decompile_errors": dict(Counter(str(e)[:30] for g in gh.values() for e in (g.get("errors") or []))) if False else None,
        "results_commits": dict(Counter(r.get("commit") for r in recs.values())), "rq3_mtime": os.path.getmtime(f"{d}/rq3/summary.json")}
    errs = Counter()
    for g, e in ((g, e) for g, e in gh.items()):
        pass
    nograph = sum(1 for r in recs.values() if any("no graph" in x for x in (r.get("reasons") or [])))
    sb = [1000, 2000, 4000, 8000, 12000, 16000, 24576, 49152, 10 ** 9]
    sz_hist, tvs = Counter(), defaultdict(list)
    for k, b in size.items():
        lab = next(f"<={x}" for x in sb if b <= x)
        sz_hist[lab] += 1
        if k in recs and recs[k].get("analysis_ms") is not None:
            tvs[lab].append(recs[k]["analysis_ms"])
    o["perf"] = {
        "analysis_ms": {"n": len(ams), "p50": pct(ams, .5), "p90": pct(ams, .9), "p99": pct(ams, .99),
                        "max": max(ams) if ams else None, "log_hist": logbins(ams)},
        "decompile_s": {"n": len(dec), "p50": pct(dec, .5), "p90": pct(dec, .9), "p99": pct(dec, .99),
                        "max": max(dec) if dec else None, "log_hist": logbins(dec)},
        "client_s": {"p50": pct(cli, .5), "p90": pct(cli, .9), "max": max(cli) if cli else None},
        "gigahorse_client_timeouts": tmo, "codes_no_graph": nograph,
        "bytecode_bytes": {"p50": pct(list(size.values()), .5), "max": max(size.values()) if size else None,
                           "hist": {k: sz_hist[k] for k in [f"<={x}" for x in sb] if sz_hist[k]}},
        "analysis_ms_median_by_size": {k: round(statistics.median(v), 2) for k, v in
                                       ((f"<={x}", tvs[f"<={x}"]) for x in sb) if v},
        "call_string_fallback_codes": sum(1 for r in recs.values() if not r.get("context_sensitive")),
        "call_string_fallback_reasons": dict(Counter(r.get("cs_fallback") for r in recs.values() if not r.get("context_sensitive"))),
    }
    perf_all["analysis_ms"] += ams
    perf_all["decomp_s"] += dec
    # top-10 code families by accounts, account-weighted totals (duckdb over auths.parquet)
    try:
        lab = {}
        lp = f"{DV}/data/labels/labels_by_code_{c}.csv"
        if os.path.exists(lp):
            rows = list(csv.DictReader(open(lp)))
            o["_label_columns"] = list(rows[0].keys()) if rows else []
            for r in rows:
                fam = r.get("family") or r.get("name") or r.get("source") or r.get("label")
                lab[r["code_hash"]] = (r.get("label"), ADDR.sub("<addr>", fam or "")[:40])
        print(" duckdb", key, flush=True, file=sys.stderr)
        con = duck()
        con.execute(f"CREATE TABLE dl AS SELECT lower(delegate) AS delegate, coalesce(nullif(code_hash,''),'nocode') AS code FROM read_csv_auto('{DV}/data/chains/{c}/code/delegates.csv', all_varchar=true)")
        pq = f"{DV}/data/chains/{c}/auths.parquet"
        n_acc, n_auth = con.execute(f"SELECT approx_count_distinct(account), count(*) FROM '{pq}' WHERE delegate <> '{ZERO}'").fetchone()
        o["n_accounts_delegated"], o["n_authorizations_nonrevocation"] = n_acc, n_auth
        o["n_accounts_delegated_note"] = "approx_count_distinct (HyperLogLog, ~2% error)"
        con.execute(f"""CREATE TABLE pd AS SELECT lower(delegate) d, approx_count_distinct(account) acc, count(*) n
                        FROM '{pq}' WHERE delegate <> '{ZERO}' GROUP BY 1""")
        top = con.execute("""SELECT dl.code, sum(pd.acc) acc, sum(pd.n) n FROM pd JOIN dl ON pd.d = dl.delegate
                             GROUP BY 1 ORDER BY 2 DESC LIMIT 10""").fetchall()
        k = 0
        tl = []
        for code, acc, n in top:
            v = "block_empty_code" if code == "nocode" else (recs.get(code) or {}).get("verdict", "missing")
            if code in lab and lab[code][1]:
                name = f"{lab[code][1]} ({lab[code][0]})"
            else:
                k += 1
                name = f"unlabeled#{k}"
            tl.append({"family": name, "code": short(code) if code != "nocode" else "nocode", "verdict": v, "accounts": acc, "authorizations": n})
        o["top10_codes_by_accounts"] = tl
        con.close()
    except Exception as exc:
        o["top10_codes_by_accounts"] = None
        missing.append(f"{key}: top10/account totals failed: {type(exc).__name__}: {str(exc)[:120]}")
    o["balance_weighted"] = None
    out["chains"][key] = o

v = {}
res = [json.loads(l) for l in open(f"{R}/vendors_28043f1/results.jsonl") if l.strip()]
e2p = f"{R}/vendors_28043f1/e2.jsonl"
e2v = {json.loads(l)["name"]: json.loads(l) for l in open(e2p) if l.strip()} if os.path.exists(e2p) else {}
out["vendors"] = {"commit": sorted({r.get("commit") for r in res}), "rows": [
    {"vendor": r["name"], "verdict": r["verdict"], "intersection": r.get("verdict_intersection"), "paths": r.get("verdict_paths"),
     "analysis_ms": r.get("analysis_ms"), "blocks": r.get("blocks"),
     "reasons": [ADDR.sub("<addr>", x) for x in (r.get("reasons") or [])[:4]],
     "e2_effect": (bool(e2v[r["name"]]["effects"]) if r["name"] in e2v else None)} for r in res]}
out["perf_all_chains"] = {"analysis_ms": {"n": len(perf_all["analysis_ms"]), "p50": pct(perf_all["analysis_ms"], .5),
                                          "p90": pct(perf_all["analysis_ms"], .9), "p99": pct(perf_all["analysis_ms"], .99),
                                          "max": max(perf_all["analysis_ms"]), "log_hist": logbins(perf_all["analysis_ms"])},
                          "decompile_s": {"p50": pct(perf_all["decomp_s"], .5), "p90": pct(perf_all["decomp_s"], .9),
                                          "p99": pct(perf_all["decomp_s"], .99), "max": max(perf_all["decomp_s"]) if perf_all["decomp_s"] else None}}
out["notes"] = ["one unified run: every code decompiled and analysed afresh by the commit in chains.*.commits",
                "verdict counts, accounts, monthly series and vendor tables use the verdicts after the M5 rule; "
                "verdict_codes_before_m5 holds the analysis verdicts",
                "audit, rq3_ablation, e2_real, m5 and perf come from the same run; the ablation compares analysis verdicts (before the M5 rule)",
                "E2 runs on a local chain (fresh anvil, Prague), not on a fork: constant addresses get the code that eth_getCode returned at latest"]
missing += ["balance-weighted verdicts (no balance snapshot exported)", "memory peak per code (not logged)",
            ]
out["missing"] = missing
s = ADDR.sub("<addr>", json.dumps(out, separators=(",", ":")))
print(s)
