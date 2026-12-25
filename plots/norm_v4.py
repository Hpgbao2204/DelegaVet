"""Convert dataset/aggregates/client_v4 (chart_data.json, e2_real.json, fig7g_pairs.json) to the schema of plot_eval.py.
Usage: python plots/norm_v4.py dataset/aggregates/client_v4 norm.json
"""
import json, os, sys

src, out = sys.argv[1], sys.argv[2]
d = json.load(open(os.path.join(src, "chart_data.json")))
e2 = json.load(open(os.path.join(src, "e2_real.json")))
pairs = json.load(open(os.path.join(src, "fig7g_pairs.json")))
cid = {"op": "10", "arb": "42161", "base": "8453", "eth": "1", "bsc": "56"}
for c, x in d["chains"].items():
    b = x["by_verdict_delegates_auths_accounts"]
    x["by_verdict"] = {k: [v["delegates"], v["authorizations"], v["accounts"]] for k, v in b.items()}
    ec = x["empty_code"]
    x["by_verdict"]["block_empty_code"] = [ec["delegates"], ec["authorizations"], ec["accounts"]]
    m = x["monthly"]
    x["monthly"] = {k: [r[k] for r in m] for k in m[0]}
    x["e2_buckets"] = e2["chains"][cid[c]]["by_bucket"]
    x["pairs_by_verdict"] = {k: v["pairs"] for k, v in pairs[cid[c]]["by_verdict"].items()}
json.dump(d, open(out, "w"))
