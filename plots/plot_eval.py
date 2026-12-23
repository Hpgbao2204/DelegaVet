"""Figures 6 and 7 of the DelegaVet paper (fig_rq2.pdf, fig_rq4.pdf) from aggregate numbers only.
Usage: python plots/plot_eval.py plots/chart_data_norm.json outdir
chart_data_norm.json is dataset/aggregates/chart_data.json (v3.3) in the schema that this script
reads, with the analysis-time panels taken from dataset/aggregates/perf_v3.2.json as in the paper.
Needs matplotlib and numpy; uses the STIX Two Text font if it is installed, else DejaVu Serif.
"""
import json, sys, os, glob
import numpy as np
import matplotlib
matplotlib.use("pdf")
import matplotlib.pyplot as plt
import matplotlib.ticker
from matplotlib import font_manager

for f in glob.glob(os.path.expanduser("~/.fonts/stix*.ttf")):
    font_manager.fontManager.addfont(f)
plt.rcParams.update({
    "font.family": ["STIX Two Text", "DejaVu Serif"], "mathtext.fontset": "stix",
    "font.size": 6.5, "axes.titlesize": 6.8, "axes.labelsize": 6.5,
    "xtick.labelsize": 5.8, "ytick.labelsize": 5.8, "legend.fontsize": 6,
    "axes.linewidth": 0.5, "xtick.major.width": 0.5, "ytick.major.width": 0.5,
    "xtick.major.size": 2, "ytick.major.size": 2, "lines.linewidth": 0.9,
    "axes.spines.top": False, "axes.spines.right": False,
    "pdf.fonttype": 42, "hatch.linewidth": 0.4,
})
D = json.load(open(sys.argv[1]))
OUT = sys.argv[2]
os.makedirs(OUT, exist_ok=True)
CH = ["op", "arb", "base", "eth", "bsc"]
NAME = {"op": "Optimism", "arb": "Arbitrum", "base": "Base", "eth": "Ethereum", "bsc": "BNB Chain"}
SHORT = {"op": "OP", "arb": "ARB", "base": "Base", "eth": "ETH", "bsc": "BSC"}
CB, CU, CA, CR = "#6c8ebf", "#f2b25c", "#7cbf7c", "C3"
LB, LU, LA = "#2f5f9e", "#d98a1c", "#2e8b3a"
CL = "#9aa5b1"
C = D["chains"]


def letter(ax, i, title):
    ax.set_title(f"({chr(97 + i)}) {title}", loc="left", pad=3)


# ------------------------------------------------------------------ RQ4 figure
fig, axs = plt.subplots(3, 5, figsize=(7.16, 4.75))
plt.subplots_adjust(left=0.055, right=0.985, top=0.965, bottom=0.105, wspace=0.5, hspace=0.95)
k = 0
# row 1: monthly authorizations and verdict shares
for j, ch in enumerate(CH):
    ax = axs[0, j]
    m = C[ch]["monthly"]
    x = np.arange(len(m["month"]))
    fb, fu, fa = map(np.array, (m["frac_block"], m["frac_undecided"], m["frac_allow"]))
    ax2 = ax.twinx()
    ax2.bar(x, np.array(m["auths"]) / 1e6, 0.75, color="#dfe4ea", lw=0)
    ax.set_zorder(ax2.get_zorder() + 1); ax.patch.set_visible(False)
    ax.grid(axis="y", color="#eeeeee", lw=0.4)
    for f_, c_, mk_ in [(fb, LB, "o"), (fu, LU, "s"), (fa, LA, "^")]:
        ax.plot(x, f_, color=c_, marker=mk_, ms=1.8, lw=0.9)
    ax.set_ylim(0, 1.02)
    ax.set_xlim(-0.6, len(x) - 0.4)
    ticks = [i for i, s in enumerate(m["month"]) if s.endswith(("-01", "-07"))]
    ax.set_xticks(ticks)
    ax.set_xticklabels([m["month"][i][2:].replace("-", "/") for i in ticks])
    ax2.spines["top"].set_visible(False)
    ax2.tick_params(axis="y", labelsize=5.5, colors="#6b7785", length=2, width=0.5)
    ax2.spines["right"].set_color(CL)
    ax2.set_ylim(0, max(m["auths"]) / 1e6 * 1.15)
    if j == 0:
        ax.set_ylabel("share of authorizations")
    if j == 4:
        ax2.set_ylabel("authorizations (M)", color="#6b7785")
    letter(ax, k, NAME[ch]); k += 1
from matplotlib.patches import Patch
from matplotlib.lines import Line2D
fig.legend(handles=[Line2D([], [], color=LB, marker="o", ms=2.2, lw=0.9, label="BLOCK"),
                    Line2D([], [], color=LU, marker="s", ms=2.2, lw=0.9, label="UNDECIDED"),
                    Line2D([], [], color=LA, marker="^", ms=2.2, lw=0.9, label="ALLOW"),
                    Patch(facecolor="white", edgecolor=LB, hatch="/////", lw=0.4, label="BLOCK, empty code"),
                    Patch(color="#dfe4ea", label="authorizations per month (right axis)")],
           loc="upper center", ncol=5, frameon=False, bbox_to_anchor=(0.5, 1.0), handlelength=1.4, columnspacing=1.2)

xc = np.arange(len(CH))
# (f) codes by verdict
ax = axs[1, 0]
vb = np.array([C[c]["verdict_codes"]["block"] for c in CH], float)
vu = np.array([C[c]["verdict_codes"]["undecided"] for c in CH], float)
va = np.array([C[c]["verdict_codes"]["allow"] for c in CH], float)
n = vb + vu + va
ax.bar(xc, vb / n * 100, 0.66, color=CB, edgecolor="white", lw=0.5)
ax.bar(xc, vu / n * 100, 0.66, bottom=vb / n * 100, color=CU, edgecolor="white", lw=0.5)
ax.bar(xc, va / n * 100, 0.66, bottom=(vb + vu) / n * 100, color=CA, edgecolor="white", lw=0.5)
ax.grid(axis="y", color="#eeeeee", lw=0.4); ax.set_axisbelow(True)
for i in range(len(CH)):
    ax.text(xc[i], 101, f"{int(n[i]):,}", ha="center", va="bottom", fontsize=5)
ax.set_ylim(0, 112); ax.set_ylabel("% of delegate codes")
ax.set_xticks(xc); ax.set_xticklabels([SHORT[c] for c in CH])
letter(ax, k, "Verdict per code"); k += 1
# (g) accounts by verdict (incl. empty code as BLOCK)
ax = axs[1, 1]
acc = {v: np.array([C[c]["by_verdict"][v][2] for c in CH], float)
       for v in ["block", "block_empty_code", "undecided", "allow"]}
tot = sum(acc.values())
b0 = np.zeros(len(CH))
for v, col, h in [("block", CB, None), ("block_empty_code", CB, "/////"), ("undecided", CU, None), ("allow", CA, None)]:
    ax.bar(xc, acc[v] / tot * 100, 0.66, bottom=b0, color=col if h is None else "white",
           edgecolor=LB if h else "white", hatch=h, lw=0.5)
    b0 += acc[v] / tot * 100
for i in range(len(CH)):
    ax.text(xc[i], 101, f"{tot[i] / 1e6:.1f}M", ha="center", va="bottom", fontsize=4.3)
ax.set_ylim(0, 112); ax.set_ylabel("% of account-delegate pairs")
ax.grid(axis="y", color="#eeeeee", lw=0.4); ax.set_axisbelow(True)
ax.set_xticks(xc); ax.set_xticklabels([SHORT[c] for c in CH])
letter(ax, k, "Verdict per account pair"); k += 1
# (h) UNDECIDED reasons
ax = axs[1, 2]
reasons = [("cst_contract_caller", "contract caller"), ("sigw", "unbound digest"),
           ("module_validation", "module valid."), ("module", "module target"),
           ("top", r"$\top$ node"), ("other", "other")]
greys = ["C0", "C1", "C2", "C4", "C5", "C7"]
b0 = np.zeros(len(CH))
for (r, lab), g in zip(reasons, greys):
    vals = []
    for c in CH:
        u = C[c]["undecided_reasons"]
        if r == "other":
            vals.append(sum(v for kk, v in u.items() if kk not in {x for x, _ in reasons}))
        else:
            vals.append(u.get(r, 0))
    vals = np.array(vals, float) / vu * 100
    ax.bar(xc, vals, 0.7, bottom=b0, color=g, edgecolor="white", lw=0.3, label=lab)
    b0 += vals
ax.set_ylim(0, 100); ax.set_ylabel("% of UNDECIDED codes")
ax.set_xticks(xc); ax.set_xticklabels([SHORT[c] for c in CH])
ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.17), ncol=2, frameon=False, fontsize=4.8,
          handlelength=0.8, columnspacing=0.6, labelspacing=0.15)
letter(ax, k, "Reasons of UNDECIDED"); k += 1
# (i) effect kinds among BLOCK codes (codes can have several)
ax = axs[1, 3]
kinds = [("value_call", "value call"), ("token_op", "token op"), ("balance_drain", "balance drain"),
         ("const_operator", "const. operator"), ("origin_guard", "origin guard"),
         ("delegatecall", "DELEGATECALL"), ("create", "CREATE"), ("selfdestruct", "SELFDESTRUCT")]
mk = ["o", "s", "^", "D", "v"]
H = np.array([[C[c]["block_audit"]["effect_kinds_codes"].get(kk, 0) / C[c]["verdict_codes"]["block"] * 100
               for c in CH] for kk, _ in kinds])
im = ax.imshow(H, cmap="YlGnBu", vmin=0, vmax=100, aspect="auto")
for (r_, c_), v_ in np.ndenumerate(H):
    ax.text(c_, r_, f"{v_:.0f}", ha="center", va="center", fontsize=4.6, color="white" if v_ > 55 else "#222222")
ax.set_xticks(range(len(CH))); ax.set_xticklabels([SHORT[c] for c in CH], fontsize=5.0, rotation=45)
ax.set_yticks(range(len(kinds))); ax.set_yticklabels([l for _, l in kinds], fontsize=5.0)
ax.tick_params(length=0)
for sp in ax.spines.values():
    sp.set_visible(False)
letter(ax, k, "BLOCK effects (%)"); k += 1
# (j) behaviour classes of BLOCK codes
ax = axs[1, 4]
cls = [("drainer", "drainer"), ("guarded_partial", "partly guarded"), ("unguarded_bot", "unguarded bot"),
       ("const_operator", "const. operator"), ("origin_guarded", "origin-guarded")]
b0 = np.zeros(len(CH))
for (r, lab), g in zip(cls, greys):
    vals = np.array([C[c]["block_audit"]["classes"].get(r, 0) for c in CH], float) / vb * 100
    ax.bar(xc, vals, 0.7, bottom=b0, color=g, edgecolor="white", lw=0.3, label=lab)
    b0 += vals
ax.set_ylim(0, 100); ax.set_ylabel("% of BLOCK codes")
ax.set_xticks(xc); ax.set_xticklabels([SHORT[c] for c in CH], fontsize=5.3)
ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.17), ncol=2, frameon=False, fontsize=4.8,
          handlelength=0.8, columnspacing=0.6, labelspacing=0.15)
letter(ax, k, "BLOCK classes"); k += 1

# row 3: cost
# (k) analysis time histogram all chains
ax = axs[2, 0]
lh = D["perf_all_chains"]["analysis_ms"]["log_hist"]
e = np.array(lh["edges"]) / 1000.0
cnt = np.array(lh["counts"], float)
ax.bar(e[:-1], cnt, width=np.diff(e), align="edge", color="C0", edgecolor="white", lw=0.2)
ax.set_xscale("log"); ax.set_yscale("log")
p = D["perf_all_chains"]["analysis_ms"]
for q, ls in [("p50", "-"), ("p90", "--"), ("p99", ":")]:
    ax.axvline(p[q] / 1000, color="C3", ls=ls, lw=0.7)
    ax.text(p[q] / 1000 * 1.12, cnt.max() * 0.6, q, color="C3", fontsize=5, rotation=90, va="top")
ax.set_xlabel("analysis time per code (s)"); ax.set_ylabel("codes")
letter(ax, k, f"Analysis time (n={p['n']:,})"); k += 1
# (l) median analysis time by bytecode size
ax = axs[2, 1]
for j, c in enumerate(CH):
    mb = C[c]["perf"]["analysis_ms_median_by_size"]
    xs = [int(s[2:]) / 1000 for s in mb]
    ax.plot(xs, [v for v in mb.values()], marker=mk[j], ms=2.2, lw=0.7, color=f"C{j}", label=SHORT[c])
ax.set_xscale("log"); ax.set_yscale("log")
ax.yaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"{v:g}"))
ax.yaxis.set_minor_formatter(matplotlib.ticker.NullFormatter())
ax.set_yticks([30, 100, 300, 600])
ax.set_xlabel("code size bin, upper edge (KB)"); ax.set_ylabel("median time (ms)")
ax.legend(frameon=False, fontsize=4.8, handlelength=1.2, labelspacing=0.15)
letter(ax, k, "Time vs. code size"); k += 1
# (m) bytecode size distribution
ax = axs[2, 2]
for j, c in enumerate(CH):
    h = C[c]["perf"]["bytecode_bytes"]["hist"]
    xs = np.array([int(s[2:]) for s in h]) / 1000
    v = np.array(list(h.values()), float)
    ax.plot(xs, np.cumsum(v) / v.sum(), marker=mk[j], ms=2.2, lw=0.7, color=f"C{j}", label=SHORT[c])
ax.set_xscale("log"); ax.set_ylim(0, 1.02)
ax.set_xlabel("bytecode size (KB)"); ax.set_ylabel("CDF of codes")
letter(ax, k, "Delegate code size"); k += 1
# (n) percentiles per chain
ax = axs[2, 3]
w = 0.26
for i, (q, g) in enumerate([("p50", "C0"), ("p90", "C1"), ("p99", "C2")]):
    ax.bar(xc + (i - 1) * w, [C[c]["perf"]["analysis_ms"][q] / 1000 for c in CH], w, color=g,
           edgecolor="white", lw=0.3, label=q)
ax.set_yscale("log"); ax.set_ylabel("analysis time (s)")
ax.set_xticks(xc); ax.set_xticklabels([SHORT[c] for c in CH])
ax.legend(frameon=False, fontsize=4.8, ncol=3, loc="upper left", handlelength=0.8, columnspacing=0.6)
ax.set_ylim(0.01, 300)
letter(ax, k, "Time percentiles"); k += 1
# (o) graph mode per chain
ax = axs[2, 4]
modes = [("call_strings", "call strings"), ("call_strings+shared", "+ shared SCC"),
         ("no_private_calls", "no private calls"), ("safety_net", "safety-net fallback"), ("rest", "cap / no graph")]
b0 = np.zeros(len(CH))
for (r, lab), g in zip(modes, greys):
    vals = []
    for c in CH:
        cm = C[c]["call_string_mode"]
        vals.append(sum(v for kk, v in cm.items() if kk not in {x for x, _ in modes}) if r == "rest" else cm.get(r, 0))
    vals = np.array(vals, float) / np.array([C[c]["n_codes"] for c in CH]) * 100
    ax.bar(xc, vals, 0.7, bottom=b0, color=g, edgecolor="white", lw=0.3, label=lab)
    b0 += vals
ax.set_ylim(0, 100); ax.set_ylabel("% of codes")
ax.set_xticks(xc); ax.set_xticklabels([SHORT[c] for c in CH], fontsize=5.3)
ax.legend(loc="upper center", bbox_to_anchor=(0.4, -0.17), ncol=2, frameon=False, fontsize=4.8,
          handlelength=0.8, columnspacing=0.6, labelspacing=0.15)
letter(ax, k, "Recovered graph"); k += 1
def shift(a, dx=0.0, dy=0.0, dw=0.0):
    p = a.get_position(); a.set_position([p.x0 + dx, p.y0 + dy, p.width + dw, p.height])
for a in list(axs[0]) + list(axs[0][0].figure.axes[15:]):
    shift(a, dy=-0.035)
shift(axs[1, 3], dx=0.035, dw=-0.015)
fig.savefig(f"{OUT}/fig_rq4.pdf")
plt.close(fig)

# ------------------------------------------------------------------ RQ2 figure
E2 = [c for c in CH if C[c]["e2_real"]]
fig, axs2 = plt.subplots(2, 2, figsize=(3.5, 3.25))
plt.subplots_adjust(left=0.115, right=0.985, top=0.935, bottom=0.115, wspace=0.62, hspace=0.78)
axs = [axs2[0, 0], axs2[0, 1], axs2[1, 0], axs2[1, 1]]
x = np.arange(len(E2))
ax = axs[0]
g = np.array([C[c]["e2_real"]["block"]["mode_guided"] for c in E2], float)
r = np.array([C[c]["e2_real"]["block"]["mode_random"] for c in E2], float)
t = np.array([C[c]["e2_real"]["block"]["tested"] for c in E2], float)
vm = np.array([C[c]["e2_real"]["block"]["value_moved"] for c in E2], float)
ax.bar(x, g, 0.65, color="C0", lw=0, label="effect, guided")
ax.bar(x, r, 0.65, bottom=g, color="C1", lw=0, label="effect, random")
sd = np.array([C[c]["e2_real"]["block"].get("mode_seeded", 0) for c in E2], float)
ax.bar(x, sd, 0.65, bottom=g + r, color="C2", lw=0, label="effect, seeded")
r = r + sd
ax.bar(x, t - g - r, 0.65, bottom=g + r, color="#e8e8e8", edgecolor="#999999", lw=0.4, label="no effect")
ax.scatter(x, vm, marker="v", color="C3", s=9, zorder=3, label="value moved")
ax.set_xticks(x); ax.set_xticklabels([SHORT[c] for c in E2]); ax.set_ylabel("sampled BLOCK codes")
ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.13), ncol=2, frameon=False, fontsize=4.8,
          handlelength=0.9, columnspacing=0.6, labelspacing=0.1)
ax.set_ylim(0, 112)
letter(ax, 0, "Executed BLOCK codes")
ax = axs[1]
ta = np.array([C[c]["e2_real"]["allow"]["tested"] for c in E2], float)
ea = np.array([C[c]["e2_real"]["allow"]["effect"] for c in E2], float)
ax.bar(x, ta, 0.65, color=CA, edgecolor="white", lw=0.5, label="no unauthorized effect")
ax.bar(x, ea, 0.65, bottom=ta - ea, color="C3", lw=0, label="effect found")
for i in range(len(E2)):
    ax.text(x[i], ta[i] + 8, f"{int(ea[i])}/{int(ta[i])}", ha="center", fontsize=5)
ax.set_xticks(x); ax.set_xticklabels([SHORT[c] for c in E2]); ax.set_ylabel("ALLOW codes")
ax.set_ylim(0, ta.max() * 1.18)
letter(ax, 1, "Executed ALLOW codes")
ax = axs[2]
tr = C["op"]["triage"]
labels = ["calldata", "caller", "storage", "ext. state", "hash", "other", "not dispatched", "reverted"]
sb = tr["stopped_before_guard_features"]
vals = [sb["calldata"], sb["caller"], sb["storage"], sb["external_state"], sb["hash"], sb["other"],
        tr["classes"]["dispatcher_miss"], tr["classes"]["reached_effect_reverted"]]
cols = ["C0"] * 6 + ["C1", "C2"]
yy = np.arange(len(vals))
ax.barh(yy, vals, 0.7, color=cols, lw=0)
for i, v in enumerate(vals):
    ax.text(v + 0.6, yy[i], str(v), va="center", fontsize=5)
ax.set_yticks(yy); ax.set_yticklabels(labels, fontsize=5.0); ax.invert_yaxis()
ax.set_xlabel("unconfirmed BLOCK codes (OP)"); ax.set_xlim(0, 40)
letter(ax, 2, "Why no effect was reached")
ax.text(0.98, 0.42, "stopped before\na guard on", transform=ax.transAxes, ha="right", fontsize=5, color="#444")
ax = axs[3]
order = ["<=1", "<=2", "<=5", "<=10", "<=20", "<=50", "<=100", "<=200", "<=500", "<=1000", "<=2000", "<=5000", "<=10000", "<=20000"]
tot = np.zeros(len(order))
for c in E2:
    h = C[c]["e2_real"]["calls_to_first_effect_hist"]
    tot += np.array([h.get(o, 0) for o in order], float)
ax.bar(np.arange(len(order)), tot, 0.8, color="C0", lw=0)
ax.set_xticks(np.arange(len(order))[::2])
ax.set_xticklabels([(f"{int(o[2:]) // 1000}k" if int(o[2:]) >= 1000 else o[2:]) for o in order][::2], fontsize=5.2)
ax.set_xlabel(r"calls until first effect ($\leq$)"); ax.set_ylabel("confirmed codes")
letter(ax, 3, "Effort to confirm")
p_ = axs[2].get_position(); axs[2].set_position([p_.x0 + 0.06, p_.y0, p_.width - 0.06, p_.height])
fig.savefig(f"{OUT}/fig_rq2.pdf")
plt.close(fig)
print("ok")
