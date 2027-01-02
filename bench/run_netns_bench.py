#!/usr/bin/env python3
"""Standalone 5-netns Linux benchmark harness for staywire, raw UDP, and UDPspeeder."""
import argparse
import concurrent.futures
import json
import math
import os
import re
import secrets
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import threading
import time

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(SCRIPT_DIR)
PROBE_PY = os.path.join(SCRIPT_DIR, "bimodal_probe.py")
BULK_PY = os.path.join(SCRIPT_DIR, "bulk_sat.py")

BENCH_KEY = "staywire_bench_key_2026"
TUN_PORT = 4100
MIN_BULK_BYTES_R3 = 500_000
CLK_TCK = float(os.sysconf("SC_CLK_TCK")) if hasattr(os, "sysconf") else 100.0

DEV_REGIMES = [
    {
        "id": "R1_calm",
        "profile": "gaming",
        "base_owd_ms": 18.0,
        "bulk": False,
        "tbf_cmds": [],
        "netem_cmds": ["qdisc replace dev {vn} root netem delay 18ms loss gemodel 0.1% 100%"],
        "ret_cmds": ["qdisc replace dev {vs} root netem delay 18ms"],
    },
    {
        "id": "R2_wifi_burst",
        "profile": "gaming",
        "base_owd_ms": 20.0,
        "bulk": False,
        "tbf_cmds": [],
        "netem_cmds": ["qdisc replace dev {vn} root netem delay 20ms loss gemodel 1.9% 45%"],
        "ret_cmds": ["qdisc replace dev {vs} root netem delay 20ms"],
    },
    {
        "id": "R3_bimodal_bulk",
        "profile": "bimodal_heavy",
        "base_owd_ms": 20.0,
        "bulk": True,
        "tbf_cmds": ["qdisc replace dev {vc} root tbf rate 3.8mbit burst 3200b limit 24kb"],
        "netem_cmds": ["qdisc replace dev {vn} root netem delay 20ms loss gemodel 0.7% 45%"],
        "ret_cmds": ["qdisc replace dev {vs} root netem delay 20ms"],
    },
    {
        "id": "R4_storm",
        "profile": "gaming",
        "base_owd_ms": 20.0,
        "bulk": False,
        "tbf_cmds": [],
        "netem_cmds": ["qdisc replace dev {vn} root netem delay 20ms loss gemodel 3.9% 35%"],
        "ret_cmds": ["qdisc replace dev {vs} root netem delay 20ms"],
    },
    {
        "id": "R5_highrtt_jitter_reorder",
        "profile": "gaming",
        "base_owd_ms": 46.0,
        "bulk": False,
        "tbf_cmds": [],
        "netem_cmds": ["qdisc replace dev {vn} root netem delay 46ms 14ms reorder 2% 50% loss gemodel 1.0% 50%"],
        "ret_cmds": ["qdisc replace dev {vs} root netem delay 46ms 14ms"],
    },
]

HOLDOUT_REGIMES = [
    {
        "id": "R1_calm",
        "profile": "gaming_holdout",
        "base_owd_ms": 22.0,
        "bulk": False,
        "tbf_cmds": [],
        "netem_cmds": ["qdisc replace dev {vn} root netem delay 22ms loss gemodel 0.12% 100%"],
        "ret_cmds": ["qdisc replace dev {vs} root netem delay 22ms"],
    },
    {
        "id": "R2_wifi_burst",
        "profile": "gaming_holdout",
        "base_owd_ms": 24.0,
        "bulk": False,
        "tbf_cmds": [],
        "netem_cmds": ["qdisc replace dev {vn} root netem delay 24ms loss gemodel 1.7% 40%"],
        "ret_cmds": ["qdisc replace dev {vs} root netem delay 24ms"],
    },
    {
        "id": "R3_bimodal_bulk",
        "profile": "bimodal_heavy_holdout",
        "base_owd_ms": 22.0,
        "bulk": True,
        "tbf_cmds": ["qdisc replace dev {vc} root tbf rate 3.2mbit burst 3200b limit 20kb"],
        "netem_cmds": ["qdisc replace dev {vn} root netem delay 22ms loss gemodel 0.8% 50%"],
        "ret_cmds": ["qdisc replace dev {vs} root netem delay 22ms"],
    },
    {
        "id": "R4_storm",
        "profile": "gaming_holdout",
        "base_owd_ms": 24.0,
        "bulk": False,
        "tbf_cmds": [],
        "netem_cmds": ["qdisc replace dev {vn} root netem delay 24ms loss gemodel 3.5% 32%"],
        "ret_cmds": ["qdisc replace dev {vs} root netem delay 24ms"],
    },
    {
        "id": "R5_highrtt_jitter_reorder",
        "profile": "gaming_holdout",
        "base_owd_ms": 50.0,
        "bulk": False,
        "tbf_cmds": [],
        "netem_cmds": ["qdisc replace dev {vn} root netem delay 50ms 12ms reorder 3% 45% loss gemodel 1.1% 55%"],
        "ret_cmds": ["qdisc replace dev {vs} root netem delay 50ms 12ms"],
    },
]

_ACTIVE_LOCK = threading.Lock()
_ACTIVE_WORKERS = []
_STOP = threading.Event()


def _on_signal(_sig, _frame):
    _STOP.set()


def get_regimes(regime_set):
    return DEV_REGIMES if regime_set == "dev" else HOLDOUT_REGIMES


def make_all_contenders(ms_fec="1:1,2:1,4:2"):
    return [
        {"id": "staywire_adaptive", "kind": "staywire", "mode": "adaptive", "delay": 7},
        {"id": "raw_udp", "kind": "raw"},
        {"id": "staywire_2_1_d10", "kind": "staywire", "mode": "swfec_2_1", "delay": 10},
        {"id": "staywire_1_1_d10", "kind": "staywire", "mode": "swfec_1_1", "delay": 10},
        {"id": "speeder_m1_f4_2_i10", "kind": "speeder", "mode": 1, "fec": "4:2", "timeout": 8, "interval": 10, "mtu": 1380},
        {"id": "speeder_m0_f2_1_t1", "kind": "speeder", "mode": 0, "fec": "2:1", "timeout": 1, "interval": 0, "mtu": 1380},
        {"id": "speeder_m0_f2_1_t2", "kind": "speeder", "mode": 0, "fec": "2:1", "timeout": 2, "interval": 0, "mtu": 1380},
        {"id": "speeder_m0_f4_2_t1", "kind": "speeder", "mode": 0, "fec": "4:2", "timeout": 1, "interval": 0, "mtu": 1380},
        {"id": "speeder_m0_f4_2_t2", "kind": "speeder", "mode": 0, "fec": "4:2", "timeout": 2, "interval": 0, "mtu": 1380},
        {"id": "speeder_m0_f2_1_q1_t2", "kind": "speeder", "mode": 0, "fec": "2:1", "timeout": 2, "interval": 0, "queue_len": 1, "mtu": 1380},
        {"id": "speeder_m0_f4_2_q1_t2", "kind": "speeder", "mode": 0, "fec": "4:2", "timeout": 2, "interval": 0, "queue_len": 1, "mtu": 1380},
        {"id": "speeder_m0_ms_t2", "kind": "speeder", "mode": 0, "fec": ms_fec, "timeout": 2, "interval": 0, "mtu": 1380},
        {"id": "speeder_m1_ms_t2", "kind": "speeder", "mode": 1, "fec": ms_fec, "timeout": 2, "interval": 0, "mtu": 1380},
        {"id": "speeder_m0_f2_1_t2_i10", "kind": "speeder", "mode": 0, "fec": "2:1", "timeout": 2, "interval": 10, "mtu": 1380},
        {"id": "speeder_m0_f2_1_t2_i20", "kind": "speeder", "mode": 0, "fec": "2:1", "timeout": 2, "interval": 20, "mtu": 1380},
        {"id": "speeder_m1_f2_1_t2_i10", "kind": "speeder", "mode": 1, "fec": "2:1", "timeout": 2, "interval": 10, "mtu": 1380},
        {"id": "speeder_m1_f2_1_t2_i20", "kind": "speeder", "mode": 1, "fec": "2:1", "timeout": 2, "interval": 20, "mtu": 1380},
        {"id": "speeder_m0_ms_t2_i10", "kind": "speeder", "mode": 0, "fec": ms_fec, "timeout": 2, "interval": 10, "mtu": 1380},
        {"id": "speeder_m0_ms_t2_i20", "kind": "speeder", "mode": 0, "fec": ms_fec, "timeout": 2, "interval": 20, "mtu": 1380},
        {"id": "speeder_m1_ms_t2_i10", "kind": "speeder", "mode": 1, "fec": ms_fec, "timeout": 2, "interval": 10, "mtu": 1380},
        {"id": "speeder_m1_ms_t2_i20", "kind": "speeder", "mode": 1, "fec": ms_fec, "timeout": 2, "interval": 20, "mtu": 1380},
    ]


def sh(cmd, check=True, timeout=15):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=check, timeout=timeout)


def ns_sh(ns, args, check=True, timeout=15):
    return sh(["ip", "netns", "exec", ns] + args, check=check, timeout=timeout)


def ns_read_int(ns, path):
    return int(ns_sh(ns, ["cat", path]).stdout.strip())


def ns_read_mac(ns, dev):
    return ns_sh(ns, ["cat", f"/sys/class/net/{dev}/address"]).stdout.strip()


def ns_read_snmp_frags(ns):
    txt = ns_sh(ns, ["cat", "/proc/net/snmp"]).stdout
    lines = [ln.strip() for ln in txt.splitlines() if ln.startswith("Ip:")]
    if len(lines) < 2:
        return {}
    d = dict(zip(lines[0].split()[1:], [int(x) for x in lines[1].split()[1:]]))
    return {k: d.get(k, 0) for k in ("FragOKs", "FragFails", "FragCreates", "ReasmReqds", "ReasmFails")}


def read_proc_cpu_ticks(pid):
    try:
        with open(f"/proc/{pid}/stat", "r", encoding="utf-8") as f:
            txt = f.read()
        rp = txt.rfind(")")
        if rp < 0:
            return 0
        fields = txt[rp + 2:].split()
        return int(fields[11]) + int(fields[12])
    except (OSError, ValueError, IndexError):
        return 0


def parse_tc_filter_stats(txt):
    stats = {}
    cur_pref = None
    for line in txt.splitlines():
        mp = re.search(r"\bpref\s+(\d+)\b", line)
        if mp:
            cur_pref = int(mp.group(1))
            stats.setdefault(cur_pref, {"bytes": 0, "pkts": 0})
            continue
        ms = re.search(r"Sent\s+(\d+)\s+bytes\s+(\d+)\s+pkt", line)
        if ms and cur_pref is not None:
            stats[cur_pref]["bytes"] = int(ms.group(1))
            stats[cur_pref]["pkts"] = int(ms.group(2))
    return stats


def diff_filter(before, after, pref):
    a = after.get(pref, {"bytes": 0, "pkts": 0})
    b = before.get(pref, {"bytes": 0, "pkts": 0})
    return max(0, a["bytes"] - b["bytes"]), max(0, a["pkts"] - b["pkts"])


def filter_ip_bytes(l2_bytes, pkts):
    return max(0, l2_bytes - 14 * pkts)


def stop_proc(p, timeout=2.0):
    if p is None:
        return
    if p.poll() is None:
        try:
            os.killpg(p.pid, signal.SIGTERM)
        except OSError:
            try:
                p.terminate()
            except OSError:
                pass
        try:
            p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except OSError:
                try:
                    p.kill()
                except OSError:
                    pass
            try:
                p.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                pass
    lf = getattr(p, "_log_file", None)
    if lf is not None:
        try:
            lf.close()
        except OSError:
            pass


def percentile(vals, p):
    if not vals:
        return 0.0
    k = (len(vals) - 1) * (p / 100.0)
    f, c = math.floor(k), math.ceil(k)
    return float(vals[int(k)]) if f == c else float(vals[f] + (vals[c] - vals[f]) * (k - f))


def eff_quantile_opt(sorted_owds, sent_pkts, q):
    """Exact loss-adjusted effective latency quantile; unrecovered drops map to +inf (None)."""
    if sent_pkts <= 0:
        return None
    k = (sent_pkts - 1) * (q / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    n = len(sorted_owds)
    if f >= n or c >= n:
        return None
    val = sorted_owds[f] if f == c else (sorted_owds[f] + (sorted_owds[c] - sorted_owds[f]) * (k - f))
    return round(float(val), 3)


def med_opt_inf(vals):
    s = sorted(math.inf if v is None else float(v) for v in vals)
    if not s:
        return None
    mid = len(s) // 2
    res = s[mid] if (len(s) % 2 == 1) else ((s[mid - 1] + s[mid]) / 2.0)
    return None if math.isinf(res) else round(res, 3)


def max_burst(missing):
    cur = best = 0
    for m in missing:
        cur = cur + 1 if m else 0
        if cur > best:
            best = cur
    return best


def write_json(path, obj):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f)


def compute_j(trial, raw_p99_map):
    raw_p99 = float(raw_p99_map[trial["regime"]])
    excess_p99 = max(0.0, float(trial["delivered_p99_ms"]) - raw_p99)
    return (
        float(trial["true_wire_overhead_pct"])
        + 40.0 * float(trial["unrecovered_loss_pct"])
        + 5.0 * float(trial["max_unrecovered_burst"])
        + 0.5 * excess_p99
    )


def summarize(trials, regime_ids, seeds, raw_p99_map):
    by_rs = {(t["regime"], t["seed"]): t for t in trials}
    per_reg = {}
    for r in regime_ids:
        items = [by_rs[(r, s)] for s in seeds]
        entry = {
            "loss_pct": round(statistics.median(x["unrecovered_loss_pct"] for x in items), 4),
            "max_burst": round(float(statistics.median(x["max_unrecovered_burst"] for x in items)), 2),
            "ovh_pct": round(statistics.median(x["true_wire_overhead_pct"] for x in items), 2),
            "p50_ms": round(statistics.median(x["owd_p50_ms"] for x in items), 3),
            "p95_ms": round(statistics.median(x["owd_p95_ms"] for x in items), 3),
            "p99_ms": round(statistics.median(x["delivered_p99_ms"] for x in items), 3),
            "p999_ms": round(statistics.median(x["owd_p999_ms"] for x in items), 3),
            "max_ms": round(max(x["owd_max_ms"] for x in items), 3),
            "eff_p50_ms": med_opt_inf([x["eff_p50_ms"] for x in items]),
            "eff_p95_ms": med_opt_inf([x["eff_p95_ms"] for x in items]),
            "eff_p99_ms": med_opt_inf([x["eff_p99_ms"] for x in items]),
            "eff_p999_ms": med_opt_inf([x["eff_p999_ms"] for x in items]),
            "late_gt_50ms_pct": round(statistics.median(x["late_gt_50ms_pct"] for x in items), 4),
            "late_or_lost_gt_50ms_pct": round(statistics.median(x["late_or_lost_gt_50ms_pct"] for x in items), 4),
            "ooo_pkts": round(float(statistics.median(x["ooo_pkts"] for x in items)), 1),
            "rev_kbps_max": round(max(x["rev_kbps"] for x in items), 3),
            "cpu_pct_p95": round(percentile(sorted(x["cpu_pct"] for x in items), 95.0), 2),
            "corrupt_pkts": sum(int(x["corrupt_pkts"]) for x in items),
            "send_errors": sum(int(x["send_errors"]) for x in items),
            "ip_frags": sum(int(x["ip_frags"]) for x in items),
        }
        if raw_p99_map and r in raw_p99_map:
            entry["composite_j"] = round(sum(compute_j(x, raw_p99_map) for x in items) / len(items), 3)
        per_reg[r] = entry

    out = {
        "avg_ovh_pct": round(sum(per_reg[r]["ovh_pct"] for r in regime_ids) / len(regime_ids), 2),
        "avg_loss_pct": round(sum(per_reg[r]["loss_pct"] for r in regime_ids) / len(regime_ids), 4),
        "avg_late50_pct": round(sum(per_reg[r]["late_gt_50ms_pct"] for r in regime_ids) / len(regime_ids), 4),
        "avg_late_or_lost50_pct": round(sum(per_reg[r]["late_or_lost_gt_50ms_pct"] for r in regime_ids) / len(regime_ids), 4),
        "corrupt_pkts": sum(per_reg[r]["corrupt_pkts"] for r in regime_ids),
        "send_errors": sum(per_reg[r]["send_errors"] for r in regime_ids),
        "ip_frags": sum(per_reg[r]["ip_frags"] for r in regime_ids),
        "cpu_pct_p95_max": max(per_reg[r]["cpu_pct_p95"] for r in regime_ids),
        "rev_kbps_max": max(per_reg[r]["rev_kbps_max"] for r in regime_ids),
        "per_regime": per_reg,
    }
    if raw_p99_map and all(r in raw_p99_map for r in regime_ids):
        scores = [
            sum(compute_j(by_rs[(r, s)], raw_p99_map) for r in regime_ids) / len(regime_ids)
            for s in seeds
        ]
        out["composite_j"] = round(sum(scores) / len(scores), 4)
    return out


class NetnsWorker:
    def __init__(self, wid, cores, staywire_bin, speeder_bin="", run_tok=""):
        self.wid = wid
        self.cores = cores
        self.run_tok = re.sub(r"[^A-Za-z0-9]", "", str(run_tok))[:4] or secrets.token_hex(2)
        self.staywire_bin = staywire_bin
        self.speeder_bin = speeder_bin
        sfx = f"{wid}_{self.run_tok}"
        vsfx = f"{wid}{self.run_tok}"
        self.ns_g, self.ns_b = f"sw_g_{sfx}", f"sw_b_{sfx}"
        self.ns_r, self.ns_n, self.ns_s = f"sw_r_{sfx}", f"sw_n_{sfx}", f"sw_s_{sfx}"
        self.vg, self.vgr = f"vg{vsfx}", f"vgr{vsfx}"
        self.vb, self.vbr = f"vb{vsfx}", f"vbr{vsfx}"
        self.vc, self.vni = f"vc{vsfx}", f"vni{vsfx}"
        self.vn, self.vs = f"vn{vsfx}", f"vs{vsfx}"
        s1, s2, s3, s4 = 10 * wid + 1, 10 * wid + 2, 10 * wid + 3, 10 * wid + 4
        self.ip_g, self.ip_gr = f"10.99.{s1}.2", f"10.99.{s1}.1"
        self.ip_b, self.ip_br = f"10.99.{s2}.2", f"10.99.{s2}.1"
        self.ip_c, self.ip_ni = f"10.99.{s3}.1", f"10.99.{s3}.2"
        self.ip_no, self.ip_s = f"10.99.{s4}.1", f"10.99.{s4}.2"
        self.macs = {}

    def teardown(self):
        for ns in (self.ns_g, self.ns_b, self.ns_r, self.ns_n, self.ns_s):
            sh(["ip", "netns", "del", ns], check=False)
        for dev in (self.vg, self.vgr, self.vb, self.vbr, self.vc, self.vni, self.vn, self.vs):
            sh(["ip", "link", "del", dev], check=False)

    def setup(self):
        self.teardown()
        for ns in (self.ns_g, self.ns_b, self.ns_r, self.ns_n, self.ns_s):
            sh(["ip", "netns", "add", ns])
            ns_sh(ns, ["ip", "link", "set", "lo", "up"])
            ns_sh(ns, ["sysctl", "-q", "-w", "net.ipv6.conf.all.disable_ipv6=1", "net.ipv6.conf.default.disable_ipv6=1"])
        sh(["ip", "link", "add", self.vg, "type", "veth", "peer", "name", self.vgr])
        sh(["ip", "link", "add", self.vb, "type", "veth", "peer", "name", self.vbr])
        sh(["ip", "link", "add", self.vc, "type", "veth", "peer", "name", self.vni])
        sh(["ip", "link", "add", self.vn, "type", "veth", "peer", "name", self.vs])
        for dev, ns, ip in [
            (self.vg, self.ns_g, self.ip_g), (self.vgr, self.ns_r, self.ip_gr),
            (self.vb, self.ns_b, self.ip_b), (self.vbr, self.ns_r, self.ip_br),
            (self.vc, self.ns_r, self.ip_c), (self.vni, self.ns_n, self.ip_ni),
            (self.vn, self.ns_n, self.ip_no), (self.vs, self.ns_s, self.ip_s),
        ]:
            sh(["ip", "link", "set", dev, "netns", ns])
            ns_sh(ns, ["ip", "link", "set", dev, "mtu", "1500"])
            ns_sh(ns, ["ip", "addr", "add", f"{ip}/24", "dev", dev])
            ns_sh(ns, ["ethtool", "-K", dev, "tso", "off", "gso", "off", "gro", "off"])
            ns_sh(ns, ["ip", "link", "set", dev, "up"])
        ns_sh(self.ns_r, ["sysctl", "-q", "-w", "net.ipv4.ip_forward=1"])
        ns_sh(self.ns_n, ["sysctl", "-q", "-w", "net.ipv4.ip_forward=1"])
        ns_sh(self.ns_g, ["ip", "route", "add", "default", "via", self.ip_gr])
        ns_sh(self.ns_b, ["ip", "route", "add", "default", "via", self.ip_br])
        ns_sh(self.ns_r, ["ip", "route", "add", "default", "via", self.ip_ni])
        ns_sh(self.ns_n, ["ip", "route", "add", f"10.99.{10 * self.wid + 1}.0/24", "via", self.ip_c])
        ns_sh(self.ns_n, ["ip", "route", "add", f"10.99.{10 * self.wid + 2}.0/24", "via", self.ip_c])
        ns_sh(self.ns_s, ["ip", "route", "add", "default", "via", self.ip_no])
        for ns1, d1, ip2, ns2, d2, ip1 in [
            (self.ns_g, self.vg, self.ip_gr, self.ns_r, self.vgr, self.ip_g),
            (self.ns_b, self.vb, self.ip_br, self.ns_r, self.vbr, self.ip_b),
            (self.ns_r, self.vc, self.ip_ni, self.ns_n, self.vni, self.ip_c),
            (self.ns_n, self.vn, self.ip_s, self.ns_s, self.vs, self.ip_no),
        ]:
            m1, m2 = ns_read_mac(ns1, d1), ns_read_mac(ns2, d2)
            self.macs[d1] = m1
            self.macs[d2] = m2
            ns_sh(ns1, ["ip", "neigh", "replace", ip2, "lladdr", m2, "dev", d1, "nud", "permanent"])
            ns_sh(ns2, ["ip", "neigh", "replace", ip1, "lladdr", m1, "dev", d2, "nud", "permanent"])

        ns_sh(self.ns_g, ["tc", "qdisc", "add", "dev", self.vg, "clsact"])
        ns_sh(self.ns_g, ["tc", "filter", "add", "dev", self.vg, "egress", "pref", "10", "protocol", "ip",
                          "flower", "ip_proto", "udp", "dst_ip", f"{self.ip_s}/32", "dst_port", str(TUN_PORT),
                          "action", "ok"])
        ns_sh(self.ns_g, ["tc", "filter", "add", "dev", self.vg, "egress", "pref", "20", "protocol", "all",
                          "matchall", "action", "ok"])
        ns_sh(self.ns_g, ["tc", "filter", "add", "dev", self.vg, "ingress", "pref", "10", "protocol", "ip",
                          "flower", "ip_proto", "udp", "src_ip", f"{self.ip_s}/32", "src_port", str(TUN_PORT),
                          "action", "ok"])
        ns_sh(self.ns_g, ["tc", "filter", "add", "dev", self.vg, "ingress", "pref", "20", "protocol", "all",
                          "matchall", "action", "ok"])

        ns_sh(self.ns_s, ["tc", "qdisc", "add", "dev", self.vs, "clsact"])
        ns_sh(self.ns_s, ["tc", "filter", "add", "dev", self.vs, "egress", "pref", "10", "protocol", "ip",
                          "flower", "ip_proto", "udp", "src_port", str(TUN_PORT), "dst_ip", f"{self.ip_g}/32",
                          "action", "ok"])
        ns_sh(self.ns_s, ["tc", "filter", "add", "dev", self.vs, "egress", "pref", "20", "protocol", "ip",
                          "flower", "dst_ip", f"{self.ip_g}/32", "action", "ok"])

    def read_flow_counters(self):
        return {
            "vg_eg": parse_tc_filter_stats(ns_sh(self.ns_g, ["tc", "-s", "filter", "show", "dev", self.vg, "egress"]).stdout),
            "vg_in": parse_tc_filter_stats(ns_sh(self.ns_g, ["tc", "-s", "filter", "show", "dev", self.vg, "ingress"]).stdout),
            "vs_eg": parse_tc_filter_stats(ns_sh(self.ns_s, ["tc", "-s", "filter", "show", "dev", self.vs, "egress"]).stdout),
        }

    def apply_regime(self, reg):
        ns_sh(self.ns_r, ["tc", "qdisc", "del", "dev", self.vc, "root"], check=False)
        ns_sh(self.ns_n, ["tc", "qdisc", "del", "dev", self.vn, "root"], check=False)
        ns_sh(self.ns_s, ["tc", "qdisc", "del", "dev", self.vs, "root"], check=False)
        for cmd in reg.get("tbf_cmds", []):
            ns_sh(self.ns_r, ["tc"] + cmd.format(vc=self.vc).split())
        for cmd in reg.get("netem_cmds", []):
            ns_sh(self.ns_n, ["tc"] + cmd.format(vn=self.vn).split())
        for cmd in reg["ret_cmds"]:
            ns_sh(self.ns_s, ["tc"] + cmd.format(vs=self.vs).split())

    def spawn_in(self, ns, args, log_path=None):
        full = ["ip", "netns", "exec", ns, "taskset", "-c", self.cores] + args
        if log_path:
            lf = open(log_path, "w", encoding="utf-8")
            p = subprocess.Popen(full, stdout=lf, stderr=subprocess.STDOUT, start_new_session=True)
            p._log_file = lf
            return p
        return subprocess.Popen(full, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)

    def wait_udp_listen(self, ns, port, proc, timeout=5.0):
        suffix = f":{int(port):04X}"
        deadline = time.monotonic() + float(timeout)
        while time.monotonic() < deadline:
            if _STOP.is_set():
                raise RuntimeError("Interrupted while waiting for UDP bind")
            if proc.poll() is not None:
                raise RuntimeError(f"Process exited before binding {ns}:{port}: rc={proc.returncode}")
            txt = ns_sh(ns, ["cat", "/proc/net/udp"], check=False).stdout
            for line in txt.splitlines()[1:]:
                parts = line.split()
                if len(parts) >= 2 and parts[1].endswith(suffix):
                    return
            time.sleep(0.02)
        raise RuntimeError(f"Timed out waiting for {ns} UDP port {port}")

    def build_tunnel_cmds(self, c, psk_hex):
        kind = c["kind"]
        if kind == "raw":
            return None, None, f"{self.ip_s}:5000"
        if kind == "speeder":
            base = [
                self.speeder_bin, "-f", c["fec"], "--timeout", str(c["timeout"]),
                "--mode", str(c["mode"]), "--mtu", str(c["mtu"]),
                "-k", BENCH_KEY, "--log-level", "2", "--disable-color",
            ]
            if c.get("interval", 0) > 0:
                base += ["-i", str(c["interval"])]
            if c.get("queue_len", 0) > 0:
                base += ["-q", str(c["queue_len"])]
            srv = [base[0], "-s", "-l", f"{self.ip_s}:{TUN_PORT}", "-r", "127.0.0.1:5000"] + base[1:]
            cli = [base[0], "-c", "-l", "127.0.0.1:4000", "-r", f"{self.ip_s}:{TUN_PORT}"] + base[1:]
            return srv, cli, "127.0.0.1:4000"
        common = [
            self.staywire_bin, "--mode", c["mode"], "--window", "8", "--expiry-ms", "80",
            "--repair-delay-ms", str(c["delay"]), "--beacon-hz", "10", "--psk-hex", psk_hex,
        ]
        srv = [common[0], "--role", "server", "--listen", f"{self.ip_s}:{TUN_PORT}", "--upstream", "127.0.0.1:5000"] + common[1:]
        cli = [common[0], "--role", "client", "--listen", "127.0.0.1:4000", "--peer", f"{self.ip_s}:{TUN_PORT}"] + common[1:]
        return srv, cli, "127.0.0.1:4000"

    def run_trial(self, c, reg, seed, duration, drain_s, priv_dir, log_dir):
        if _STOP.is_set():
            raise RuntimeError("Interrupted")
        tag = f"bench__{reg['id']}__{c['id']}__s{seed}"
        recv_json = os.path.join(priv_dir, f"raw_{tag}_recv.json")
        send_json = os.path.join(priv_dir, f"raw_{tag}_send.json")
        bulk_json = os.path.join(priv_dir, f"raw_{tag}_bulk.json")
        recv_cfg = os.path.join(priv_dir, f"cfg_{tag}_recv.json")
        send_cfg = os.path.join(priv_dir, f"cfg_{tag}_send.json")
        srv_log = os.path.join(log_dir, f"{tag}_srv.log")
        cli_log = os.path.join(log_dir, f"{tag}_cli.log")
        psk_hex = secrets.token_hex(32)
        cli_stats_port = 14101
        srv_stats_port = 14102

        self.apply_regime(reg)
        srv_cmd, cli_cmd, target = self.build_tunnel_cmds(c, psk_hex)
        if c["kind"] == "staywire":
            srv_cmd = srv_cmd + ["--stats-bind", f"127.0.0.1:{srv_stats_port}"]
            cli_cmd = cli_cmd + ["--stats-bind", f"127.0.0.1:{cli_stats_port}"]
        write_json(recv_cfg, {"role": "recv", "bind": "0.0.0.0:5000", "out": recv_json})
        write_json(send_cfg, {"role": "send", "target": target, "profile": reg["profile"],
                              "duration": duration, "seed": seed, "out": send_json})

        recv_p = send_p = tun_s = tun_c = bulk_s = bulk_c = None
        sw_cli_stats = {}
        sw_srv_stats = {}
        flow_life0 = self.read_flow_counters()
        life_t0 = time.monotonic()
        try:
            recv_p = self.spawn_in(self.ns_s, ["python3", PROBE_PY, "--config", recv_cfg])
            if reg["bulk"]:
                bulk_s = self.spawn_in(self.ns_s, ["python3", BULK_PY, "--role", "server", "--bind", "0.0.0.0:5201"])
            time.sleep(0.15)
            if srv_cmd:
                tun_s = self.spawn_in(self.ns_s, srv_cmd, log_path=srv_log)
                self.wait_udp_listen(self.ns_s, TUN_PORT, tun_s)
                tun_c = self.spawn_in(self.ns_g, cli_cmd, log_path=cli_log)
                self.wait_udp_listen(self.ns_g, 4000, tun_c)
                time.sleep(0.15)
                if tun_s.poll() is not None:
                    raise RuntimeError(f"Server exited early {tag}: rc={tun_s.returncode}")
                if tun_c.poll() is not None:
                    raise RuntimeError(f"Client exited early {tag}: rc={tun_c.returncode}")
            if reg["bulk"]:
                bulk_c = self.spawn_in(
                    self.ns_b,
                    ["python3", BULK_PY, "--role", "client", "--target", f"{self.ip_s}:5201",
                     "--streams", "2", "--duration", f"{duration + drain_s + 2.5:.2f}", "--out", bulk_json],
                )
                time.sleep(1.0)

            tx_b0 = ns_read_int(self.ns_g, f"/sys/class/net/{self.vg}/statistics/tx_bytes")
            tx_p0 = ns_read_int(self.ns_g, f"/sys/class/net/{self.vg}/statistics/tx_packets")
            flow0 = self.read_flow_counters()
            frags0 = {ns: ns_read_snmp_frags(ns) for ns in (self.ns_g, self.ns_r, self.ns_n, self.ns_s)}
            cpu_s0 = read_proc_cpu_ticks(tun_s.pid) if tun_s else 0
            cpu_c0 = read_proc_cpu_ticks(tun_c.pid) if tun_c else 0
            wall0 = time.monotonic()

            send_p = self.spawn_in(self.ns_g, ["python3", PROBE_PY, "--config", send_cfg])
            deadline = time.monotonic() + duration + 25.0
            while send_p.poll() is None:
                if _STOP.is_set():
                    stop_proc(send_p, timeout=1.5)
                    raise RuntimeError("Interrupted")
                if time.monotonic() >= deadline:
                    stop_proc(send_p, timeout=1.5)
                    raise RuntimeError(f"Sender timed out {tag}")
                time.sleep(0.15)
            if send_p.returncode != 0:
                raise RuntimeError(f"Sender failed {tag}: rc={send_p.returncode}")
            send_p = None
            time.sleep(drain_s)

            if c["kind"] == "staywire":
                qcode = (
                    "import socket,sys;"
                    "s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);"
                    "s.settimeout(0.4);"
                    "s.sendto(b'STATS',('127.0.0.1',int(sys.argv[1])));"
                    "print(s.recvfrom(4096)[0].decode('utf-8'))"
                )
                for ns, sp, dst_k in ((self.ns_g, cli_stats_port, "cli"), (self.ns_s, srv_stats_port, "srv")):
                    r_st = ns_sh(ns, ["python3", "-c", qcode, str(sp)], check=False)
                    if r_st.returncode == 0 and r_st.stdout.strip():
                        try:
                            if dst_k == "cli":
                                sw_cli_stats = json.loads(r_st.stdout.strip())
                            else:
                                sw_srv_stats = json.loads(r_st.stdout.strip())
                        except ValueError:
                            pass

            wall1 = time.monotonic()
            cpu_s1 = read_proc_cpu_ticks(tun_s.pid) if tun_s else 0
            cpu_c1 = read_proc_cpu_ticks(tun_c.pid) if tun_c else 0
            frags1 = {ns: ns_read_snmp_frags(ns) for ns in (self.ns_g, self.ns_r, self.ns_n, self.ns_s)}
            flow1 = self.read_flow_counters()
            tx_b1 = ns_read_int(self.ns_g, f"/sys/class/net/{self.vg}/statistics/tx_bytes")
            tx_p1 = ns_read_int(self.ns_g, f"/sys/class/net/{self.vg}/statistics/tx_packets")

            stop_proc(recv_p, timeout=3.0); recv_p = None
            stop_proc(bulk_c, timeout=5.0); bulk_c = None
            stop_proc(bulk_s, timeout=2.0); bulk_s = None
            with open(recv_json, encoding="utf-8") as f:
                rd = json.load(f)
        finally:
            for p in (send_p, bulk_c, bulk_s, recv_p, tun_c, tun_s):
                stop_proc(p, timeout=2.0)

        with open(send_json, encoding="utf-8") as f:
            sd = json.load(f)
        bulk_bytes = 0
        if reg["bulk"] and os.path.exists(bulk_json):
            with open(bulk_json, encoding="utf-8") as f:
                bulk_bytes = int(json.load(f).get("bytes_sent", 0))
            if bulk_bytes < MIN_BULK_BYTES_R3:
                print(f"[warn] low bulk bytes in {tag}: {bulk_bytes}", file=sys.stderr, flush=True)
        for p in (send_json, recv_json, bulk_json, recv_cfg, send_cfg):
            if os.path.exists(p):
                os.unlink(p)

        meta_by_seq = {m[0]: (m[1], m[2], m[3], m[4]) for m in sd["meta"]}
        sent_pkts = sd["sent_pkts"]
        raw_pb = sd["raw_payload_bytes"]
        corrupt_pkts = int(rd["corrupt_pkts"])
        rec_map = {}
        for r in rd["records"]:
            seq, rx_ns, plen, pcls, dhex = r
            m = meta_by_seq.get(seq)
            if m is None or plen != m[1] or pcls != m[2] or dhex != m[3] or rx_ns < m[0]:
                corrupt_pkts += 1
                continue
            rec_map[seq] = ((rx_ns - m[0]) / 1e6, m[2], m[1])

        recv_pkts = len(rec_map)
        lost_pkts = max(0, sent_pkts - recv_pkts)
        owds = sorted(v[0] for v in rec_map.values())
        base_owd = float(reg["base_owd_ms"])
        late_cnt = sum(1 for x in owds if x > base_owd + 50.0)

        d_txb, d_txp = max(0, tx_b1 - tx_b0), max(0, tx_p1 - tx_p0)
        eg_ip = max(0, d_txb - 14 * d_txp)
        vg_rev_b, vg_rev_p = diff_filter(flow0["vg_in"], flow1["vg_in"], 10)
        oth_vgin_b, oth_vgin_p = diff_filter(flow0["vg_in"], flow1["vg_in"], 20)
        vs_rev_b, vs_rev_p = diff_filter(flow0["vs_eg"], flow1["vs_eg"], 10)
        oth_vseg_b, oth_vseg_p = diff_filter(flow0["vs_eg"], flow1["vs_eg"], 20)
        vg_rev_lb, vg_rev_lp = diff_filter(flow_life0["vg_in"], flow1["vg_in"], 10)
        vs_rev_lb, vs_rev_lp = diff_filter(flow_life0["vs_eg"], flow1["vs_eg"], 10)
        wall_s = max(0.001, wall1 - wall0)
        life_s = max(0.001, wall1 - life_t0)
        win_rev_ip = max(
            filter_ip_bytes(vg_rev_b, vg_rev_p) + filter_ip_bytes(oth_vgin_b, oth_vgin_p),
            filter_ip_bytes(vs_rev_b, vs_rev_p) + filter_ip_bytes(oth_vseg_b, oth_vseg_p),
        )
        life_rev_ip = max(filter_ip_bytes(vg_rev_lb, vg_rev_lp), filter_ip_bytes(vs_rev_lb, vs_rev_lp))
        rev_kbps = max(win_rev_ip * 8.0 / (wall_s * 1000.0), life_rev_ip * 8.0 / (life_s * 1000.0))

        cpu_ticks = max(0, (cpu_s1 - cpu_s0) + (cpu_c1 - cpu_c0))
        cpu_pct = ((cpu_ticks / CLK_TCK) / wall_s) * 100.0 if srv_cmd else 0.0
        tot_fr = sum(
            frags1[ns].get(k, 0) - frags0[ns].get(k, 0)
            for ns in (self.ns_g, self.ns_r, self.ns_n, self.ns_s)
            for k in ("FragOKs", "FragFails", "FragCreates", "ReasmReqds", "ReasmFails")
        )

        return {
            "regime": reg["id"],
            "contender": c["id"],
            "seed": seed,
            "sent_pkts": sent_pkts,
            "recv_pkts": recv_pkts,
            "lost_pkts": lost_pkts,
            "unrecovered_loss_pct": round(lost_pkts / sent_pkts * 100.0, 4) if sent_pkts else 0.0,
            "max_unrecovered_burst": max_burst([s not in rec_map for s in range(sent_pkts)]),
            "true_wire_overhead_pct": round(((eg_ip / raw_pb) - 1.0) * 100.0, 2) if raw_pb else 0.0,
            "owd_p50_ms": round(percentile(owds, 50.0), 3),
            "owd_p95_ms": round(percentile(owds, 95.0), 3),
            "delivered_p99_ms": round(percentile(owds, 99.0), 3),
            "owd_p999_ms": round(percentile(owds, 99.9), 3),
            "owd_max_ms": round(owds[-1], 3) if owds else 0.0,
            "eff_p50_ms": eff_quantile_opt(owds, sent_pkts, 50.0),
            "eff_p95_ms": eff_quantile_opt(owds, sent_pkts, 95.0),
            "eff_p99_ms": eff_quantile_opt(owds, sent_pkts, 99.0),
            "eff_p999_ms": eff_quantile_opt(owds, sent_pkts, 99.9),
            "late_gt_50ms_cnt": late_cnt,
            "late_gt_50ms_pct": round(late_cnt / recv_pkts * 100.0, 4) if recv_pkts else 0.0,
            "late_or_lost_gt_50ms_pct": round((late_cnt + lost_pkts) / sent_pkts * 100.0, 4) if sent_pkts else 0.0,
            "ooo_pkts": rd["ooo_pkts"],
            "dup_pkts": rd["dup_pkts"],
            "corrupt_pkts": corrupt_pkts,
            "enc_sack_excluded": int(sw_cli_stats.get("enc_sack_excluded", 0)),
            "prefade_triggers": int(sw_cli_stats.get("prefade_triggers", 0)),
            "avg_rep_span": round(
                sw_srv_stats["dec_sum_rep_span"] / sw_srv_stats["dec_rep_span_samples"], 3
            ) if sw_srv_stats.get("dec_rep_span_samples") else 0.0,
            "max_rep_span": int(sw_srv_stats.get("dec_max_rep_span", 0)),
            "avg_active_cols": round(
                sw_srv_stats["dec_sum_row_cols"] / sw_srv_stats["dec_row_col_samples"], 3
            ) if sw_srv_stats.get("dec_row_col_samples") else 0.0,
            "max_active_cols": int(sw_srv_stats.get("dec_max_active_cols", 0)),
            "send_errors": sd["send_errors"],
            "ip_frags": tot_fr,
            "rev_kbps": round(rev_kbps, 3),
            "cpu_pct": round(cpu_pct, 2),
            "bulk_bytes_sent": bulk_bytes,
        }


def run_queue(wid, cores, staywire_bin, speeder_bin, tasks, duration, drain_s, priv_dir, log_dir, run_tok, lock):
    w = NetnsWorker(wid, cores, staywire_bin, speeder_bin, run_tok=run_tok)
    with _ACTIVE_LOCK:
        _ACTIVE_WORKERS.append(w)
    results = []
    try:
        w.setup()
        for (c, reg, seed) in tasks:
            if _STOP.is_set():
                break
            r = w.run_trial(c, reg, seed, duration, drain_s, priv_dir, log_dir)
            results.append(r)
            with lock:
                e99 = "inf" if r["eff_p99_ms"] is None else f"{r['eff_p99_ms']:.1f}"
                print(
                    f"[W{wid}] {r['contender']:<24} | {r['regime']:<25} | s={seed} | "
                    f"loss={r['unrecovered_loss_pct']:6.3f}% bst={r['max_unrecovered_burst']:2d} "
                    f"ovh={r['true_wire_overhead_pct']:+6.1f}% p50={r['owd_p50_ms']:5.2f} "
                    f"p99={r['delivered_p99_ms']:5.1f} e99={e99:>5} "
                    f"l50={r['late_gt_50ms_pct']:5.2f}% cpu={r['cpu_pct']:4.2f}% "
                    f"frg={r['ip_frags']} cor={r['corrupt_pkts']}",
                    file=sys.stderr, flush=True,
                )
    finally:
        w.teardown()
        with _ACTIVE_LOCK:
            if w in _ACTIVE_WORKERS:
                _ACTIVE_WORKERS.remove(w)
    return results


def main():
    if os.geteuid() != 0:
        print("Run as root (sudo python3 bench/run_netns_bench.py ...)", file=sys.stderr)
        sys.exit(1)
    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)

    ap = argparse.ArgumentParser(description="5-netns Linux benchmark for staywire vs raw UDP vs UDPspeeder")
    ap.add_argument("--staywire-bin", default=os.path.join(REPO_ROOT, "build", "staywire"))
    ap.add_argument("--speederv2-bin", default="")
    ap.add_argument("--regime-set", choices=["holdout", "dev"], default="holdout")
    ap.add_argument("--preset", choices=["default", "fairness21"], default="default")
    ap.add_argument("--contenders", default="", help="Comma-separated contender IDs overriding --preset")
    ap.add_argument("--regimes", default="", help="Comma-separated regime IDs (default: all 5)")
    ap.add_argument("--multistep-fec", default="1:1,2:1,4:2")
    ap.add_argument("--seeds", default="7001")
    ap.add_argument("--duration", type=float, default=12.0)
    ap.add_argument("--drain-s", type=float, default=0.55)
    ap.add_argument("--workers", type=int, default=1)
    ap.add_argument("--out-json", default="")
    args = ap.parse_args()

    staywire_bin = os.path.abspath(args.staywire_bin)
    if not os.path.isfile(staywire_bin):
        print(f"staywire binary not found: {staywire_bin}", file=sys.stderr)
        sys.exit(2)
    speeder_bin = os.path.abspath(args.speederv2_bin) if args.speederv2_bin else ""
    if speeder_bin and not os.path.isfile(speeder_bin):
        print(f"speederv2 binary not found: {speeder_bin}", file=sys.stderr)
        sys.exit(2)

    all_c = make_all_contenders(args.multistep_fec)
    by_id = {c["id"]: c for c in all_c}
    if args.contenders.strip():
        chosen_ids = [x.strip() for x in args.contenders.split(",") if x.strip()]
        unknown = [x for x in chosen_ids if x not in by_id]
        if unknown:
            print(f"Unknown contender ID(s): {unknown}", file=sys.stderr)
            sys.exit(2)
        contenders = [by_id[x] for x in chosen_ids]
        missing_sp = [c["id"] for c in contenders if c["kind"] == "speeder" and not speeder_bin]
        if missing_sp:
            print(f"Speeder contender(s) requested without --speederv2-bin: {missing_sp}", file=sys.stderr)
            sys.exit(2)
    elif args.preset == "fairness21":
        contenders = [c for c in all_c if c["kind"] != "speeder" or speeder_bin]
        if not speeder_bin:
            print("[info] --speederv2-bin not set; skipping UDPspeeder contenders", file=sys.stderr, flush=True)
    else:
        default_ids = ["staywire_adaptive", "raw_udp", "staywire_2_1_d10", "staywire_1_1_d10"]
        if speeder_bin:
            default_ids.append("speeder_m0_ms_t2_i20")
        contenders = [by_id[x] for x in default_ids]

    all_regs = get_regimes(args.regime_set)
    if args.regimes.strip():
        req_regs = {x.strip() for x in args.regimes.split(",") if x.strip()}
        regimes = [r for r in all_regs if r["id"] in req_regs]
        if not regimes:
            print(f"No matching regimes for: {args.regimes}", file=sys.stderr)
            sys.exit(2)
    else:
        regimes = all_regs
    regime_ids = [r["id"] for r in regimes]
    seeds = [int(s) for s in args.seeds.split(",") if s.strip()]
    workers = max(1, min(args.workers, 6))

    run_tok = secrets.token_hex(4)
    priv_dir = tempfile.mkdtemp(prefix=f"staywire_bp_{run_tok}_")
    log_dir = tempfile.mkdtemp(prefix=f"staywire_bl_{run_tok}_")
    os.chmod(priv_dir, 0o700)
    os.chmod(log_dir, 0o700)
    t0_all = time.monotonic()
    raw_trials_by_reg = {r: [] for r in regime_ids}
    all_trials = []
    summaries = {}
    lock = threading.Lock()
    try:
        for c in contenders:
            if _STOP.is_set():
                break
            tasks = [(c, reg, s) for reg in regimes for s in seeds]
            buckets = [[] for _ in range(workers)]
            for idx, t in enumerate(tasks):
                buckets[idx % workers].append(t)
            core_pairs = [f"{2 * i},{2 * i + 1}" for i in range(workers)]
            tc = time.monotonic()
            c_res = []
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
                futs = [
                    ex.submit(run_queue, i, core_pairs[i], staywire_bin, speeder_bin,
                              buckets[i], args.duration, args.drain_s, priv_dir, log_dir, run_tok, lock)
                    for i in range(workers) if buckets[i]
                ]
                for fu in futs:
                    c_res.extend(fu.result())
            if len(c_res) != len(tasks):
                raise RuntimeError(f"Incomplete contender {c['id']}: {len(c_res)}/{len(tasks)}")
            all_trials.extend(c_res)
            if c["kind"] == "raw":
                for r in c_res:
                    raw_trials_by_reg[r["regime"]].append(r["delivered_p99_ms"])
            summaries[c["id"]] = (c_res, c, round(time.monotonic() - tc, 2))

        raw_p99_map = {
            r: round(statistics.median(v), 3)
            for r, v in raw_trials_by_reg.items() if v
        }
        out_contenders = {}
        for cid, (c_res, spec, el_s) in summaries.items():
            summ = summarize(c_res, regime_ids, seeds, raw_p99_map)
            summ["spec"] = spec
            summ["elapsed_s"] = el_s
            out_contenders[cid] = summ
            j_str = f"J={summ['composite_j']:.2f} " if "composite_j" in summ else ""
            print(
                f"[DONE] {cid:<24} {j_str}ovh={summ['avg_ovh_pct']:.2f}% "
                f"loss={summ['avg_loss_pct']:.4f}% l50={summ['avg_late50_pct']:.2f}% "
                f"cor={summ['corrupt_pkts']} frg={summ['ip_frags']} ({el_s}s)",
                file=sys.stderr, flush=True,
            )

        out_doc = {
            "regime_set": args.regime_set,
            "preset": args.preset,
            "multistep_fec": args.multistep_fec,
            "seeds": seeds,
            "duration_s": args.duration,
            "drain_s": args.drain_s,
            "workers": workers,
            "raw_udp_p99_ms": raw_p99_map,
            "elapsed_total_s": round(time.monotonic() - t0_all, 2),
            "contenders": out_contenders,
            "trials": all_trials,
        }
        if args.out_json:
            tmp_out = args.out_json + ".tmp"
            with open(tmp_out, "w", encoding="utf-8") as f:
                json.dump(out_doc, f, indent=2)
            os.replace(tmp_out, args.out_json)
        else:
            print(json.dumps(out_doc, indent=2))
    finally:
        with _ACTIVE_LOCK:
            for w in list(_ACTIVE_WORKERS):
                try:
                    w.teardown()
                except Exception:
                    pass
            _ACTIVE_WORKERS.clear()
        shutil.rmtree(priv_dir, ignore_errors=True)
        shutil.rmtree(log_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
