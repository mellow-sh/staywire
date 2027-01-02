#!/usr/bin/env python3
"""Deterministic sanitized 2.4 GHz Wi-Fi trace replay (zero netem qdisc) in Linux netns."""
import argparse
import json
import os
import secrets
import shutil
import signal
import sys
import tempfile
import time

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(SCRIPT_DIR)
sys.path.insert(0, SCRIPT_DIR)
import run_netns_bench as rb  # noqa: E402

# Pure trace-driven AF_PACKET forwarder (zero netem qdisc).
# Reads sanitized packets: [t_ms, len, lost_bool, ul_owd_delta_ms, dl_owd_delta_ms].
TRACE_TAP_CODE = r"""
import bisect, heapq, json, select, signal, socket, sys, time

vni, vn, ip_g, ip_s, mac_vni, mac_vc, mac_vn, mac_vs, trace_path, t0_file = sys.argv[1:11]

doc = json.load(open(trace_path, "r", encoding="utf-8"))
base_owd = float(doc["summary"]["base_owd_ms"])
pkts = doc["packets"]
times_s = [p[0] / 1000.0 for p in pkts]
mids_s = [(times_s[i] + times_s[i + 1]) * 0.5 for i in range(len(times_s) - 1)]
drops = [bool(p[2]) for p in pkts]

# Build maximal contiguous drop runs [t_i - 2ms, t_j + 4ms] so isolated drops last 6ms
# and consecutive drop bursts span the full contiguous outage.
blackout_starts = []
blackout_ends = []
i = 0
n = len(pkts)
while i < n:
    if not drops[i]:
        i += 1
        continue
    j = i
    while j + 1 < n and drops[j + 1]:
        j += 1
    blackout_starts.append(times_s[i] - 0.002)
    blackout_ends.append(times_s[j] + 0.004)
    i = j + 1

def in_blackout(el_s):
    if not blackout_starts:
        return False
    idx = bisect.bisect_right(blackout_starts, el_s) - 1
    return idx >= 0 and el_s <= blackout_ends[idx]

ul_s = [(base_owd + float(p[3])) / 1000.0 if p[3] is not None else None for p in pkts]
dl_s = [(base_owd + float(p[4])) / 1000.0 if p[4] is not None else None for p in pkts]
last_dl = base_owd / 1000.0
dl_fill = []
for v in dl_s:
    if v is not None:
        last_dl = v
    dl_fill.append(last_dl)
last_ul = base_owd / 1000.0
ul_fill = []
for v in ul_s:
    if v is not None:
        last_ul = v
    ul_fill.append(last_ul)
max_t = times_s[-1] + 0.05 if times_s else 60.0

def slot_for(elapsed_s):
    if elapsed_s >= max_t:
        return -1
    idx = bisect.bisect_right(mids_s, elapsed_s)
    if idx >= len(pkts):
        return len(pkts) - 1
    return idx

def mac_bytes(s):
    return bytes.fromhex(s.replace(":", ""))

def ip_bytes(s):
    return socket.inet_aton(s)

def rewrite_eth(frame, src_mac, dst_mac):
    ba = bytearray(dst_mac + src_mac + frame[12:])
    if len(ba) >= 34 and ba[12:14] == b"\x08\x00" and ba[23] == 17:
        ihl = (ba[14] & 0x0F) * 4
        if ihl >= 20 and len(ba) >= 14 + ihl + 8:
            ba[14 + ihl + 6] = 0
            ba[14 + ihl + 7] = 0
    return bytes(ba)

b_vni, b_vc = mac_bytes(mac_vni), mac_bytes(mac_vc)
b_vn, b_vs = mac_bytes(mac_vn), mac_bytes(mac_vs)
bi_g, bi_s = ip_bytes(ip_g), ip_bytes(ip_s)

ETH_P_ALL = 0x0003
s_vni = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
s_vn = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
for s in (s_vni, s_vn):
    for opt in (socket.SO_RCVBUF, socket.SO_SNDBUF):
        try:
            s.setsockopt(socket.SOL_SOCKET, opt, 4 * 1024 * 1024)
        except OSError:
            pass
    s.setblocking(False)
s_vni.bind((vni, 0))
s_vn.bind((vn, 0))

stop = False
def _h(*_):
    global stop
    stop = True
signal.signal(signal.SIGTERM, _h)
signal.signal(signal.SIGINT, _h)

t0 = None
fwd_heap = []
rev_heap = []
seq_ctr = 0
stats = {"fwd_in": 0, "fwd_drop": 0, "fwd_out": 0, "rev_in": 0, "rev_out": 0}

def maybe_load_t0():
    global t0
    if t0 is not None:
        return t0
    try:
        with open(t0_file, "r", encoding="utf-8") as tf:
            s = tf.read().strip()
        if s:
            t0 = int(s) / 1e9
    except OSError:
        pass
    return t0

while not stop:
    now = time.monotonic()
    timeout = 0.005
    if fwd_heap:
        timeout = min(timeout, max(0.0, fwd_heap[0][0] - now))
    if rev_heap:
        timeout = min(timeout, max(0.0, rev_heap[0][0] - now))
    r, _, _ = select.select([s_vni, s_vn], [], [], timeout)
    now = time.monotonic()
    cur_t0 = maybe_load_t0()
    if s_vni in r:
        while True:
            try:
                frame, addr = s_vni.recvfrom(65535)
            except BlockingIOError:
                break
            if addr[2] == socket.PACKET_OUTGOING or len(frame) < 34 or frame[12:14] != b"\x08\x00":
                continue
            if frame[26:30] != bi_g or frame[30:34] != bi_s:
                continue
            cur_t0 = maybe_load_t0()
            if cur_t0 is None:
                try:
                    s_vn.send(rewrite_eth(frame, b_vn, b_vs))
                    stats["fwd_out"] += 1
                except OSError:
                    pass
                continue
            el = max(0.0, now - cur_t0)
            idx = slot_for(el)
            stats["fwd_in"] += 1
            if in_blackout(el):
                stats["fwd_drop"] += 1
                continue
            owd = ul_fill[idx] if idx >= 0 else (base_owd / 1000.0)
            seq_ctr += 1
            heapq.heappush(fwd_heap, (now + owd, seq_ctr, rewrite_eth(frame, b_vn, b_vs)))
    if s_vn in r:
        while True:
            try:
                frame, addr = s_vn.recvfrom(65535)
            except BlockingIOError:
                break
            if addr[2] == socket.PACKET_OUTGOING or len(frame) < 34 or frame[12:14] != b"\x08\x00":
                continue
            if frame[26:30] != bi_s or frame[30:34] != bi_g:
                continue
            cur_t0 = maybe_load_t0()
            if cur_t0 is None:
                owd = base_owd / 1000.0
                seq_ctr += 1
                heapq.heappush(rev_heap, (now + owd, seq_ctr, rewrite_eth(frame, b_vni, b_vc)))
                stats["rev_in"] += 1
                continue
            el = max(0.0, now - cur_t0)
            idx = slot_for(el)
            stats["rev_in"] += 1
            owd = dl_fill[idx] if idx >= 0 else (base_owd / 1000.0)
            seq_ctr += 1
            heapq.heappush(rev_heap, (now + owd, seq_ctr, rewrite_eth(frame, b_vni, b_vc)))
    now = time.monotonic()
    while fwd_heap and fwd_heap[0][0] <= now:
        _, _, pkt = heapq.heappop(fwd_heap)
        try:
            s_vn.send(pkt)
            stats["fwd_out"] += 1
        except OSError:
            pass
    while rev_heap and rev_heap[0][0] <= now:
        _, _, pkt = heapq.heappop(rev_heap)
        try:
            s_vni.send(pkt)
            stats["rev_out"] += 1
        except OSError:
            pass

print(json.dumps(stats), flush=True)
"""

TRACE_SEND_CODE = r"""
import json, secrets, socket, struct, sys, time, zlib

script_dir, target, trace_path, out_path, max_dur_s, t0_file = sys.argv[1:7]
sys.path.insert(0, script_dir)
import bimodal_probe as bp

host, port_s = target.rsplit(":", 1)
addr = (host, int(port_s))
doc = json.load(open(trace_path, "r", encoding="utf-8"))
events = [(int(round(p[0] * 1e6)), int(p[1]), 1 if int(p[1]) >= 740 else 0) for p in doc["packets"]]
max_dur_ns = int(float(max_dur_s) * 1e9)
events = [ev for ev in events if ev[0] <= max_dur_ns]

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for opt in (socket.SO_RCVBUF, socket.SO_SNDBUF):
    try:
        sock.setsockopt(socket.SOL_SOCKET, opt, 4 * 1024 * 1024)
    except OSError:
        pass
sock.bind(("127.0.0.1" if host == "127.0.0.1" else "0.0.0.0", 0))

trial_key = secrets.token_bytes(32)
bodies = [bp.make_body(max(0, ev[1] - bp.HDR_SIZE), i, trial_key) for i, ev in enumerate(events)]
meta = []
total_payload_bytes = sum(ev[1] for ev in events)
send_errors = 0

start_ns = time.monotonic_ns()
with open(t0_file + ".tmp", "w", encoding="utf-8") as tf:
    tf.write(str(start_ns))
import os as _os
_os.replace(t0_file + ".tmp", t0_file)
for seq, (off_ns, plen, pcls) in enumerate(events):
    target_ns = start_ns + off_ns
    while True:
        rem = target_ns - time.monotonic_ns()
        if rem <= 0:
            break
        if rem > 1_500_000:
            time.sleep((rem - 800_000) / 1e9)
        elif rem > 200_000:
            time.sleep(0.0001)
    tx_ns = time.monotonic_ns()
    body = bodies[seq]
    pre = struct.pack(bp.PRE_FMT, seq, tx_ns, plen, pcls, 0)
    crc = zlib.crc32(pre)
    crc = zlib.crc32(body, crc) & 0xFFFFFFFF
    pkt = pre + struct.pack("!I", crc) + body
    meta.append([seq, tx_ns, plen, pcls, bp.pkt_digest_hex(pkt)])
    try:
        sock.sendto(pkt, addr)
    except OSError:
        send_errors += 1

elapsed_s = (time.monotonic_ns() - start_ns) / 1e9
sock.close()
with open(out_path, "w", encoding="utf-8") as f:
    json.dump({
        "target": target,
        "profile": "wifi_24ghz_60s",
        "elapsed_s": round(elapsed_s, 4),
        "sent_pkts": len(events),
        "raw_payload_bytes": total_payload_bytes,
        "send_errors": send_errors,
        "meta": meta,
    }, f)
"""


def main():
    if os.geteuid() != 0:
        print("Run as root (sudo python3 bench/replay_trace.py ...)", file=sys.stderr)
        sys.exit(1)
    signal.signal(signal.SIGTERM, rb._on_signal)
    signal.signal(signal.SIGINT, rb._on_signal)

    ap = argparse.ArgumentParser(description="Replay sanitized 2.4 GHz Wi-Fi trace in Linux netns")
    ap.add_argument("--trace-json", default=os.path.join(SCRIPT_DIR, "traces", "wifi_24ghz_60s.json"))
    ap.add_argument("--staywire-bin", default=os.path.join(REPO_ROOT, "build", "staywire"))
    ap.add_argument("--speederv2-bin", default="")
    ap.add_argument("--contenders", default="", help="Comma-separated contender IDs")
    ap.add_argument("--duration", type=float, default=60.0)
    ap.add_argument("--drain-s", type=float, default=1.0)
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
    trace_json = os.path.abspath(args.trace_json)
    with open(trace_json, encoding="utf-8") as f:
        trace_doc = json.load(f)
    base_owd = float(trace_doc["summary"]["base_owd_ms"])

    all_c = [
        {"id": "raw_udp", "kind": "raw"},
        {"id": "speeder_m0_ms_t2_i20", "kind": "speeder", "mode": 0, "fec": "1:1,2:1,4:2", "timeout": 2, "interval": 20, "mtu": 1380},
        {"id": "staywire_2_1_d10", "kind": "staywire", "mode": "swfec_2_1", "delay": 10},
        {"id": "staywire_adaptive", "kind": "staywire", "mode": "adaptive", "delay": 7},
    ]
    by_id = {c["id"]: c for c in all_c}
    if args.contenders.strip():
        chosen = [x.strip() for x in args.contenders.split(",") if x.strip()]
        unknown = [x for x in chosen if x not in by_id]
        if unknown:
            print(f"Unknown contender ID(s): {unknown}", file=sys.stderr)
            sys.exit(2)
        contenders = [by_id[x] for x in chosen]
        if any(c["kind"] == "speeder" for c in contenders) and not speeder_bin:
            print("UDPspeeder contender requested without --speederv2-bin", file=sys.stderr)
            sys.exit(2)
    else:
        contenders = [c for c in all_c if c["kind"] != "speeder" or speeder_bin]

    run_tok = secrets.token_hex(4)
    priv_dir = tempfile.mkdtemp(prefix=f"staywire_trp_{run_tok}_")
    log_dir = tempfile.mkdtemp(prefix=f"staywire_trl_{run_tok}_")
    os.chmod(priv_dir, 0o700)
    os.chmod(log_dir, 0o700)
    results = []
    w = rb.NetnsWorker(0, "0,1", staywire_bin, speeder_bin, run_tok=run_tok)
    try:
        w.setup()
        for c in contenders:
            if rb._STOP.is_set():
                break
            rb.ns_sh(w.ns_r, ["tc", "qdisc", "del", "dev", w.vc, "root"], check=False)
            rb.ns_sh(w.ns_n, ["tc", "qdisc", "del", "dev", w.vn, "root"], check=False)
            rb.ns_sh(w.ns_s, ["tc", "qdisc", "del", "dev", w.vs, "root"], check=False)
            rb.ns_sh(w.ns_n, ["sysctl", "-q", "-w", "net.ipv4.ip_forward=0"])

            tag = f"trace__{c['id']}"
            recv_json = os.path.join(priv_dir, f"{tag}_recv.json")
            send_json = os.path.join(priv_dir, f"{tag}_send.json")
            recv_cfg = os.path.join(priv_dir, f"{tag}_rcfg.json")
            t0_file = os.path.join(priv_dir, f"{tag}_t0.txt")
            tap_log = os.path.join(log_dir, f"{tag}_tap.log")
            srv_log = os.path.join(log_dir, f"{tag}_srv.log")
            cli_log = os.path.join(log_dir, f"{tag}_cli.log")
            psk_hex = secrets.token_hex(32)
            cli_stats_port = 14001
            srv_stats_port = 14002
            srv_cmd, cli_cmd, target = w.build_tunnel_cmds(c, psk_hex)
            if c["kind"] == "staywire":
                srv_cmd = srv_cmd + ["--stats-bind", f"127.0.0.1:{srv_stats_port}"]
                cli_cmd = cli_cmd + ["--stats-bind", f"127.0.0.1:{cli_stats_port}"]
            rb.write_json(recv_cfg, {"role": "recv", "bind": "0.0.0.0:5000", "out": recv_json})

            tap_p = recv_p = send_p = tun_s = tun_c = None
            sw_cli_stats = {}
            sw_srv_stats = {}
            try:
                tap_p = w.spawn_in(w.ns_n, [
                    "python3", "-c", TRACE_TAP_CODE,
                    w.vni, w.vn, w.ip_g, w.ip_s,
                    w.macs[w.vni], w.macs[w.vc], w.macs[w.vn], w.macs[w.vs],
                    trace_json, t0_file,
                ], log_path=tap_log)
                recv_p = w.spawn_in(w.ns_s, ["python3", rb.PROBE_PY, "--config", recv_cfg])
                time.sleep(0.20)
                if srv_cmd:
                    tun_s = w.spawn_in(w.ns_s, srv_cmd, log_path=srv_log)
                    w.wait_udp_listen(w.ns_s, rb.TUN_PORT, tun_s)
                    tun_c = w.spawn_in(w.ns_g, cli_cmd, log_path=cli_log)
                    w.wait_udp_listen(w.ns_g, 4000, tun_c)
                    time.sleep(0.20)

                tx_b0 = rb.ns_read_int(w.ns_g, f"/sys/class/net/{w.vg}/statistics/tx_bytes")
                tx_p0 = rb.ns_read_int(w.ns_g, f"/sys/class/net/{w.vg}/statistics/tx_packets")
                flow0 = w.read_flow_counters()
                frags0 = {ns: rb.ns_read_snmp_frags(ns) for ns in (w.ns_g, w.ns_r, w.ns_n, w.ns_s)}
                cpu_s0 = rb.read_proc_cpu_ticks(tun_s.pid) if tun_s else 0
                cpu_c0 = rb.read_proc_cpu_ticks(tun_c.pid) if tun_c else 0
                wall0 = time.monotonic()

                send_p = w.spawn_in(w.ns_g, [
                    "python3", "-c", TRACE_SEND_CODE,
                    SCRIPT_DIR, target, trace_json, send_json, str(args.duration), t0_file,
                ])
                deadline = time.monotonic() + args.duration + 30.0
                while send_p.poll() is None:
                    if rb._STOP.is_set():
                        rb.stop_proc(send_p, timeout=1.5)
                        raise RuntimeError("Interrupted")
                    if time.monotonic() >= deadline:
                        rb.stop_proc(send_p, timeout=1.5)
                        raise RuntimeError("TRACE_SEND timed out")
                    time.sleep(0.15)
                if send_p.returncode != 0:
                    raise RuntimeError(f"TRACE_SEND failed rc={send_p.returncode}")
                send_p = None
                time.sleep(args.drain_s)

                if c["kind"] == "staywire":
                    qcode = (
                        "import json,socket,sys;"
                        "s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);"
                        "s.settimeout(0.5);"
                        "s.sendto(b'STATS',('127.0.0.1',int(sys.argv[1])));"
                        "print(s.recvfrom(4096)[0].decode('utf-8'))"
                    )
                    for ns, sp, dst_d in ((w.ns_g, cli_stats_port, "cli"), (w.ns_s, srv_stats_port, "srv")):
                        res = rb.ns_sh(ns, ["python3", "-c", qcode, str(sp)], check=False)
                        if res.returncode == 0 and res.stdout.strip():
                            try:
                                if dst_d == "cli":
                                    sw_cli_stats = json.loads(res.stdout.strip())
                                else:
                                    sw_srv_stats = json.loads(res.stdout.strip())
                            except ValueError:
                                pass

                wall1 = time.monotonic()
                cpu_s1 = rb.read_proc_cpu_ticks(tun_s.pid) if tun_s else 0
                cpu_c1 = rb.read_proc_cpu_ticks(tun_c.pid) if tun_c else 0
                frags1 = {ns: rb.ns_read_snmp_frags(ns) for ns in (w.ns_g, w.ns_r, w.ns_n, w.ns_s)}
                flow1 = w.read_flow_counters()
                tx_b1 = rb.ns_read_int(w.ns_g, f"/sys/class/net/{w.vg}/statistics/tx_bytes")
                tx_p1 = rb.ns_read_int(w.ns_g, f"/sys/class/net/{w.vg}/statistics/tx_packets")

                rb.stop_proc(recv_p, timeout=3.0); recv_p = None
                rb.stop_proc(tap_p, timeout=2.0); tap_p = None
                with open(recv_json, encoding="utf-8") as f:
                    rd = json.load(f)
                with open(send_json, encoding="utf-8") as f:
                    sd = json.load(f)
            finally:
                for p in (send_p, recv_p, tap_p, tun_c, tun_s):
                    rb.stop_proc(p, timeout=2.0)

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
                rec_map[seq] = (rx_ns - m[0]) / 1e6
            recv_pkts = len(rec_map)
            lost_pkts = max(0, sent_pkts - recv_pkts)
            owds = sorted(rec_map.values())
            late_cnt = sum(1 for x in owds if x > base_owd + 50.0)
            eg_ip = max(0, max(0, tx_b1 - tx_b0) - 14 * max(0, tx_p1 - tx_p0))
            vs_rev_b, vs_rev_p = rb.diff_filter(flow0["vs_eg"], flow1["vs_eg"], 10)
            wall_s = max(0.001, wall1 - wall0)
            rev_kbps = rb.filter_ip_bytes(vs_rev_b, vs_rev_p) * 8.0 / (wall_s * 1000.0)
            cpu_ticks = max(0, (cpu_s1 - cpu_s0) + (cpu_c1 - cpu_c0))
            cpu_pct = ((cpu_ticks / rb.CLK_TCK) / wall_s) * 100.0 if srv_cmd else 0.0
            tot_fr = sum(
                frags1[ns].get(k, 0) - frags0[ns].get(k, 0)
                for ns in (w.ns_g, w.ns_r, w.ns_n, w.ns_s)
                for k in ("FragOKs", "FragFails", "FragCreates", "ReasmReqds", "ReasmFails")
            )
            tap_stats = {}
            if os.path.exists(tap_log):
                try:
                    with open(tap_log, encoding="utf-8") as f:
                        lines = f.read().strip().splitlines()
                    if lines:
                        tap_stats = json.loads(lines[-1])
                except (OSError, ValueError):
                    pass

            row = {
                "contender": c["id"],
                "spec": c,
                "base_owd_ms": base_owd,
                "sent_pkts": sent_pkts,
                "recv_pkts": recv_pkts,
                "lost_pkts": lost_pkts,
                "loss_pct": round(lost_pkts / sent_pkts * 100.0, 4) if sent_pkts else 0.0,
                "max_burst": rb.max_burst([s not in rec_map for s in range(sent_pkts)]),
                "ovh_pct": round(((eg_ip / raw_pb) - 1.0) * 100.0, 2) if raw_pb else 0.0,
                "p50_ms": round(rb.percentile(owds, 50.0), 3),
                "p95_ms": round(rb.percentile(owds, 95.0), 3),
                "p99_ms": round(rb.percentile(owds, 99.0), 3),
                "p999_ms": round(rb.percentile(owds, 99.9), 3),
                "max_ms": round(owds[-1], 3) if owds else 0.0,
                "eff_p50_ms": rb.eff_quantile_opt(owds, sent_pkts, 50.0),
                "eff_p95_ms": rb.eff_quantile_opt(owds, sent_pkts, 95.0),
                "eff_p99_ms": rb.eff_quantile_opt(owds, sent_pkts, 99.0),
                "eff_p999_ms": rb.eff_quantile_opt(owds, sent_pkts, 99.9),
                "late_gt_50ms_pct": round(late_cnt / recv_pkts * 100.0, 4) if recv_pkts else 0.0,
                "late_or_lost_gt_50ms_pct": round((late_cnt + lost_pkts) / sent_pkts * 100.0, 4) if sent_pkts else 0.0,
                "ooo_pkts": rd["ooo_pkts"],
                "dup_pkts": rd["dup_pkts"],
                "corrupt_pkts": corrupt_pkts,
                "send_errors": sd["send_errors"],
                "ip_frags": tot_fr,
                "rev_kbps": round(rev_kbps, 3),
                "cpu_pct": round(cpu_pct, 2),
                "tap_stats": tap_stats,
                "cli_stats": sw_cli_stats,
                "srv_stats": sw_srv_stats,
                "avg_rep_span": round(
                    sw_srv_stats["dec_sum_rep_span"] / sw_srv_stats["dec_rep_span_samples"], 3
                ) if sw_srv_stats.get("dec_rep_span_samples") else 0.0,
                "max_rep_span": int(sw_srv_stats.get("dec_max_rep_span", 0)),
                "avg_active_cols": round(
                    sw_srv_stats["dec_sum_row_cols"] / sw_srv_stats["dec_row_col_samples"], 3
                ) if sw_srv_stats.get("dec_row_col_samples") else 0.0,
                "max_active_cols": int(sw_srv_stats.get("dec_max_active_cols", 0)),
                "enc_sack_excluded": int(sw_cli_stats.get("enc_sack_excluded", 0)),
                "prefade_triggers": int(sw_cli_stats.get("prefade_triggers", 0)),
            }
            results.append(row)
            print(json.dumps(row), file=sys.stderr, flush=True)

        out_doc = {"trace_summary": trace_doc["summary"], "results": results}
        if args.out_json:
            tmp_out = args.out_json + ".tmp"
            with open(tmp_out, "w", encoding="utf-8") as f:
                json.dump(out_doc, f, indent=2)
            os.replace(tmp_out, args.out_json)
        else:
            print(json.dumps(out_doc, indent=2))
    finally:
        rb.ns_sh(w.ns_n, ["sysctl", "-q", "-w", "net.ipv4.ip_forward=1"], check=False)
        w.teardown()
        shutil.rmtree(priv_dir, ignore_errors=True)
        shutil.rmtree(log_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
