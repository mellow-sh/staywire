#!/usr/bin/env python3
"""Reproducible mixed-size UEP (<=320B vs >320B), RFC 9407 SACK prefix pruning,
and RFC 9265 pre-fade precursor netns benchmark (no external trace required)."""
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

# Four deterministic phases (20s total):
#   0..5s:   Calm baseline (base_owd=22ms, 0% loss)
#   5..10s:  Non-congestive wireless pre-fade jitter + short bursts (standing_q < 8ms)
#   10..15s: Standing-queue congestion (3.2mbit TBF, burst 20KB) + mixed drops
#   15..20s: Recovery calm (22ms, 0% loss)
MIXED_SEND_CODE = r"""
import json, random, secrets, socket, struct, sys, time, zlib

script_dir, target, out_path, dur_s = sys.argv[1:5]
sys.path.insert(0, script_dir)
import bimodal_probe as bp

host, port_s = target.rsplit(":", 1)
addr = (host, int(port_s))
rng = random.Random(202703)
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for opt in (socket.SO_RCVBUF, socket.SO_SNDBUF):
    try:
        sock.setsockopt(socket.SOL_SOCKET, opt, 4 * 1024 * 1024)
    except OSError:
        pass
sock.bind(("127.0.0.1" if host == "127.0.0.1" else "0.0.0.0", 0))

events = []
# Tier 0 interactive steady stream (60 Hz, 80..310B <= 320B)
t_us = 0
end_us = int(float(dur_s) * 1e6)
while t_us < end_us:
    plen = rng.choice([84, 128, 192, 260, 310])
    events.append((t_us, plen, 0))
    t_us += 16667
# Tier 1 competing bulk bursts (>320B, 1100..1300B)
bt_us = 100000
while bt_us < end_us:
    for j in range(6):
        if bt_us + j * 12000 < end_us:
            events.append((bt_us + j * 12000, rng.choice([1100, 1240, 1300]), 1))
    bt_us += 300000
events.sort(key=lambda x: x[0])

trial_key = secrets.token_bytes(32)
bodies = [bp.make_body(max(0, ev[1] - bp.HDR_SIZE), i, trial_key) for i, ev in enumerate(events)]
meta = []
raw_pb = sum(ev[1] for ev in events)
send_errors = 0

start_ns = time.monotonic_ns()
for seq, (off_us, plen, pcls) in enumerate(events):
    target_ns = start_ns + off_us * 1000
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
    meta.append([seq, tx_ns, plen, pcls, bp.pkt_digest_hex(pkt), off_us / 1e6])
    try:
        sock.sendto(pkt, addr)
    except OSError:
        send_errors += 1

sock.close()
with open(out_path, "w", encoding="utf-8") as f:
    json.dump({
        "sent_pkts": len(events),
        "raw_payload_bytes": raw_pb,
        "send_errors": send_errors,
        "meta": meta,
    }, f)
"""


def _summarize_tier(meta_list, rec_map, base_owd):
    sent = len(meta_list)
    owds = sorted(rec_map[m[0]] for m in meta_list if m[0] in rec_map)
    lost = sent - len(owds)
    return {
        "sent": sent,
        "lost": lost,
        "loss_pct": round((lost / sent) * 100.0, 3) if sent else 0.0,
        "p50_ms": round(rb.percentile(owds, 50.0), 3) if owds else 0.0,
        "p99_ms": round(rb.percentile(owds, 99.0), 3) if owds else 0.0,
        "max_ms": round(owds[-1], 3) if owds else 0.0,
        "late_gt_50_pct": round(sum(1 for x in owds if x > base_owd + 50.0) / sent * 100.0, 3) if sent else 0.0,
    }


def _query_stats(ns, port):
    qcode = (
        "import socket,sys;"
        "s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);"
        "s.settimeout(0.5);"
        "s.sendto(b'STATS',('127.0.0.1',int(sys.argv[1])));"
        "print(s.recvfrom(4096)[0].decode('utf-8'))"
    )
    r = rb.ns_sh(ns, ["python3", "-c", qcode, str(port)], check=False)
    if r.returncode == 0 and r.stdout.strip():
        try:
            return json.loads(r.stdout.strip())
        except ValueError:
            return {}
    return {}


def main():
    if os.geteuid() != 0:
        print("Run as root (sudo python3 bench/mixed_uep_sack_bench.py)", file=sys.stderr)
        sys.exit(1)
    signal.signal(signal.SIGTERM, rb._on_signal)
    signal.signal(signal.SIGINT, rb._on_signal)

    ap = argparse.ArgumentParser(description="Mixed-size UEP + SACK + pre-fade synthetic netns benchmark")
    ap.add_argument("--staywire-bin", default=os.path.join(REPO_ROOT, "build", "staywire"))
    ap.add_argument("--duration", type=float, default=20.0)
    ap.add_argument("--out-json", default="")
    args = ap.parse_args()

    staywire_bin = os.path.abspath(args.staywire_bin)
    if not os.path.isfile(staywire_bin):
        print(f"staywire binary not found: {staywire_bin}", file=sys.stderr)
        sys.exit(2)

    base_owd = 22.0
    contenders = [
        {"id": "raw_udp", "kind": "raw"},
        {"id": "staywire_2_1_d7", "kind": "staywire", "mode": "swfec_2_1", "delay": 7},
        {"id": "staywire_adaptive_d7", "kind": "staywire", "mode": "adaptive", "delay": 7},
    ]

    run_tok = secrets.token_hex(4)
    priv_dir = tempfile.mkdtemp(prefix=f"staywire_mixp_{run_tok}_")
    log_dir = tempfile.mkdtemp(prefix=f"staywire_mixl_{run_tok}_")
    os.chmod(priv_dir, 0o700)
    os.chmod(log_dir, 0o700)
    results = []
    w = rb.NetnsWorker(0, "0,1", staywire_bin, "", run_tok=run_tok)
    try:
        w.setup()
        for c in contenders:
            if rb._STOP.is_set():
                break
            rb.ns_sh(w.ns_r, ["tc", "qdisc", "del", "dev", w.vc, "root"], check=False)
            rb.ns_sh(w.ns_n, ["tc", "qdisc", "del", "dev", w.vn, "root"], check=False)
            rb.ns_sh(w.ns_s, ["tc", "qdisc", "del", "dev", w.vs, "root"], check=False)
            rb.ns_sh(w.ns_n, ["tc", "qdisc", "replace", "dev", w.vn, "root", "netem", "delay", "22ms"])
            rb.ns_sh(w.ns_s, ["tc", "qdisc", "replace", "dev", w.vs, "root", "netem", "delay", "22ms"])

            tag = f"mix__{c['id']}"
            recv_json = os.path.join(priv_dir, f"{tag}_recv.json")
            send_json = os.path.join(priv_dir, f"{tag}_send.json")
            recv_cfg = os.path.join(priv_dir, f"{tag}_rcfg.json")
            psk_hex = secrets.token_hex(32)
            cli_sp, srv_sp = 14201, 14202
            srv_cmd, cli_cmd, target = w.build_tunnel_cmds(c, psk_hex)
            if c["kind"] == "staywire":
                srv_cmd = srv_cmd + ["--stats-bind", f"127.0.0.1:{srv_sp}"]
                cli_cmd = cli_cmd + ["--stats-bind", f"127.0.0.1:{cli_sp}"]
            rb.write_json(recv_cfg, {"role": "recv", "bind": "0.0.0.0:5000", "out": recv_json})

            recv_p = send_p = tun_s = tun_c = None
            phase_stats = {}
            cli_st = srv_st = {}
            try:
                recv_p = w.spawn_in(w.ns_s, ["python3", rb.PROBE_PY, "--config", recv_cfg])
                time.sleep(0.15)
                if srv_cmd:
                    tun_s = w.spawn_in(w.ns_s, srv_cmd, log_path=os.path.join(log_dir, f"{tag}_srv.log"))
                    w.wait_udp_listen(w.ns_s, rb.TUN_PORT, tun_s)
                    tun_c = w.spawn_in(w.ns_g, cli_cmd, log_path=os.path.join(log_dir, f"{tag}_cli.log"))
                    w.wait_udp_listen(w.ns_g, 4000, tun_c)
                    time.sleep(0.20)

                tx_b0 = rb.ns_read_int(w.ns_g, f"/sys/class/net/{w.vg}/statistics/tx_bytes")
                tx_p0 = rb.ns_read_int(w.ns_g, f"/sys/class/net/{w.vg}/statistics/tx_packets")
                t0 = time.monotonic()
                send_p = w.spawn_in(w.ns_g, ["python3", "-c", MIXED_SEND_CODE, SCRIPT_DIR, target, send_json, str(args.duration)])

                # Phase transitions synchronized on monotonic clock
                while time.monotonic() - t0 < 5.0 and send_p.poll() is None:
                    time.sleep(0.1)
                if c["kind"] == "staywire":
                    phase_stats["calm_end"] = _query_stats(w.ns_g, cli_sp)

                # Phase 2 (5..10s): transient wireless loss bursts with standing_q < 8ms
                rb.ns_sh(w.ns_n, ["tc", "qdisc", "replace", "dev", w.vn, "root", "netem", "delay", "22ms", "3ms", "distribution", "normal", "loss", "gemodel", "2.5%", "30%", "85%", "0.5%"])
                while time.monotonic() - t0 < 10.0 and send_p.poll() is None:
                    time.sleep(0.1)
                if c["kind"] == "staywire":
                    phase_stats["prefade_end"] = _query_stats(w.ns_g, cli_sp)

                # Phase 3 (10..15s): standing-queue congestion (+25ms base queue) + 2% loss
                rb.ns_sh(w.ns_n, ["tc", "qdisc", "replace", "dev", w.vn, "root", "netem", "delay", "48ms", "loss", "2.5%"])
                while time.monotonic() - t0 < 15.0 and send_p.poll() is None:
                    time.sleep(0.1)
                if c["kind"] == "staywire":
                    phase_stats["cong_end"] = _query_stats(w.ns_g, cli_sp)

                # Phase 4 (15..20s): recovery calm
                rb.ns_sh(w.ns_n, ["tc", "qdisc", "replace", "dev", w.vn, "root", "netem", "delay", "22ms"])
                while send_p.poll() is None:
                    time.sleep(0.1)
                send_p = None
                time.sleep(0.8)

                if c["kind"] == "staywire":
                    cli_st = _query_stats(w.ns_g, cli_sp)
                    srv_st = _query_stats(w.ns_s, srv_sp)
                tx_b1 = rb.ns_read_int(w.ns_g, f"/sys/class/net/{w.vg}/statistics/tx_bytes")
                tx_p1 = rb.ns_read_int(w.ns_g, f"/sys/class/net/{w.vg}/statistics/tx_packets")
                rb.stop_proc(recv_p, timeout=3.0); recv_p = None
                with open(recv_json, encoding="utf-8") as f:
                    rd = json.load(f)
                with open(send_json, encoding="utf-8") as f:
                    sd = json.load(f)
            finally:
                for p in (send_p, recv_p, tun_c, tun_s):
                    rb.stop_proc(p, timeout=2.0)

            meta_by_seq = {m[0]: m for m in sd["meta"]}
            corrupt = int(rd["corrupt_pkts"])
            rec_map = {}
            for r in rd["records"]:
                seq, rx_ns, plen, pcls, dhex = r
                m = meta_by_seq.get(seq)
                if m is None or plen != m[2] or pcls != m[3] or dhex != m[4] or rx_ns < m[1]:
                    corrupt += 1
                    continue
                rec_map[seq] = (rx_ns - m[1]) / 1e6
            t0_meta = [m for m in sd["meta"] if m[3] == 0]
            t1_meta = [m for m in sd["meta"] if m[3] == 1]
            eg_ip = max(0, max(0, tx_b1 - tx_b0) - 14 * max(0, tx_p1 - tx_p0))
            ovh_pct = round(((eg_ip / sd["raw_payload_bytes"]) - 1.0) * 100.0, 2) if sd["raw_payload_bytes"] else 0.0
            row = {
                "contender": c["id"],
                "ovh_pct": ovh_pct,
                "corrupt_pkts": corrupt,
                "tier0_small": _summarize_tier(t0_meta, rec_map, base_owd),
                "tier1_large": _summarize_tier(t1_meta, rec_map, base_owd),
                "tier0_cong": _summarize_tier([m for m in t0_meta if 10.0 <= m[5] < 15.0], rec_map, base_owd),
                "tier1_cong": _summarize_tier([m for m in t1_meta if 10.0 <= m[5] < 15.0], rec_map, base_owd),
                "enc_sack_excluded": int(cli_st.get("enc_sack_excluded", 0)),
                "avg_rep_span": round(srv_st["dec_sum_rep_span"] / srv_st["dec_rep_span_samples"], 3) if srv_st.get("dec_rep_span_samples") else 0.0,
                "max_rep_span": int(srv_st.get("dec_max_rep_span", 0)),
                "avg_active_cols": round(srv_st["dec_sum_row_cols"] / srv_st["dec_row_col_samples"], 3) if srv_st.get("dec_row_col_samples") else 0.0,
                "max_active_cols": int(srv_st.get("dec_max_active_cols", 0)),
                "prefade_calm": int(phase_stats.get("calm_end", {}).get("prefade_triggers", 0)),
                "prefade_wireless": int(phase_stats.get("prefade_end", {}).get("prefade_triggers", 0)),
                "prefade_cong": int(phase_stats.get("cong_end", {}).get("prefade_triggers", 0)),
                "prefade_total": int(cli_st.get("prefade_triggers", 0)),
                "tx_small_rep": int(cli_st.get("tx_small_rep", 0)),
                "tx_large_rep": int(cli_st.get("tx_large_rep", 0)),
            }
            results.append(row)
            print(json.dumps(row), file=sys.stderr, flush=True)

        doc = {"results": results}
        if args.out_json:
            tmp = args.out_json + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(doc, f, indent=2)
            os.replace(tmp, args.out_json)
        else:
            print(json.dumps(doc, indent=2))
    finally:
        w.teardown()
        shutil.rmtree(priv_dir, ignore_errors=True)
        shutil.rmtree(log_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
