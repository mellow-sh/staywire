#!/usr/bin/env python3
"""Headless bimodal UDP gaming probe using host-side trusted CLOCK_MONOTONIC timestamps, jittered cadences, and keyed digests."""
import argparse
import hashlib
import json
import random
import secrets
import signal
import socket
import struct
import time
import zlib

# seq (u32), tx_ns (u64), pkt_len (u16), pkt_class (u8), flags (u8), crc32 (u32)
PRE_FMT = "!IQHBB"
PRE_SIZE = struct.calcsize(PRE_FMT)  # 16
HDR_FMT = "!IQHBBI"
HDR_SIZE = struct.calcsize(HDR_FMT)  # 20


def build_schedule(profile, duration_s, seed):
    rng = random.Random(seed)
    events = []  # (offset_ns, pkt_len, pkt_class)
    dur_ns = int(duration_s * 1e9)

    if profile == "gaming":
        # Mean 100 Hz small packets (jittered 7.5..12.5 ms; ~8% mid-sized 211..739 B to prevent size-gap fingerprinting)
        t_ns = 0
        while t_ns < dur_ns:
            plen = rng.randint(211, 739) if rng.random() < 0.08 else rng.randint(60, 180)
            events.append((t_ns, plen, 0))
            t_ns += rng.randint(7_500_000, 12_500_000)
        # Jittered periodic bursts: start 0.35..0.65 s, period 1.25..1.75 s, 12..18 pkts @ 20..30 ms (800..1300 B)
        b_start_ns = rng.randint(350_000_000, 650_000_000)
        while b_start_ns < dur_ns:
            n_pkts = rng.randint(12, 18)
            t = b_start_ns
            for _ in range(n_pkts):
                if t >= dur_ns:
                    break
                events.append((t, rng.randint(800, 1300), 1))
                t += rng.randint(20_000_000, 30_000_000)
            b_start_ns += rng.randint(1_250_000_000, 1_750_000_000)
    elif profile == "bimodal_heavy":
        # Mean 100 Hz small (64..128 B, ~4% mid-sized 211..739 B) + mean 25 Hz large (1050..1340 B), jittered per packet
        t_ns = 0
        while t_ns < dur_ns:
            plen = rng.randint(211, 739) if rng.random() < 0.04 else rng.randint(64, 128)
            events.append((t_ns, plen, 0))
            t_ns += rng.randint(7_500_000, 12_500_000)
        t_ns = rng.randint(2_000_000, 10_000_000)
        while t_ns < dur_ns:
            events.append((t_ns, rng.randint(1050, 1340), 1))
            t_ns += rng.randint(30_000_000, 50_000_000)
    elif profile == "gaming_holdout":
        # Shifted holdout cadence: mean 80 Hz small (jittered 9.5..15.5 ms; ~8% mid-sized 211..739 B)
        t_ns = 0
        while t_ns < dur_ns:
            plen = rng.randint(211, 739) if rng.random() < 0.08 else rng.randint(64, 210)
            events.append((t_ns, plen, 0))
            t_ns += rng.randint(9_500_000, 15_500_000)
        # Shifted bursts: start 0.25..0.55 s, period 0.90..1.30 s (mean 1.1 s), 10..16 pkts @ 22..34 ms (740..1280 B)
        b_start_ns = rng.randint(250_000_000, 550_000_000)
        while b_start_ns < dur_ns:
            n_pkts = rng.randint(10, 16)
            t = b_start_ns
            for _ in range(n_pkts):
                if t >= dur_ns:
                    break
                events.append((t, rng.randint(740, 1280), 1))
                t += rng.randint(22_000_000, 34_000_000)
            b_start_ns += rng.randint(900_000_000, 1_300_000_000)
    elif profile == "bimodal_heavy_holdout":
        # Shifted holdout bulk bimodal: mean 80 Hz small (68..144 B, ~4% mid-sized 211..739 B) + mean 22 Hz large (980..1300 B)
        t_ns = 0
        while t_ns < dur_ns:
            plen = rng.randint(211, 739) if rng.random() < 0.04 else rng.randint(68, 144)
            events.append((t_ns, plen, 0))
            t_ns += rng.randint(9_500_000, 15_500_000)
        t_ns = rng.randint(3_000_000, 12_000_000)
        while t_ns < dur_ns:
            events.append((t_ns, rng.randint(980, 1300), 1))
            t_ns += rng.randint(34_000_000, 57_000_000)
    else:
        raise ValueError(f"Unknown profile: {profile}")

    events.sort(key=lambda x: (x[0], x[2]))
    return events


def make_body(body_len, seq, trial_key):
    if body_len <= 0:
        return b""
    out = bytearray()
    blk = 0
    while len(out) < body_len:
        msg = struct.pack("!II", seq, blk)
        out.extend(hashlib.blake2b(msg, key=trial_key, digest_size=64).digest())
        blk += 1
    return bytes(out[:body_len])


def make_bimodal_packet(seq, tx_ns, plen, pcls, trial_key):
    """Build a valid bimodal_probe packet (also used by non-fingerprintable auth_probe)."""
    body = make_body(max(0, plen - HDR_SIZE), seq, trial_key)
    pre = struct.pack(PRE_FMT, seq, tx_ns, plen, pcls, 0)
    crc = zlib.crc32(pre)
    crc = zlib.crc32(body, crc) & 0xFFFFFFFF
    return pre + struct.pack("!I", crc) + body


def pkt_digest_hex(data):
    return hashlib.blake2s(data, digest_size=8).hexdigest()


def run_recv(bind_addr, out_path):
    host, port_s = bind_addr.rsplit(":", 1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    for opt in (socket.SO_RCVBUF, socket.SO_SNDBUF):
        try:
            sock.setsockopt(socket.SOL_SOCKET, opt, 4 * 1024 * 1024)
        except OSError:
            pass
    sock.bind((host, int(port_s)))
    sock.settimeout(0.05)

    stop = False

    def _on_sig(_s, _f):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGTERM, _on_sig)
    signal.signal(signal.SIGINT, _on_sig)

    seen = {}  # seq -> (rx_ns, plen, pcls, digest_hex)
    dup_pkts = 0
    ooo_pkts = 0
    corrupt_pkts = 0
    max_seq = -1
    rx_bytes = 0
    last_src_port = 0

    def handle_pkt(data, rx_ns, src_addr):
        nonlocal dup_pkts, ooo_pkts, corrupt_pkts, max_seq, rx_bytes, last_src_port
        if src_addr:
            last_src_port = int(src_addr[1])
        if len(data) < HDR_SIZE:
            corrupt_pkts += 1
            return
        seq, _wire_tx_ns, plen, pcls, flags, rx_crc = struct.unpack_from(HDR_FMT, data, 0)
        if plen != len(data) or flags != 0:
            corrupt_pkts += 1
            return
        calc_crc = zlib.crc32(data[:PRE_SIZE])
        calc_crc = zlib.crc32(data[HDR_SIZE:], calc_crc) & 0xFFFFFFFF
        if calc_crc != rx_crc:
            corrupt_pkts += 1
            return
        rx_bytes += len(data)
        if seq in seen:
            dup_pkts += 1
            return
        if seq < max_seq:
            ooo_pkts += 1
        else:
            max_seq = seq
        seen[seq] = (rx_ns, plen, pcls, pkt_digest_hex(data))

    while not stop:
        try:
            data, addr = sock.recvfrom(65535)
            handle_pkt(data, time.monotonic_ns(), addr)
        except socket.timeout:
            continue
        except OSError:
            break

    sock.setblocking(False)
    while True:
        try:
            data, addr = sock.recvfrom(65535)
            handle_pkt(data, time.monotonic_ns(), addr)
        except (BlockingIOError, OSError):
            break

    sock.close()
    records = [[seq, v[0], v[1], v[2], v[3]] for seq, v in seen.items()]
    records.sort(key=lambda x: x[0])
    out = {
        "recv_pkts": len(records),
        "rx_payload_bytes": rx_bytes,
        "dup_pkts": dup_pkts,
        "ooo_pkts": ooo_pkts,
        "corrupt_pkts": corrupt_pkts,
        "last_src_port": last_src_port,
        "records": records,
    }
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f)


def run_send(target, profile, duration_s, seed, out_path):
    host, port_s = target.rsplit(":", 1)
    addr = (host, int(port_s))
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for opt in (socket.SO_RCVBUF, socket.SO_SNDBUF):
        try:
            sock.setsockopt(socket.SOL_SOCKET, opt, 4 * 1024 * 1024)
        except OSError:
            pass
    sock.bind(("127.0.0.1" if host == "127.0.0.1" else "0.0.0.0", 0))

    events = build_schedule(profile, duration_s, seed)
    trial_key = secrets.token_bytes(32)
    bodies = [make_body(ev[1] - HDR_SIZE, i, trial_key) for i, ev in enumerate(events)]
    meta = []  # [seq, tx_ns, plen, pcls, digest_hex]
    total_payload_bytes = sum(ev[1] for ev in events)
    send_errors = 0

    start_ns = time.monotonic_ns()
    for seq, (off_ns, plen, pcls) in enumerate(events):
        target_ns = start_ns + off_ns
        while True:
            now_ns = time.monotonic_ns()
            rem = target_ns - now_ns
            if rem <= 0:
                break
            if rem > 1_500_000:
                time.sleep((rem - 800_000) / 1e9)
            elif rem > 200_000:
                time.sleep(0.0001)
        tx_ns = time.monotonic_ns()
        body = bodies[seq]
        pre = struct.pack(PRE_FMT, seq, tx_ns, plen, pcls, 0)
        crc = zlib.crc32(pre)
        crc = zlib.crc32(body, crc) & 0xFFFFFFFF
        pkt = pre + struct.pack("!I", crc) + body
        meta.append([seq, tx_ns, plen, pcls, pkt_digest_hex(pkt)])
        try:
            sock.sendto(pkt, addr)
        except OSError:
            send_errors += 1

    elapsed_s = (time.monotonic_ns() - start_ns) / 1e9
    sock.close()
    out = {
        "target": target,
        "profile": profile,
        "seed": seed,
        "duration_target_s": duration_s,
        "elapsed_s": round(elapsed_s, 4),
        "sent_pkts": len(events),
        "small_sent": sum(1 for ev in events if ev[2] == 0),
        "large_sent": sum(1 for ev in events if ev[2] == 1),
        "raw_payload_bytes": total_payload_bytes,
        "send_errors": send_errors,
        "meta": meta,
    }
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--config", default="")
    p.add_argument("--role", choices=["recv", "send"], default="")
    p.add_argument("--bind", default="0.0.0.0:5000")
    p.add_argument("--target", default="127.0.0.1:4000")
    p.add_argument(
        "--profile",
        choices=["gaming", "bimodal_heavy", "gaming_holdout", "bimodal_heavy_holdout"],
        default="gaming",
    )
    p.add_argument("--duration", type=float, default=12.0)
    p.add_argument("--seed", type=int, default=1001)
    p.add_argument("--out", default="")
    args = p.parse_args()
    if args.config:
        cfg = json.load(open(args.config, "r", encoding="utf-8"))
        role = cfg["role"]
        if role == "recv":
            run_recv(cfg["bind"], cfg["out"])
        else:
            run_send(cfg["target"], cfg["profile"], float(cfg["duration"]), int(cfg["seed"]), cfg["out"])
        return
    if not args.role or not args.out:
        p.error("--role and --out required when --config is not passed")
    if args.role == "recv":
        run_recv(args.bind, args.out)
    else:
        run_send(args.target, args.profile, args.duration, args.seed, args.out)


if __name__ == "__main__":
    main()
