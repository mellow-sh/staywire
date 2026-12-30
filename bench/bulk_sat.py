#!/usr/bin/env python3
"""Competing bulk TCP saturator for Regime 3 (bufferbloat test)."""
import argparse
import json
import os
import signal
import socket
import threading
import time


def run_server(bind_addr):
    host, port_s = bind_addr.rsplit(":", 1)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, int(port_s)))
    srv.listen(16)
    srv.settimeout(0.1)

    stop = False

    def _on_sig(_s, _f):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGTERM, _on_sig)
    signal.signal(signal.SIGINT, _on_sig)

    conns = []

    def reader(c):
        try:
            c.settimeout(0.2)
            while not stop:
                try:
                    data = c.recv(65536)
                    if not data:
                        break
                except socket.timeout:
                    continue
        except OSError:
            pass
        finally:
            try:
                c.close()
            except OSError:
                pass

    while not stop:
        try:
            c, _ = srv.accept()
            t = threading.Thread(target=reader, args=(c,), daemon=True)
            t.start()
            conns.append(t)
        except socket.timeout:
            continue
        except OSError:
            break

    srv.close()
    for t in conns:
        t.join(timeout=0.5)


def run_client(target, streams, duration_s, out_path):
    host, port_s = target.rsplit(":", 1)
    stop = False

    def _on_sig(_s, _f):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGTERM, _on_sig)
    signal.signal(signal.SIGINT, _on_sig)

    buf = bytes(i & 0xFF for i in range(32768))
    totals = [0] * streams
    deadline = time.monotonic() + duration_s

    def worker(idx):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 262144)
        except OSError:
            pass
        sock.settimeout(3.5)
        try:
            sock.connect((host, int(port_s)))
            sock.settimeout(0.25)
            while not stop and time.monotonic() < deadline:
                try:
                    n = sock.send(buf)
                    if n <= 0:
                        break
                    totals[idx] += n
                except socket.timeout:
                    continue
                except OSError:
                    break
        except OSError:
            pass
        finally:
            try:
                sock.close()
            except OSError:
                pass

    threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(streams)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=duration_s + 2.0)

    if out_path:
        tmp_p = out_path + ".tmp"
        with open(tmp_p, "w", encoding="utf-8") as f:
            json.dump({"bytes_sent": sum(totals), "per_stream": totals}, f)
        os.replace(tmp_p, out_path)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--role", choices=["server", "client"], required=True)
    p.add_argument("--bind", default="0.0.0.0:5201")
    p.add_argument("--target", default="10.99.3.2:5201")
    p.add_argument("--streams", type=int, default=2)
    p.add_argument("--duration", type=float, default=15.0)
    p.add_argument("--out", default="")
    args = p.parse_args()
    if args.role == "server":
        run_server(args.bind)
    else:
        run_client(args.target, args.streams, args.duration, args.out)


if __name__ == "__main__":
    main()
