#!/usr/bin/env python3
"""Live Windows verification for staywire.exe WSAECONNRESET (10054) resilience and E2E round-trip."""
import argparse
import json
import os
import secrets
import socket
import subprocess
import sys
import time


def reserve_udp_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def query_stats(stats_port, timeout=1.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(b"STATS", ("127.0.0.1", stats_port))
        data, _ = s.recvfrom(4096)
        return json.loads(data.decode("utf-8"))
    finally:
        s.close()


def read_ready_line(proc, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            err = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"Process exited early with {proc.returncode}: {err}")
        line = proc.stdout.readline()
        if line:
            obj = json.loads(line.strip())
            if obj.get("ready"):
                return obj
    raise TimeoutError("Timed out waiting for ready JSON line")


def stop_proc(proc, timeout=3.0):
    if proc is None:
        return
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=timeout)


def check_os_10054_control():
    dead_port = reserve_udp_port()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.5)
    saw_10054 = False
    last_err = None
    try:
        for i in range(5):
            s.sendto(f"probe-{i}".encode("ascii"), ("127.0.0.1", dead_port))
            try:
                s.recvfrom(1500)
            except OSError as exc:
                last_err = exc
                if getattr(exc, "winerror", None) == 10054:
                    saw_10054 = True
                    break
    finally:
        s.close()
    if not saw_10054:
        raise RuntimeError(
            f"OS control check did not observe WSAECONNRESET (10054); last_err={last_err!r}"
        )
    print("[PASS] OS control check triggered WSAECONNRESET (10054) on loopback closed UDP port")


def wait_for_stats(stats_port, predicate, timeout=2.0):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            last = query_stats(stats_port, timeout=0.3)
            if predicate(last):
                return last
        except OSError:
            pass
        time.sleep(0.05)
    return last


def main():
    if sys.platform != "win32":
        print("This test must run on Windows.", file=sys.stderr)
        sys.exit(2)

    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ap = argparse.ArgumentParser(description="Verify staywire.exe WSAECONNRESET resilience on Windows")
    ap.add_argument("--bin", default=os.path.join(repo_root, "build", "staywire.exe"))
    args = ap.parse_args()
    bin_path = os.path.abspath(args.bin)
    if not os.path.isfile(bin_path):
        raise FileNotFoundError(f"staywire.exe not found at {bin_path}")

    check_os_10054_control()

    psk = secrets.token_hex(32)
    srv_port = reserve_udp_port()
    up_port = reserve_udp_port()
    srv_stats_port = reserve_udp_port()
    cli_stats_port = reserve_udp_port()

    cli_proc = None
    srv_proc = None
    cli_b_proc = None
    app_a = None
    app_c = None
    up_sock = None

    try:
        # Start client pointing at CLOSED srv_port
        cli_proc = subprocess.Popen(
            [
                bin_path,
                "--role", "client",
                "--mode", "adaptive",
                "--listen", "127.0.0.1:0",
                "--peer", f"127.0.0.1:{srv_port}",
                "--psk-hex", psk,
                "--stats-bind", f"127.0.0.1:{cli_stats_port}",
                "--ready-stdout",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        cli_ready = read_ready_line(cli_proc)
        cli_port = int(cli_ready["port"])

        # Burst 1: client.tun_sock -> CLOSED srv_port (30 packets)
        app_a = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        app_a.bind(("127.0.0.1", 0))
        app_a.settimeout(0.5)
        for i in range(30):
            app_a.sendto(bytes([0x11, i & 0xFF]) + (b"A" * 62), ("127.0.0.1", cli_port))
            if i % 10 == 9:
                time.sleep(0.01)
        time.sleep(0.15)
        if cli_proc.poll() is not None:
            raise RuntimeError(f"Client died during Burst 1 (exit={cli_proc.returncode})")
        st_cli_1 = query_stats(cli_stats_port)
        if st_cli_1.get("tx_src", 0) < 30:
            raise RuntimeError(f"Unexpected cli stats after Burst 1: {st_cli_1}")
        print(f"[PASS] Burst 1 (client.tun_sock -> closed server): alive, tx_src={st_cli_1['tx_src']}")

        # Start server pointing at CLOSED up_port
        srv_proc = subprocess.Popen(
            [
                bin_path,
                "--role", "server",
                "--mode", "adaptive",
                "--listen", f"127.0.0.1:{srv_port}",
                "--upstream", f"127.0.0.1:{up_port}",
                "--psk-hex", psk,
                "--stats-bind", f"127.0.0.1:{srv_stats_port}",
                "--ready-stdout",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        read_ready_line(srv_proc)

        # Burst 2: server.up_sock -> CLOSED up_port (30 packets)
        for i in range(30):
            app_a.sendto(bytes([0x22, i & 0xFF]) + (b"B" * 62), ("127.0.0.1", cli_port))
            if i % 10 == 9:
                time.sleep(0.01)
        time.sleep(0.15)
        if srv_proc.poll() is not None or cli_proc.poll() is not None:
            raise RuntimeError("Server or client died during Burst 2")
        st_srv_2 = query_stats(srv_stats_port)
        if st_srv_2.get("delivered", 0) < 30:
            raise RuntimeError(f"Unexpected srv stats after Burst 2: {st_srv_2}")
        print(f"[PASS] Burst 2 (server.up_sock -> closed upstream): alive, srv_delivered={st_srv_2['delivered']}")

        # Burst 3: client.local_sock -> CLOSED app_a port
        # Close app_a and bind upstream socket on up_port to trigger return traffic to closed app_a.
        app_a.close()
        app_a = None
        up_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        up_sock.bind(("127.0.0.1", up_port))
        up_sock.settimeout(0.3)

        # Wait briefly and drain any delayed packets from Burst 2, recording server's peer up_sock addr.
        srv_up_client_addr = None
        drain_deadline = time.monotonic() + 0.25
        while time.monotonic() < drain_deadline:
            try:
                _, addr = up_sock.recvfrom(2048)
                srv_up_client_addr = addr
            except OSError:
                break

        # If Burst 2 packets already flushed before bind, open a short app_tmp, get srv_up_client_addr, close app_tmp.
        if srv_up_client_addr is None:
            app_tmp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            app_tmp.bind(("127.0.0.1", 0))
            app_tmp.sendto(b"TRIGGER_CLOSE_APP", ("127.0.0.1", cli_port))
            _, srv_up_client_addr = up_sock.recvfrom(2048)
            app_tmp.close()

        for i in range(20):
            up_sock.sendto(bytes([0x33, i & 0xFF]) + (b"C" * 62), srv_up_client_addr)
        time.sleep(0.15)
        if cli_proc.poll() is not None or srv_proc.poll() is not None:
            raise RuntimeError("Client or server died during Burst 3")
        st_cli_3 = query_stats(cli_stats_port)
        if st_cli_3.get("delivered", 0) < 20:
            raise RuntimeError(f"Unexpected cli stats after Burst 3: {st_cli_3}")
        print(f"[PASS] Burst 3 (client.local_sock -> closed app): alive, cli_delivered={st_cli_3['delivered']}")

        # Burst 4: server.tun_sock -> CLOSED client B tun_sock port
        cli_b_proc = subprocess.Popen(
            [
                bin_path,
                "--role", "client",
                "--mode", "adaptive",
                "--listen", "127.0.0.1:0",
                "--peer", f"127.0.0.1:{srv_port}",
                "--psk-hex", psk,
                "--ready-stdout",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        cli_b_ready = read_ready_line(cli_b_proc)
        cli_b_port = int(cli_b_ready["port"])
        app_b = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        app_b.bind(("127.0.0.1", 0))
        srv_up_b_addr = None
        try:
            for i in range(5):
                app_b.sendto(f"CLIENT_B_{i}".encode("ascii"), ("127.0.0.1", cli_b_port))
            t_end = time.monotonic() + 1.0
            while time.monotonic() < t_end:
                try:
                    data, addr = up_sock.recvfrom(2048)
                    if data.startswith(b"CLIENT_B_"):
                        srv_up_b_addr = addr
                        break
                except OSError:
                    break
        finally:
            app_b.close()
        if srv_up_b_addr is None:
            raise RuntimeError("Server did not forward Client B packets to upstream")
        stop_proc(cli_b_proc)
        cli_b_proc = None
        for i in range(15):
            up_sock.sendto(bytes([0x44, i & 0xFF]) + (b"D" * 62), srv_up_b_addr)
        time.sleep(0.15)
        if srv_proc.poll() is not None or cli_proc.poll() is not None:
            raise RuntimeError("Server or client died during Burst 4")
        print("[PASS] Burst 4 (server.tun_sock -> closed peer): alive")

        # Final E2E round-trip verification: 50 small (80 B) + 50 large (1000 B)
        app_c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        app_c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024 * 1024)
        app_c.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1024 * 1024)
        app_c.bind(("127.0.0.1", 0))
        app_c.setblocking(False)
        up_sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024 * 1024)
        up_sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1024 * 1024)
        up_sock.setblocking(False)

        # Drain any stale packets on upstream first.
        while True:
            try:
                up_sock.recvfrom(2048)
            except BlockingIOError:
                break
            except OSError:
                break

        expected = {}
        received = {}

        def pump_once():
            while True:
                try:
                    data, addr = up_sock.recvfrom(2048)
                    up_sock.sendto(data, addr)
                except BlockingIOError:
                    break
                except OSError:
                    break
            while True:
                try:
                    reply, _ = app_c.recvfrom(2048)
                    if reply.startswith(b"E2E:") and len(reply) >= 8:
                        ridx = int(reply[4:7].decode("ascii"))
                        if ridx in expected:
                            if reply != expected[ridx]:
                                raise RuntimeError(f"Payload corruption on packet {ridx}")
                            received[ridx] = reply
                except BlockingIOError:
                    break
                except OSError:
                    break

        for idx in range(100):
            plen = 80 if idx < 50 else 1000
            tag = f"E2E:{idx:03d}:".encode("ascii")
            body = bytes(((idx * 37 + j * 13) & 0xFF) for j in range(plen - len(tag)))
            pkt = tag + body
            expected[idx] = pkt
            app_c.sendto(pkt, ("127.0.0.1", cli_port))
            pump_once()
            time.sleep(0.002)

        deadline = time.monotonic() + 3.0
        while len(received) < 100 and time.monotonic() < deadline:
            pump_once()
            if len(received) < 100:
                time.sleep(0.005)

        if len(received) != 100:
            missing = sorted(set(expected) - set(received))
            raise RuntimeError(f"Round-trip incomplete: received {len(received)}/100 missing={missing[:10]}")

        if cli_proc.poll() is not None or srv_proc.poll() is not None:
            raise RuntimeError("Client or server exited unexpectedly after E2E check")

        st_cli = query_stats(cli_stats_port)
        st_srv = query_stats(srv_stats_port)
        for name, st in (("client", st_cli), ("server", st_srv)):
            if st.get("auth_errors", -1) != 0:
                raise RuntimeError(f"{name} auth_errors != 0: {st}")
            if st.get("malformed", -1) != 0:
                raise RuntimeError(f"{name} malformed != 0: {st}")
            if st.get("delivered", 0) < 100:
                raise RuntimeError(f"{name} delivered < 100: {st}")

        print(
            f"[PASS] E2E round-trip: 100/100 intact (50x80B + 50x1000B), "
            f"cli_delivered={st_cli['delivered']} srv_delivered={st_srv['delivered']} "
            f"auth_errors=0 malformed=0"
        )
    finally:
        if app_a is not None:
            app_a.close()
        if app_c is not None:
            app_c.close()
        if up_sock is not None:
            up_sock.close()
        stop_proc(cli_b_proc)
        stop_proc(cli_proc)
        stop_proc(srv_proc)


if __name__ == "__main__":
    main()
