# staywire

`staywire` is a small, dependency-free C11 UDP loss-recovery tunnel for latency-sensitive traffic (such as WireGuard links over lossy Wi-Fi or mobile networks). It uses deterministic Cauchy / Tetrys-2009 sliding-window forward error correction (SW-FEC) over `GF(2^8)` with zero external library dependencies.

## Design Summary

- **Deterministic Cauchy SW-FEC (`GF(2^8)`):** Systematic sliding-window encoding with disjoint Cauchy node sets (`x_i in [128..255]`, `y_j in [0..127]`) and Gauss-Jordan row-reduced elimination on the receiver. End-to-end coding only (no intermediate recoding).
- **Bimodal coding windows:** Small packets (`<= 256 B`) and Large packets (`257-1376 B`) use independent coding windows and compact slot rings (`260 B` vs `1380 B`). Payloads above `1376 B` (up to `1500 B`) pass through as authenticated `PKT_PASSTHROUGH` frames without fragmentation.
- **Repair pacing:** Source packets transmit immediately (`0 ms` delay). Only repair symbols enter the non-blocking pacing queue (`--repair-delay-ms`, default `7` ms literal).
- **OWD standing-queue congestion gating:** 10 Hz feedback beacons carry compact per-bucket loss/gap state and a clock-drift-safe 90 s rolling-minimum one-way delay (OWD) delta. A 400 ms minimum-OWD guard caps redundancy at `2:1` during sustained queue buildup while ignoring transient jitter spikes.
- **Wire authentication:** 24 B header (`4 B` random salt + `12 B` masked header + `8 B` full-packet `SipHash-2-4` MAC) using separate directional masking and MAC subkeys derived from a 32-byte PSK (blocking cross-direction reflection). Any packet failing constant-time authentication is silently dropped (no unauthenticated passthrough).

## Build and Test

### Linux (GCC or Clang)

```sh
make
make test
```

Compiles with `-std=c11 -O2 -Wall -Wextra -Werror`. Produces `build/staywire` and `build/test_swfec`.

### Windows (MSVC)

```powershell
.\scripts\build_windows.ps1 -Test
```

The PowerShell script invokes MSVC with `/std:c11 /O2 /W4 /WX`, links only `ws2_32.lib` and `bcrypt.lib`, and writes `build\staywire.exe` and `build\test_swfec.exe`.

## Quickstart (Wrapping WireGuard)

Generate a shared 32-byte hex PSK (keep it secret on both endpoints):

```sh
openssl rand -hex 32 > staywire.psk
```

Set WireGuard interface `MTU = 1328` so inner WireGuard UDP datagrams stay `<= 1360 B`, keeping outer repair packets at `<= 1414 B` IPv4+UDP (no IP fragmentation on a 1500 B path).

**Server** (listening on public UDP `51830`, forwarding to local WireGuard on `127.0.0.1:51820`):

```sh
./build/staywire \
  --role server \
  --listen 0.0.0.0:51830 \
  --upstream 127.0.0.1:51820 \
  --psk-file staywire.psk
```

**Client on Linux** (local WireGuard `Endpoint = 127.0.0.1:51830`):

```sh
./build/staywire \
  --role client \
  --listen 127.0.0.1:51830 \
  --peer <server_ip>:51830 \
  --psk-file staywire.psk
```

On Windows, pass `--listen <lan_ip>:51830` (and point WireGuard `Endpoint` at `<lan_ip>:51830`) instead of `127.0.0.1`. WireGuardNT binds its outbound socket to the physical adapter via `IP_UNICAST_IF`, which prevents loopback delivery to `127.0.0.1`. In client mode, `--listen <ip:port>` accepts local app datagrams only from `<ip>` or `127.0.0.0/8` (`0.0.0.0` accepts loopback only).

## CLI Options

| Flag | Default | Notes |
|---|---|---|
| `--role client\|server` | `client` | Tunnel endpoint role |
| `--mode <mode>` | `adaptive` | `adaptive`, `swfec_2_1`, `swfec_1_1`, or `passthrough` |
| `--listen <ip:port>` | required | Local UDP bind address (client accepts listen IP or loopback only) |
| `--peer <ip:port>` | client req. | Remote `staywire` server address |
| `--upstream <ip:port>` | server opt. | Local upstream UDP target |
| `--psk-hex <64-hex>` | - | 32-byte PSK as 64 hex chars (or use `--psk-file`) |
| `--psk-file <path>` | - | Path to 32-byte raw or 64-hex-char PSK file |
| `--repair-delay-ms <0..50>` | `7` | Literal repair packet stagger in ms (all modes) |
| `--window <1..64>` | `8` | Sliding coding window size |
| `--expiry-ms <ms>` | `80` | Per-row decoder expiry timeout in ms |
| `--beacon-hz <0..1000>` | `10` | OWD feedback beacon rate (`0` disables) |
| `--stats-bind <ip:port>` | disabled | Optional read-only loopback `127.0.0.0/8` UDP JSON stats (`STATS`) |
| `--ready-stdout` | off | Print one JSON readiness line to stdout after bind |

## Benchmarks vs. Tuned UDPspeeder 20261202.0

Evaluated across 5 isolated Linux `netns` regimes (20 seeds `7001..7020`, shifted `80 Hz` small packets, `1.1 s` burst period, `3.2 mbit` TBF bulk contention in `R3`). Full summary JSON: [`bench/results/fairness_7001_results.json`](bench/results/fairness_7001_results.json).

`UDPspeeder 20261202.0` uses Reed-Solomon FEC with `-k` XOR obfuscation and CRC32 checksumming. We swept 17 tuned `UDPspeeder` configurations across `--mode 0/1`, `--timeout 1/2/8`, `-q 1`, single-step `-f 2:1` / `-f 4:2`, multi-step `-f 1:1,2:1,4:2`, and `-i 10/20`.

Holdout regimes (`HOLDOUT_REGIMES` in [`bench/run_netns_bench.py`](bench/run_netns_bench.py)):

- `R1_calm`: 22 ms OWD (44 ms RTT), 0 ms jitter, `loss gemodel 0.12% 100%` (isolated random drops).
- `R2_wifi_burst`: 24 ms OWD (48 ms RTT), 0 ms jitter, `loss gemodel 1.7% 40%`.
- `R3_bimodal_bulk`: 22 ms OWD (44 ms RTT), 0 ms jitter, `loss gemodel 0.8% 50%`, `tbf rate 3.2mbit burst 3200b limit 20kb` + 2 bulk TCP streams.
- `R4_storm`: 24 ms OWD (48 ms RTT), 0 ms jitter, `loss gemodel 3.5% 32%`.
- `R5_highrtt_jitter_reorder`: 50 ms OWD (100 ms RTT), 12 ms jitter, `reorder 3% 45%`, `loss gemodel 1.1% 55%`.

Composite score `J` averages across `R1..R5`: `wire_overhead_pct + 40 * loss_pct + 5 * max_burst + 0.5 * max(0, p99_ms - raw_p99_ms)` (lower is better). `eff_p99` maps unrecovered drops to `+inf` (`inf` when loss exceeds `1%`).

| Contender | J | Avg Ovh | Avg Loss | Avg Late>50ms | R1 p50 | R3 Late>50ms | eff_p99 (R1/R2/R3/R4/R5, ms) |
|---|---:|---:|---:|---:|---:|---:|---|
| `staywire_adaptive` | 135.27 | 94.35% | 0.31% | 1.32% | 22.30 ms | 1.06% | 22.6 / 107.9 / 73.6 / 176.2 / 79.6 |
| `staywire_2_1_d10` | 159.09 | 95.93% | 0.77% | 1.36% | 22.25 ms | 1.39% | 22.5 / 113.3 / 77.4 / inf / 81.1 |
| `raw_udp` | 174.11 | 9.82% | 3.40% | 0.00% | 22.16 ms | 0.00% | 22.3 / inf / inf / inf / inf |
| `staywire_1_1_d10` | 190.75 | 170.21% | 0.08% | 0.89% | 22.26 ms | 0.78% | 22.5 / 60.6 / 71.2 / 133.7 / 63.4 |
| `speeder_m0_ms_t2_i20` | 214.92 | 114.27% | 1.98% | 5.25% | 34.91 ms | 26.26% | 35.8 / inf / 85.5 / inf / 81.6 |
| `speeder_m0_f2_1_t2_i10` | 232.46 | 114.41% | 2.53% | 2.14% | 29.69 ms | 10.69% | 30.5 / inf / 78.5 / inf / inf |
| `speeder_m1_ms_t2_i10` | 239.69 | 142.30% | 2.08% | 0.03% | 22.25 ms | 0.16% | 22.5 / inf / 71.3 / inf / 61.9 |
| `speeder_m0_f2_1_q1_t2` | 252.49 | 117.34% | 3.09% | 0.00% | 22.30 ms | 0.00% | 22.6 / inf / inf / inf / inf |
| `speeder_m1_f4_2_i10` | 284.60 | 246.37% | 0.63% | 0.15% | 22.25 ms | 0.74% | 22.5 / 43.3 / 71.7 / inf / 62.2 |

Compared with the best `UDPspeeder` configuration (`speeder_m0_ms_t2_i20`, `-f 1:1,2:1,4:2 --mode 0 --timeout 2 -i 20`):

- `-19.9 pp` wire overhead (`94.35%` vs `114.27%`).
- `6.3x` lower unrecovered loss (`0.31%` vs `1.98%`).
- `4.0x` lower `late>50ms` overall (`1.32%` vs `5.25%`), and `1.06%` vs `26.26%` under bulk contention (`R3`).
- No idle hold tax (`22.30 ms` vs `34.91 ms` in `R1`, `+12.6 ms` saved).
- Finite `eff_p99` across all 5 regimes (`staywire_adaptive`) vs `inf` in `R4` for all `17/17` `UDPspeeder` configs (and `inf` in both `R2` and `R4` for `16/17`).

All 21 contenders recorded `0` corrupt packets and `0` IP fragments.

Reproduce (requires Linux root for `netns` and `tc`; `--speederv2-bin` is optional; `--workers N` pins 2 logical CPUs per worker via `taskset`, so lower `--workers` on hosts with fewer than 8 logical CPUs):

```sh
sudo python3 bench/run_netns_bench.py \
  --staywire-bin ./build/staywire \
  --speederv2-bin /path/to/speederv2 \
  --regime-set holdout \
  --preset fairness21 \
  --seeds 7001,7002,7003 \
  --workers 4
```

## Real 60 s 2.4 GHz Wi-Fi Trace Replay

A sanitized 60 s 2.4 GHz 802.11n packet trace (`2067` packets, `34.5 pps`, `3.87%` real loss, max burst `2`, `28.76 ms` base OWD) is included in [`bench/traces/wifi_24ghz_60s.json`](bench/traces/wifi_24ghz_60s.json) with all IPs, hostnames, NIC metadata, SSIDs, and absolute timestamps stripped. Replay uses an `AF_PACKET` blackout/OWD forwarder with zero `netem` qdisc. Results: [`bench/results/wifi_24ghz_60s_replay_results.json`](bench/results/wifi_24ghz_60s_replay_results.json).

| Contender | Loss | Wire Ovh | p50 | p95 | p99 | eff_p99 | Late+Lost>50ms | Corrupt / Frags |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `raw_udp` | 3.92% | 8.95% | 33.65 ms | 71.55 ms | 96.74 ms | inf | 7.31% | 0 / 0 |
| `staywire_adaptive` | 0.24% | 92.45% | 33.97 ms | 75.41 ms | 107.55 ms | 113.37 ms | 4.64% | 0 / 0 |
| `staywire_2_1_d10` | 0.24% | 93.82% | 33.94 ms | 75.52 ms | 107.28 ms | 113.32 ms | 4.79% | 0 / 0 |
| `speeder_m0_ms_t2_i20` | 0.10% | 111.15% | 46.41 ms | 80.33 ms | 106.96 ms | 108.47 ms | 5.42% | 0 / 0 |

`staywire_adaptive` reduces loss by `93.8%` (`3.92%` to `0.24%`) at `+0.32 ms` p50 latency, with the lowest wire overhead (`92.45%`) and lowest `late+lost>50ms` (`4.64%`).

Why `speeder_m0_ms_t2_i20` achieved `0.10%` loss on this trace: at `~29 ms` inter-packet spacing (slower than the `80-100 Hz` synthetic regimes), `UDPspeeder`'s `--timeout 2` with `-f 1:1,2:1,4:2` repeatedly flushed single-packet groups using the `1:1` step. That recovered 3 more packets than `staywire_adaptive`, at the cost of `111.15%` wire overhead and a `+12.8 ms` p50 hold tax over `raw_udp` (`+12.4 ms` over `staywire_adaptive`), pushing `late+lost>50ms` above both `staywire` runs.

Reproduce:

```sh
sudo python3 bench/replay_trace.py \
  --trace-json bench/traces/wifi_24ghz_60s.json \
  --staywire-bin ./build/staywire \
  --speederv2-bin /path/to/speederv2
```

## Scope, Trade-Offs, and Hard Ceilings

- **Scale ceiling:** Single-threaded `select()` loop with scalar `GF(2^8)` arithmetic and up to `16` authenticated peers (`< 2%` CPU at typical `1-50 Mbps` personal or small-team WireGuard rates). It is not designed to be a 10 Gbps carrier concentrator (`epoll` / `io_uring` + SIMD).
- **Related projects:** `catid/serval` (`BSD-3-Clause`, `31` Lean 4 proofs, `4.99-8.30 GB/s` AVX-512/GFNI) is a high-throughput SIMD erasure codec library, and Tambur (NSDI '23) integrates FEC inside video codecs. `staywire` is a standalone L4 UDP proxy that drops in front of existing UDP protocols without changing application code.
- **Shifted-holdout note:** Against 25 per-regime latency, loss, and overhead acceptance targets, `staywire_adaptive` passed `25/25` on the primary `100 Hz / 3.8 mbit` suite (`J=132.84`), and ranked `#1` (`J=131.86`, `23/25`) on a separate 20-seed `80 Hz / 3.2 mbit` holdout run, missing two tight targets by `+0.024%` `R2` loss (`0.274%` vs `0.25%`) and `+0.17 ms` `R2` p99 (`95.17 ms` vs `95.0 ms`). The `J=135.27` figure in [`bench/results/fairness_7001_results.json`](bench/results/fairness_7001_results.json) and the `J=131.86` figure come from two independent 20-seed holdout runs under Linux `tc netem` kernel PRNG variance.
- **Outage limits:** Forward FEC recovers isolated drops and short micro-bursts. It cannot hide sustained `40-150+ ms` physical radio blackouts or upstream link outages; surviving those requires multi-path transport.

## What's New in v0.2.0

- **Windows UDP reset hardening:** `make_udp_socket()` disables both `SIO_UDP_CONNRESET` and `SIO_UDP_NETRESET` via `WSAIoctl` (ignoring `WSAEINVAL` and `WSAEOPNOTSUPP`) and enables non-blocking mode. Receive loops treat `WSAECONNRESET` (`10054`) and `WSAENETRESET` (`10052`) as transient events so ICMP port-unreachable bursts never tear down sockets. Verified with `scripts/test_windows_live.py`.
- **O(1) decoder fast-paths:** When `active_rows == 0` and an arriving `PKT_SOURCE` matches sequential continuity with no open holes, `swfec_decode_packet()` stores directly into the ring buffer and advances the delivered bitmap with 64-bit word shifts instead of touching RREF rows. When an arriving `PKT_REPAIR` has a single missing source symbol in its window, it XOR-cancels known symbols and multiplies by `gf256_inv` directly (cascading into active rows if present). Differential fuzzing in `src/test_swfec.c` confirms identical outputs, stats, and bucket state against full RREF across 2,000 randomized trials.
- **Linux `recvmmsg` / `sendmmsg` batching:** On Linux, RX loops drain up to 32 packets per wakeup with `recvmmsg(..., MSG_DONTWAIT)`. Tick-local TX batches flush packets already due on the current event-loop tick via `sendmmsg` with zero added hold delay, native unequal packet lengths, no GSO, and automatic fallback to `recvfrom`/`sendto` on `ENOSYS` or `EAGAIN`.

## License

MIT. See [`LICENSE`](LICENSE).
