# Aegis-XDP

A stateful IPv4 ingress firewall and packet rate limiter for Linux, written in Rust using Aya and eBPF/XDP. Aegis-XDP enforces source-IP policies in the kernel receive path while a Tokio-based userspace controller manages rules, configuration, statistics and state reclamation at runtime.

**Rust · Linux · eBPF · XDP · Aya · Tokio**

## Highlights

- Native XDP packet filtering before normal network-stack processing.
- Dynamic IPv4 blocklist and per-source token-bucket rate limiting.
- Live policy updates without recompiling or reattaching the program.
- BPF spinlocks for synchronized token-bucket state and per-CPU traffic counters.
- Bounded state table with a shared fallback limiter when per-source state cannot be acquired.
- Periodic, best-effort reclamation of idle token buckets.
- Interactive CLI for inspecting kernel maps and changing policies.


## Quick Start

Download the precompiled Linux x86_64 binary from the latest release.

chmod +x aegis-xdp-v0.1.0-linux-x86_64
sudo ./aegis-xdp-v0.1.0-linux-x86_64 --iface eth0

Replace eth0 with your network interface. Enter help to view available commands and press Ctrl+C to stop the firewall.

Requirements: Linux x86_64, root privileges, compatible system libraries and native XDP support. No Rust or Cargo installation required.

Compatibility: Tested on Linux 6.19.14+kali-amd64. See the release notes for details.

For checksum verification and installation details, see the release page.

Prefer compiling it yourself? [See Build from Source](#build-and-run).


## Benchmark results

Measured on December 4–5, 2026, using Fedora as the traffic generator and a Kali Linux KVM guest as the firewall host. These are local virtual-network measurements, not physical NIC line-rate claims.

| Metric | Observed result |
|---|---:|
| Cumulative XDP packet count | 290,654,144 |
| Cumulative XDP-visible bytes | 440,005,531,578 (~440 GB) |
| Mean TCP receiver throughput with firewall | 20.39 Gbps |
| Mean TCP receiver throughput with minimal XDP_PASS | 20.32 Gbps |
| Peak trial-average TCP receiver throughput | 20.67 Gbps |
| Mean ICMP RTT with firewall | 399.8 µs |
| ICMP loss under permissive policy | 0 / 5,000 |
| Rate-limit drops across session | 2,849 |
| XDP_ABORTED decisions | 0 |

### Throughput and latency

Five single-stream iperf3 TCP trials per configuration, each with 30 measured seconds and a three-second omitted warm-up. ICMP trials used 1,000 requests each with a requested 10 ms interval. The firewall was configured at 1 billion packets/s with a 1 billion packet burst to avoid intentional throttling during the throughput comparison.

| Trial | No XDP TCP (Gbps) | Minimal XDP TCP (Gbps) | Aegis-XDP TCP (Gbps) | No XDP RTT (µs) | Minimal XDP RTT (µs) | Aegis-XDP RTT (µs) |
|---|---:|---:|---:|---:|---:|---:|
| 1 | 70.43 | 20.2 | 20.46 | 407 | 328 | 405 |
| 2 | 72.08 | 20.0 | 20.49 | 377 | 380 | 397 |
| 3 | 86.54 | 20.2 | 20.19 | 375 | 364 | 410 |
| 4 | 78.22 | 20.7 | 20.67 | 355 | 363 | 388 |
| 5 | 54.33 | 20.5 | 20.11 | 383 | 365 | 399 |
| **Mean** | **72.32** | **20.32** | **20.39** | **379.4** | **360.0** | **399.8** |

| Additional metric | No XDP | Minimal XDP | Aegis-XDP |
|---|---:|---:|---:|
| TCP sender retransmissions (five trials) | 0 | 5,983 | 5,696 |
| ICMP packet loss | 0 / 5,000 | 0 / 5,000 | 0 / 5,000 |

### Control experiment: isolating native XDP attachment overhead

The initial comparison showed a 71.8% reduction in TCP throughput after attaching Aegis-XDP. To investigate whether firewall processing was responsible, a separate control experiment used a minimal native XDP program that only returned `XDP_PASS`, without parsing, map lookups, spinlocks, token-bucket calculations or statistics updates.

```text
Mean TCP receiver throughput (Gbps)
No XDP       | #################################### 72.32
Minimal XDP  | ##########                           20.32
Aegis-XDP    | ##########                           20.39
```

- Native pass-only XDP reduced throughput by approximately 71.9% relative to the no-XDP baseline.
- Full firewall throughput differed from the minimal control by approximately 0.34% (0.07 Gbps), within the observed trial-to-trial variation.
- No firewall drops or aborts were reported during the permissive throughput phase (290,647,663 packets at the recorded snapshot).
- Mean ICMP RTT with the firewall increased by 20.4 µs (5.38%) relative to no XDP.

**Interpretation:** The similar throughput of the minimal and full programs suggests that native XDP attachment and the associated virtual receive path, rather than firewall-specific processing, dominate the observed throughput reduction in this setup. Reported GRO/GSO/TSO settings remained enabled during the original comparison; this does not establish identical internal driver behavior. TCP retransmissions are not equivalent to intentional firewall drops.

The exact virtio driver mechanism has not been established through profiling. These sequential tests do not prove zero incremental firewall overhead, statistical equivalence, or performance on physical NICs. Minimal-control throughput was recorded by iperf3 to one decimal place, so the calculated percentage difference is approximate. Further controlled repetitions and driver profiling would improve attribution.

### Rate enforcement

Three repeated ICMP workloads at a configured 50 packets/s and 50-packet burst:

| Trial | Sent | Replies | ICMP loss | Duration |
|---|---:|---:|---:|---:|
| 1 | 1,000 | 609 | 39.1% | 11.187 s |
| 2 | 1,000 | 608 | 39.2% | 11.169 s |
| 3 | 1,000 | 608 | 39.2% | 11.177 s |

Reply counts differed by only one packet across trials. The aggregate loss was 39.17%. These are end-to-end ICMP observations, not isolated measurements of the kernel's instantaneous rate.

| Additional test | Result |
|---|---|
| Burst workload (10 PPS, 10-packet burst, actual CLI setting) | 59 replies / 508 requests over 4.993 s; 88.39% ICMP loss |
| Live policy changes (10 → 50 → 200 PPS) | 1,458 replies / 2,683 requests over 29.996 s; no program restart |
| Idle state reclamation | Fedora source bucket removed after idle period |
| Map exhaustion | Separately tested with a temporarily reduced one-entry map; shared fallback enforced a restrictive policy |

The live-update transition timestamps were not independently correlated with packet replies. The burst setting above follows the actual CLI transcript rather than the benchmark script's suggested 20-packet burst.

### Test environment

| Component | Configuration |
|---|---|
| CPU | Intel Core i5-13450HX |
| Traffic generator | Fedora host |
| Firewall host | Kali Linux KVM guest, 6 vCPUs, ~3.8 GiB RAM |
| Guest kernel | 6.19.14+kali-amd64 |
| Network | virtio_net, one combined queue |
| XDP attachment | Native / driver mode |
| Tools | iperf3, ping, bpftool, ethtool, mpstat |

CPU and memory monitoring logs were collected; phase-specific utilization figures are not reported here. Multiqueue scaling and physical-network performance remain unverified.

## Architecture

```mermaid
flowchart TD
    A[Incoming Ethernet frame] --> B[Bounds-checked Ethernet / IPv4 parsing]
    B -->|Malformed header| X[XDP_ABORTED]
    B -->|Non-IPv4| P[XDP_PASS]
    B -->|IPv4| C{Source in blocklist?}
    C -->|Yes| D[XDP_DROP]
    C -->|No| E{Acquire source bucket}
    E -->|Success| F[Per-source token bucket]
    E -->|Failure| G[Shared fallback bucket]
    F --> H{Token available?}
    G --> H
    H -->|Yes| P
    H -->|No| D
    P --> S[Per-CPU statistics]
    D --> S
    X --> S
    U[Tokio userspace controller] -.-> M[BPF maps]
    M -.-> C
    M -.-> E
    M -.-> F
    M -.-> G
    S -.-> M
```

The diagram summarizes the normal configured path. Missing configuration currently fails open; failure to obtain the fallback bucket fails closed.

### Kernel data plane

The `no_std` eBPF program validates packet bounds before reading Ethernet and IPv4 headers. It checks the manual blocklist before rate limiting. The final XDP action and packet length are recorded in per-CPU counters.

### Userspace control plane

The Tokio controller loads the embedded eBPF object, initializes maps, attaches the program, handles CLI commands and periodically scans for stale state. Userspace and kernel communicate through BPF maps rather than exchanging every packet.

### BPF map design

| Map | Type | Capacity | Purpose |
|---|---|---:|---|
| `BLOCKLIST` | Hash | 1,024 | Manually blocked IPv4 sources |
| `RATE_LIMIT` | BTF hash | 10,000 | Per-source token buckets with embedded spinlocks |
| `RATE_CONFIG` | Non-preallocated hash | 1 | Whole-value policy replacement and generation |
| `FALLBACK_BUCKET` | BTF array | 1 | Shared synchronized fallback limiter |
| `STATS` | Per-CPU array | 1 per CPU | Traffic and decision counters |

### Token bucket and concurrency

Each source has a 48-byte bucket containing a lock, token balance, monotonic refill timestamp, refill rate, capacity and configuration generation (including padding). Tokens use fixed-point scaling by 10^9 to preserve fractional refill precision without floating-point operations.

Refill and token consumption execute under a BPF spinlock. Concurrent first-packet insertion uses `BPF_NOEXIST` followed by a lookup so competing initializers do not overwrite existing state. Per-CPU statistics avoid a shared global counter on the packet path.

Configuration updates replace the policy value and increment its generation. Existing buckets migrate lazily on subsequent traffic, preserving bounded token balances and preventing older policy snapshots from rolling back newer bucket state.

### Bounded state and reclamation

A regular preallocated hash map bounds per-source state at 10,000 entries. When a bucket cannot be acquired, packets use a shared token bucket rather than bypassing rate enforcement. This bounds aggregate untracked traffic but introduces contention and fairness trade-offs.

Every 10 seconds, userspace checks for idle buckets using synchronized `BPF_F_LOCK` snapshots and rechecks candidates before deletion. Eligible buckets must be idle for at least 60 seconds and long enough to refill. Deletion frees map slots for reuse; it does not necessarily return preallocated memory to the OS.

## Build and run

Requires Linux with native XDP support on the chosen interface, BPF/BTF support, appropriate privileges, Rust and `bpf-linker`.

```bash
rustup toolchain install stable
rustup toolchain install nightly --component rust-src
cargo install bpf-linker
cargo build --release
sudo ./target/release/aegis-xdp --iface eth0
```

The workspace build scripts compile and embed the eBPF program. Replace `eth0` with your interface. Use a local test console to avoid blocking a remote management connection. On memory-constrained VMs, use `cargo build --release -j 2`.

### Interactive CLI

| Command | Description |
|---|---|
| `block <ip>` | Block a source IPv4 address (`add` alias) |
| `unblock <ip>` | Remove a rule (`remove` alias) |
| `list` | List blocked addresses directly from the kernel map |
| `rate <pps> <burst>` | Update rate and burst capacity live |
| `config` | Display active policy and generation |
| `stats` | Aggregate per-CPU counters and drop reasons |
| `buckets` | Inspect source state, tokens and idle time |
| `status` | Display policy and approximate map occupancy |
| `help` | Show commands |

Example:

```text
rate 50 50
block 192.168.122.10
list
stats
unblock 192.168.122.10
config
```

Default policy: 100 packets/s, 100-packet burst and an empty manual blocklist. State is in-memory and resets on normal restart. Stop the controller with Ctrl+C.

## Repository structure

```text
Aegis-XDP/
├── aegis-xdp/                 # Userspace controller
│   ├── build.rs
│   └── src/
│       ├── main.rs
│       ├── cli.rs
│       ├── blocklist.rs
│       ├── config.rs
│       ├── cleanup.rs
│       ├── clock.rs
│       └── stats.rs
├── aegis-xdp-ebpf/            # Kernel data plane
│   ├── build.rs
│   └── src/
│       ├── main.rs            # Maps and XDP entry point
│       ├── lib.rs
│       ├── packet.rs
│       ├── rate_limit.rs
│       └── stats.rs
├── aegis-xdp-common/          # Shared map layouts
│   └── src/lib.rs
├── Cargo.toml
└── Cargo.lock
```

## Reproducing the benchmarks

Use two test endpoints (the original setup used a Fedora host and Kali VM). Install `iperf3`, `sysstat`, `ethtool`, `bpftool` on the guest and `iperf3`, `sysstat`, `iputils` on the traffic generator as appropriate. Start `iperf3 -s` on the guest, then run from the generator:

```bash
iperf3 -c 192.168.122.2 -t 30 -O 3 -J
ping -n -c 1000 -i 0.01 192.168.122.2
```

Repeat five times under each of three conditions: no XDP attached, a minimal native XDP program returning only `XDP_PASS`, and Aegis-XDP with the permissive firewall policy. Attach only one program at a time and keep the interface, traffic direction, trial duration and host workload consistent. Record attachment mode (`sudo bpftool net show`), offload settings (`sudo ethtool -k eth0`), CPU utilization (`mpstat -P ALL 1`) and firewall counters before and after each phase. For enforcement, configure `rate 50 50` and repeat the ICMP workload three times. Restore the normal policy after testing.

## Known limitations and future work

- IPv4 ingress only; IPv6 and VLAN-tagged frames bypass IPv4 policy inspection.
- Cleanup is best-effort, not atomic against concurrent packet updates. Older-generation idle buckets can remain indefinitely until touched; this was observed in the benchmark session.
- The shared fallback does not guarantee fairness between untracked sources. Fallback hits represent acquisition failures, not exclusively map exhaustion.
- Missing configuration fails open. Global statistics and occupancy are not atomic snapshots; scans can delay CLI handling.
- A single receive queue limits concurrency validation. Multicore scalability, physical NIC throughput and detailed attribution of native XDP overhead require further testing. The pass-only control provides an initial comparison, not a precise measurement of incremental firewall cost.
- This is an experimental systems engineering project, not a production security boundary.

## License

Userspace and shared code: [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE). eBPF code: [MIT](LICENSE-MIT) or [GPL-2.0](LICENSE-GPL2).
