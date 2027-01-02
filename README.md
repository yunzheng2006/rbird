# rbird

**A multi-threaded routing daemon written in Rust that runs your BIRD 2 configuration.**

[![Release](https://img.shields.io/github/v/release/yunzheng2006/rbird)](https://github.com/yunzheng2006/rbird/releases/latest)
[![License: GPL-2.0-or-later](https://img.shields.io/badge/license-GPL--2.0--or--later-blue)](LICENSE)
![Platform: Linux x86_64](https://img.shields.io/badge/platform-Linux%20x86__64-lightgrey)

English | [简体中文](README.zh-CN.md)

rbird reads the same `bird.conf`, answers the same `birdc`, and is tested side by side against BIRD 2.17.5. Full-table work no longer holds up your OSPF and BFD neighbours.

## Why rbird

- **Your configuration stays.** Same syntax, same filters, same control protocol. The stock `birdc` connects to it. An option it does not support is an error with a line number, never silently ignored.
- **Neighbours stay up under load.** OSPF and BFD run on dedicated high-priority threads, apart from table work.
- **Safer changes.** `configure plan` shows which sessions restart and how many routes each peer gains or loses. `configure commit` rolls back by itself unless you confirm. `configure rollback` returns to a saved version.
- **Built for small machines.** Overload protection slows reading down before memory runs out. By default no route is dropped and no session is closed.
- **Origin validation from the first minute.** Routes that arrive before the ROA table is complete are checked again once it is.

## Install

Download the archive from [Releases](https://github.com/yunzheng2006/rbird/releases/latest), then:

```sh
sha256sum -c --ignore-missing SHA256SUMS
tar xzf rbird-0.3.2-linux-x86_64.tar.gz
cd rbird-0.3.2-linux-x86_64
sudo install -m 755 rbird birdc /usr/local/sbin/
```

Requires Linux on x86_64 with glibc 2.35 or newer. RPKI over SSH also needs the system `libssh`; nothing else does.

## Quick start

Check an existing BIRD configuration. This starts nothing:

```sh
rbird -p -c /etc/bird/bird.conf
```

Run it in the foreground (stop BIRD first: both use the same control socket and kernel routes):

```sh
sudo rbird -f -c /etc/bird/bird.conf
sudo birdc show protocols
```

No configuration yet? Start from [`examples/bird.conf`](examples/bird.conf).

To change the configuration with a way back:

```text
birdc configure plan               # what would change; prints a plan number
birdc configure commit 1           # apply; reverts in 300 s unless confirmed
birdc configure confirm            # keep it
birdc configure rollback           # or go back to the previous version
```

## What is supported

| Area | Supported |
|---|---|
| BGP | IPv4 / IPv6, route reflection, route server, add-path, graceful and long-lived graceful restart, dynamic neighbours, TCP MD5, flowspec, labelled unicast, VPNv4 / VPNv6 |
| IGP | OSPFv2, OSPFv3, BFD |
| RPKI | RTR versions 0 to 2 over TCP or SSH, ROA and ASPA |
| MPLS | Label domains and tables, static label routes, kernel label routes, L3VPN |
| Other | static, direct, kernel, pipe, VRF, MRT dumps, the BIRD filter language |
| **Not supported** | RIP, Babel, RAdv, BMP, Perf, Aggregator, EVPN, VPN multicast, LDP, OSPF virtual links, TCP-AO |

Full list and intentional differences: [docs/compatibility.md](docs/compatibility.md).

## Performance

Compared with BIRD 2.17.5 under full IPv4 and IPv6 tables, on production routers and lab machines, with earlier rbird builds:

| | BIRD 2.17.5 | rbird |
|---|---|---|
| Start until the kernel tables are complete (three comparisons) | 42 to 64 s | 24 to 45 s |
| Resident memory with full tables (two comparisons) | 359 to 442 MB | 214 to 253 MB |

Not everything is faster: when little is changing, rbird can use up to 1.3 times the CPU of BIRD, and listing an entire full table takes about twice as long.

## Status

rbird is young. 0.3.1 carries production traffic on a few full-table routers. **0.3.2 adds fixes on top of it and has passed the comparison tests, but has not run in production yet.** Try it on a router you can afford to lose, and keep BIRD installed: going back means stopping one and starting the other. In our full-table tests, going back with graceful restart interrupted some forwarded traffic for 1 to 6 seconds.

## Documentation

- [Configuration and tuning](docs/configuration.md): command line, `rbird.limits`, plan and commit
- [Compatibility with BIRD](docs/compatibility.md): what differs, what is missing
- [Changelog](CHANGELOG.md)
- [Developer notes](docs/DESIGN.md) (in Chinese)

## Build from source

Needs Git, a C toolchain and [rustup](https://rustup.rs); the exact Rust version is pinned in `rust-toolchain.toml`.

```sh
git clone https://github.com/yunzheng2006/rbird.git
cd rbird
tools/release.sh        # writes target/formal/release/{rbird,birdc}
```

The script refuses to build from a modified checkout and prints the SHA-256 of both programs. `cargo test --workspace` runs the unit tests. The side-by-side tests need a dedicated virtual machine; **do not run them on a router**.

## Contributing

Bug reports are welcome. Please include `rbird --version`, the smallest configuration that shows the problem, and what BIRD does with the same input. Remove passwords and real addresses first.

## License

[GPL-2.0-or-later](LICENSE). rbird follows the behaviour, and in places the algorithms, of the [BIRD Internet Routing Daemon](https://bird.nic.cz/), copyright its authors and also under the GPL. rbird is an independent project and is not affiliated with CZ.NIC.
