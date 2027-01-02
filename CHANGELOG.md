# Changelog

English | [简体中文](CHANGELOG.zh-CN.md)

Changes a user would notice. For differences from BIRD, see [docs/compatibility.md](docs/compatibility.md).

## 0.3.2 (2027-01-02)

### Changed

- `show route where ...`, `show route export <protocol>` and `show route exported <protocol>` over a full table use much less CPU when few routes match: routes that certainly do not match are skipped before they are copied out of the routing table.
- Routes that could not be kept until the first complete ROA load (not enough memory) are now checked again by asking the peer to send its routes once more, one channel at a time. They count as checked only when the peer marks the beginning and the end of that resend. Otherwise a warning says how many are left.
- Every channel that waits for ROAs writes one log line after the first complete load, also when there was nothing to check again.

### Fixed

- IPv6 kernel routes are no longer reported as `failed` (with `Netlink: File exists` in the log) when they are in fact installed. While other routes come and go, Linux can leave unchanged IPv6 routes out of a table listing. rbird now writes such a route again in place instead of counting it as failed. Forwarding was not affected. Routes without a gateway may still be reported for a short time.

### Known limitations

- Going back from rbird to BIRD with graceful restart interrupted some forwarded traffic for 1 to 6 seconds in our full-table tests.

## 0.3.1 (2027-01-01)

### Added

- `configure -r 60`: apply, then go back after 60 seconds unless you run `configure confirm`. Short for `configure timeout 60`; also works after `soft`, a file name and `configure commit <n>`.

### Fixed

- A peer that resets its connection while its session is paused (rate limited, or the table is busy) no longer makes the I/O thread use a full core.
- When a full table is withdrawn while a peer that holds it has stopped reading, the withdrawals queued per session are now bounded (200,000 announcements and withdrawals together). The rest stay merged in the routing table.
- Updates queued inside rbird are limited by total bytes (64 MB) as well as by count, so many distinct large attributes from a peer no longer grow memory by hundreds of megabytes. Memory used by a past backlog is given back.
- Queues no longer grow with the number of changes when a prefix that covers next hops flaps, or BFD sessions come and go, while the thread that handles them falls behind.
- At most one thread waits for a change to take effect before answering a query.
- `show route export table` is read in batches, so it no longer holds up sending to that peer.

## 0.3.0 (2026-12-30)

First public release.

### Added

- MPLS: `mpls domain`, `mpls table`, `mpls` channels, three label policies, static label routes, label routes in the kernel.
- BGP labelled unicast, VPNv4 and VPNv6; `protocol l3vpn`.
- Flowspec: `flow4` and `flow6` tables, channels and static routes, `validate`, `base table`.
- ASPA: `aspa table`, ASPA records over RTR version 2, `aspa_check`.
- RPKI over SSH (`transport ssh`), using the system `libssh`. Without the library, only protocols that use it report an error.

### Changed: read before upgrading

- **RPKI now starts with the highest version the configuration allows, which is 2.** A server that closes the connection is tried again with the same version before stepping down, so there is one extra connection. Write `max version 1` for the old behaviour.
- Once a full set of ROAs has been received, a silent server no longer causes a lower version to be tried, and a version mismatch no longer clears the ROAs. Between two full `retry` waits there are at most four immediate reconnects.
- On reload, whether a protocol is started or stopped depends only on its current state. Before, a protocol written as `disabled` but enabled by command was restarted when that line was removed.
- BGP no longer sends a withdrawal for a route the peer was never sent. Withdrawals queued for a slow peer are now bounded.
- A channel limit with action `warn` warns once, even if several shards reach it together.
- Control characters received from peers are escaped in the log.

### Improved

- OSPF: when several neighbours request the whole database, they are served in turn. Large databases synchronise much faster on busy machines.
- About 1% fewer instructions when loading or switching tables.

### Known limitations

- If RPKI stepped down to a lower version by guessing and then completed, a reconnect does not try the highest version again. ROAs are not affected; ASPA needs the protocol to be restarted.

## 0.2.0

Not published as a release.

- `direct`, `static`, OSPF and BFD with `vrf` use only the interfaces of that VRF.
- OSPF graceful restart of the local router (`graceful restart yes`).
- `show status`, `--version` and the startup log report the rbird version.
- A BGP session that has just come up is no longer closed when both sides connect at the same time.
- `worker-nice` now defaults to 0.
