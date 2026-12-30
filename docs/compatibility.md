# Compatibility with BIRD

English | [简体中文](compatibility.zh-CN.md)

The reference is **BIRD 2.17.5**. Each test runs the same scenario on both programs and compares routes, attributes, kernel tables, what the peers receive, and `birdc` output.

## Not supported

Using any of these stops the start with an error and a line number:

- Protocols: RIP, Babel, RAdv, BMP, Perf, Aggregator
- OSPF virtual links
- BGP: TCP-AO, `disable rx`, VPN multicast channels
- MPLS channels in protocols other than static, kernel, BGP and L3VPN
- `ipv6 sadr` and EVPN tables
- `watchdog timeout` other than 0

There is no LDP; BIRD 2 has none either. State dumps by signal are not available.

These options are accepted with a warning and do nothing: `gc threshold`, `gc period`, `debug latency`, `watchdog warning`, `netlink rx buffer`, `setkey`.

## Check these before switching

- **RPKI starts with RTR version 2.** A cache that closes the connection on an unknown version is tried once more, then with a lower version. Write `max version 1` to skip that.
- **RPKI over SSH verifies the server.** If the `remote public key` file is missing or does not contain the server, rbird refuses to connect. BIRD only warns.
- **`-u` without `-g`** switches to the user's own primary group. BIRD stays in the root group. Give `-g` to choose.
- **Password-protected sessions** accept connections only on their own listening address.
- **Dynamic neighbours** are limited to 1000 (`dynamic-neighbors` in `rbird.limits`).
- **`show status`** has one extra line with the rbird version.
- **Established is not installed.** Kernel writes run in their own thread, so a session can be up before its routes are in the kernel. See `show status kernel`.

## Other intentional differences

**Routing**

- After the first complete ROA load, routes received earlier are checked again. Later ROA changes behave as in BIRD.
- When static protocols offer the same prefix with the same preference, the order of declaration decides at startup, with a warning. In BIRD the order of arrival decides.
- A channel limit with action `disable` takes effect even if the session has just gone down by itself.
- With `learn`, a kernel route whose gateway is a local address is learned. BIRD reports an error and skips it.
- While a table is first being sent, cumulative update counters can differ. The numbers of current routes are the same.

**RPKI**

- A host name with several addresses: all are tried (up to 16), not only the first.
- After an unexpected version, ROAs already received are kept rather than cleared.
- Connection failures are logged as warnings.

**Configuration language**

- Syntax errors say `unexpected X` without BIRD's list of expected words. File, line and exit code are the same.
- Functions named like a keyword run normally, with a warning. BIRD silently does nothing.
- A filter that runs far too long is stopped with an error instead of blocking the daemon.

**Control socket**

- A command that is too long gets an error reply; BIRD closes the connection.
- If all query slots are taken and others wait, a client that has not read its output for 30 seconds is disconnected.

**MRT**

- Files are written by a separate thread. If the disk cannot keep up, records are dropped and counted in the log; routing is not affected.

Further detail, in Chinese, is in the [module notes](modules/).
