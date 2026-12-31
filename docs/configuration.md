# Configuration and tuning

English | [简体中文](configuration.zh-CN.md)

rbird has two configuration files:

- `bird.conf`: the routing configuration, in BIRD 2 syntax. The [BIRD manual](https://bird.nic.cz/doc/) applies; exceptions are listed in [compatibility.md](compatibility.md).
- `rbird.limits`: optional settings that only rbird has. The defaults suit most routers.

## Command line

The options are those of BIRD:

| Option | Meaning |
|---|---|
| `-c <file>` | Configuration file (default `/etc/bird.conf`) |
| `-p` | Check the configuration and exit |
| `-f` | Stay in the foreground |
| `-d`, `-D <file>` | Debug messages to stderr, or to a file |
| `-s <socket>` | Control socket |
| `-P <file>` | Write a PID file |
| `-u <user>`, `-g <group>` | Drop privileges |
| `-R` | Recover after a graceful restart |
| `-l` | Look for the configuration and the socket in the current directory |

Two are added: `--limits <file>` names the limits file, and `--rbird-version` prints rbird's own version.

## Changing the configuration safely

`birdc configure` works as in BIRD when called from a script. The commands below add a preview and an automatic way back.

| Command | What it does |
|---|---|
| `configure plan ["file"]` | Checks the file, lists affected protocols and how many routes each BGP channel gains or loses, and prints a plan number. Applies nothing |
| `configure commit <n> [timeout <s>]` | Applies plan `n`. Reverts after 300 seconds, or the time you give, unless confirmed |
| `configure [soft] ["file"] -r <s>` | **Since 0.3.1.** Applies at once and reverts after `s` seconds unless confirmed. Short for BIRD's `timeout <s>`; also accepted by `configure commit <n>` |
| `configure confirm [n]` | Keeps the change |
| `configure rollback [version]` | Returns to the last different confirmed version, or to the one you name |
| `configure history` | Lists saved versions |

- `-r` is not in 0.3.0; there, write `timeout <s>`. It always needs a number of at least 1. On the shell command line it works with the `birdc` that comes with rbird. BIRD's own `birdc` takes every `-r` there as its read-only option and the command is refused; use `timeout <s>` with it.
- A plan is tied to the exact content of all files. If any of them changes afterwards, `commit` refuses.
- If the daemon restarts before you confirm, it starts with the last confirmed version, not the file on disk.
- Versions are stored under `/var/lib/rbird`. They may contain session passwords, so the directory is readable by its owner only.
- With `config-mode = strict`, a scripted `configure` and `SIGHUP` are refused; only plan and commit work.

## `rbird.limits`

Put the file next to `bird.conf`, or name it with `--limits`. One `name = value` per line, `#` starts a comment. It is read once, at startup, and a wrong line stops the start with its line number.

Units: `K` `M` `G` for sizes, `us` `ms` `s` `min` for times, `%` for shares.

### Threads

| Setting | Default | Meaning |
|---|---|---|
| `shards` | `1` | Routing table shards, up to 16 |
| `bgp-threads` | `1` | BGP session threads, up to 64 |
| `direct-updates` | `64` | Updates up to this many routes are applied by the session thread itself; `0` always hands over to a shard |
| `realtime` | `yes` | Real-time scheduling for the OSPF and BFD threads |
| `reserve-cores` | `1` | Cores kept free for those threads |
| `worker-nice` | `0` | Nice value of the worker threads |

One of each is right for most routers: small updates then need almost no thread switches. With at least 4 cores and several full tables, or slow filter reloads, try `shards = 2` and `bgp-threads = 2`. Raise both together. On 1 or 2 cores there is nothing to gain, and every shard costs memory.

### Memory and overload

| Setting | Default | Meaning |
|---|---|---|
| `memory-limit` | none | Upper limit. The lowest of this, the cgroup limit and `ram-share` counts |
| `ram-share` | `80%` | Share of physical memory rbird may use |
| `memory-elevated`, `memory-high`, `memory-critical` | `70%`, `85%`, `95%` | Pressure levels; each one slows reading further |
| `memory-stall-some`, `memory-stall-full` | `10%`, `10%` | Kernel memory-stall thresholds |
| `cpu-stall` | `50%` | Kernel CPU-stall threshold |
| `queue-delay-elevated`, `queue-delay-high` | `200ms`, `1s` | Queueing delay thresholds |
| `recover-hold` | `10s` | How long pressure must stay low before the level drops |
| `refuse-new-routes` | `no` | At critical memory, refuse new eBGP prefixes |
| `shed-received-routes` | `no` | Also drop eBGP routes that have an alternative; implies the setting above |
| `dynamic-neighbors` | `1000` | Most sessions created by `neighbor range` |
| `lock-memory` | `critical` | Lock memory of the `critical` threads, `all` of it, or `off` |
| `huge-pages` | `no` | Allow transparent huge pages |

With the two route settings off, rbird never drops a route to save memory. If you turn one on, `show status` says so and counts the missing routes.

### Kernel routes

| Setting | Default | Meaning |
|---|---|---|
| `kernel-share` | `25%` | Share of time spent writing routes while other programs wait for the kernel's routing lock |
| `kernel-batch-time` | `2ms` | Target length of one batch |
| `kernel-gather-time` | `0` | Collect frequent small changes for this long before writing |
| `kernel-lag-warning` | `10s` | Warn when kernel writes fall this far behind |

### Configuration history, validation, crashes

| Setting | Default | Meaning |
|---|---|---|
| `config-mode` | `compat` | `strict` accepts only plan and commit |
| `config-archive` | `yes` | Save versions; `no` disables plan, commit, rollback and history |
| `config-history` | `20` | Versions kept |
| `state-dir` | under `/var/lib/rbird` | Where they are kept |
| `plan-time` | `3000` | Longest time for counting route changes, in milliseconds (no unit) |
| `roa-recheck-memory` | a tenth of available memory | Memory for re-checking routes after the first full ROA load; `0` turns the re-check off |
| `crash-count`, `crash-window` | `3`, `600s` | After this many crashes within the window, start in a more careful mode; `crash-count = 0` disables it. Sending a full table to a peer then takes about 40% longer: `Feed pace: 1/2` in `show status load` slows only the step that reads routes from the table, not packing and sending |

## Watching it

| Command | Shows |
|---|---|
| `show status` | Version, uptime, configuration state |
| `show status load` | Pressure level and its cause, memory, queueing delays, longest stall |
| `show status kernel` | Routes waiting to be written to the kernel, and for how long |

A session that is `Established` does not mean its routes are in the kernel yet. Check `show status kernel` if your scripts depend on that.
