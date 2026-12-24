#!/usr/bin/env python3
"""几份程序同时装着全表、同时空闲,比空闲要花多少 CPU。只在专用实验机里跑。

  python3 compat/bench/idle.py <配置目录> <mrt_feed> <数据目录> 名字=程序[@limits] … [--turn 160] [--rounds 1]

每份各占一个核,别的(对端、灌表、本脚本)用剩下的核;每隔 --turn 秒换一次核,转完一圈每份都在每个核上待过一样久。
同一时刻一起量,宿主的忙闲对各份一样,比轮流跑准;装两份同样的官方,它们之差就是这种量法的误差。
总时长要跨过最长的内核扫描间隔。逐秒记在 CPU 上的时间(按线程)、周期、指令、切换次数、系统调用次数。
"""
import argparse
import json
import os
import signal
import statistics
import subprocess
import sys
import tempfile
import time

sys.path[:0] = [os.path.dirname(os.path.abspath(__file__))]
import full  # noqa: E402,F401
import shape  # noqa: E402
import turns  # noqa: E402

EV = ["cycles:u", "cycles:k", "instructions:u", "instructions:k", "context-switches", "raw_syscalls:sys_enter"]


def pin(pid, core):
    for t in os.listdir(f"/proc/{pid}/task"):
        try:
            os.sched_setaffinity(int(t), {core})
        except OSError:
            pass


def main():
    p = argparse.ArgumentParser()
    p.add_argument("conf")
    p.add_argument("feed")
    p.add_argument("data")
    p.add_argument("dut", nargs="+")
    p.add_argument("--turn", type=int, default=160)
    p.add_argument("--rounds", type=int, default=1)
    a = p.parse_args()
    cores = sorted(os.sched_getaffinity(0))
    n = len(a.dut)
    os.sched_setaffinity(0, cores[n:])
    rigs, perf, first = {}, {}, {}
    try:
        for i, x in enumerate(a.dut):
            name, path = x.split("=", 1)
            path, _, limits = path.partition("@")
            r = shape.Rig(argparse.Namespace(conf=a.conf, feed=a.feed, data=a.data, dut=path, set=limits, dump="", keep=""), ["taskset", "-c", str(cores[i])])
            rigs[name], first[name] = r, r.drops()
            r.announce()
            shape.quiet(r.pid)
            r.rate(0)
            print(json.dumps({"up": name, "at": round(time.monotonic(), 1), **shape.rss(r.pid)}), flush=True)
        time.sleep(5)
        names = list(rigs)
        t0 = time.time()
        # 写进文件:写进管道没人读,64 KB 就堵住,后面的全丢
        logs = {k: tempfile.TemporaryFile("w+") for k in rigs}
        for k, r in rigs.items():
            perf[k] = subprocess.Popen(["perf", "stat", "-x", ",", "-I", "1000", "-e", ",".join(EV), "-p", str(r.pid)], stdout=subprocess.DEVNULL, stderr=logs[k])
        rows, mem, last = [], [], {k: turns.cpu(r.pid) for k, r in rigs.items()}
        end = a.turn * n * a.rounds
        for s in range(end):
            if s % a.turn == 0:
                for i, r in enumerate(rigs.values()):
                    pin(r.pid, cores[(i + s // a.turn) % n])
            time.sleep(max(0, t0 + s + 1 - time.time()))
            row = {}
            for k, r in rigs.items():
                now = turns.cpu(r.pid)
                row[k] = {t: round(v - last[k].get(t, 0)) for t, v in now.items() if v > last[k].get(t, 0)}
                last[k] = now
            rows.append(row)
            mem.append({k: shape.rss(r.pid)["VmRSS"] for k, r in rigs.items()})
        hw = {}
        for k, q in perf.items():
            q.send_signal(signal.SIGINT)
            hw[k] = {}
            q.wait()
            logs[k].seek(0)
            for l in logs[k]:
                f = l.split(",")
                if len(f) > 5 and f[1].isdigit():
                    hw[k].setdefault(f[3], []).append((float(f[0]), int(f[1])))
            short = {e: len(hw[k].get(e, [])) for e in EV if len(hw[k].get(e, [])) < end * 0.98}
            if short:
                sys.exit(f"{k} 的计数没记满 {end} 秒:{short}")
        with open(os.environ.get("OUT", "/dev/null"), "w") as f:
            json.dump({"rows": rows, "hw": hw, "rss": mem}, f)
        tot = lambda k: [sum(r[k].values()) for r in rows]
        base = tot(names[0])
        for k in names:
            v = tot(k)
            # 扫描那几秒:比平时高出一大截的
            top = 5 * statistics.median(v) + 20000
            burst = [i for i, x in enumerate(v) if x > top]
            calm = [x for x in v if x <= top]
            c = {e: sum(x for _, x in hw[k].get(e, [])) / end for e in EV}
            th = {}
            for r in rows:
                for t, x in r[k].items():
                    th[t] = th.get(t, 0) + x / end
            print(f"{k}:每秒 {sum(v) / end / 1000:.2f} 毫秒(对 {names[0]} {sum(v) / sum(base):.3f});去掉突发 {statistics.mean(calm) / 1000:.2f};突发 {len(burst)} 秒,在第 {burst[:12]} 秒,共 {sum(v[i] for i in burst) / 1e6:.2f} 秒 CPU")
            print("    每秒", ", ".join(f"{e} {x:.4g}" for e, x in c.items()))
            print(f"    常驻 MiB 开头 {mem[0][k]} 结尾 {mem[-1][k]} 最高 {max(m[k] for m in mem)}")
            print("    各线程微秒/秒", ", ".join(f"{t} {x:.0f}" for t, x in sorted(th.items(), key=lambda x: -x[1])[:9]))
        turns.finish(rigs, first)
    finally:
        for q in perf.values():
            q.poll() is None and q.kill()
        for r in rigs.values():
            r.close()


if __name__ == "__main__":
    main()
