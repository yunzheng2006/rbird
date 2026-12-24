"""大配置的耗时与内存:五万条的前缀集,加上几百个会话各自的过滤器;官方与 rbird 同一份配置轮流跑,取多次里的中位数。

  python3 -B compat/cases/load/bigconf.py [--rounds 5] [--also 另一份 rbird]
判定:`-p`、configure(一字不改 / 改一个过滤器 / 前缀集换一条)、启动、常驻内存(刚起来,和重配置 1、4、10、20、40 次之后),rbird 都不高于官方;耗时在 50 毫秒以内的差别不算。
--also 的那份同场轮流跑,只列数、不判:看这次改动省了多少。
"""
import argparse
import importlib.util
import os
import statistics
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "../../harness"), os.path.join(HERE, "..")]
import lab  # noqa: E402

spec = importlib.util.spec_from_file_location("big", os.path.join(HERE, "../conf/big.case.py"))
B = importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)
SESS = "".join(f"""filter in_{i} {{ if net.len > 24 || bgp_path ~ [= * {64512 + i} * =] then reject; if !(net ~ BIG) then reject; bgp_large_community.add((64500, 7, {i})); accept; }}
filter out_{i} {{ if source = RTS_STATIC then accept; reject; }}
protocol bgp s{i} {{ local 192.0.2.1 as 64500; neighbor 198.18.{i >> 8}.{i & 255} as {65600 + i}; multihop; passive; ipv4 {{ import filter in_{i}; export filter out_{i}; }}; }}
""" for i in range(300))
CONF = B.CONF + SESS
STEPS = [("一字不改", CONF), ("改一个过滤器", CONF.replace("(64500, 7, 5)", "(64500, 8, 5)")), ("前缀集换一条", CONF.replace("define BIG = [ 20.0.0.0/24{24,28}", "define BIG = [ 20.0.0.0/24{24,27}")), ("改回", CONF)]

AGAIN = (1, 4, 10, 20, 40)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=5)
    ap.add_argument("--also")
    o = ap.parse_args()
    got = {"bird": {}, "rbird": {}, **({"also": {}} if o.also else {})}
    mine = os.environ.get("RBIRD")
    if o.also and not mine:
        ap.error("--also 要同时用 RBIRD 指明被测的那份")
    for _ in range(o.rounds):
        for impl in got:
            put = lambda k, v: got[impl].setdefault(k, []).append(v)
            if o.also:
                os.environ["RBIRD"] = o.also if impl == "also" else mine
            with lab.Lab() as l:
                d = l.node("a").daemon("bird" if impl == "bird" else "rbird", CONF, start=False)
                t = time.monotonic()
                subprocess.run([d.bin, "-p", "-c", d.conf_path], check=True, capture_output=True)
                put("-p 秒", time.monotonic() - t)
                t = time.monotonic()
                d.start()
                put("启动 秒", time.monotonic() - t)
                time.sleep(1.5)
                put("内存 MB", d.rss_kb() / 1024)
                for w, text in STEPS:
                    assert w in ("一字不改", "改回") or text != CONF, w
                    d.write(text)
                    t = time.monotonic()
                    d("configure")
                    lab.wait_until("重配置", lambda: d("configure status").text.startswith("Daemon is up"), 60, 0.005)
                    put(f"configure({w}) 秒", time.monotonic() - t)
                    time.sleep(0.5)
                    if w == STEPS[0][0]:
                        put("重配置 1 次后内存 MB", d.rss_kb() / 1024)
                # 接着反复改:停在一个水平,还是一直涨
                for n in range(1, AGAIN[-1] + 1):
                    if n > len(STEPS):
                        d.write(STEPS[(n - 1) % len(STEPS)][1])
                        d("configure")
                        lab.wait_until("重配置", lambda: d("configure status").text.startswith("Daemon is up"), 60, 0.005)
                        time.sleep(0.5)
                    if n in AGAIN[1:]:
                        time.sleep(1)
                        put(f"重配置 {n} 次后内存 MB", d.rss_kb() / 1024)
    bad = 0
    for k in got["bird"]:
        x, y = (statistics.median(got[i][k]) for i in ("bird", "rbird"))
        ok = y <= x + (0.05 if "秒" in k else 0)
        bad += not ok
        diff = f",相差 {(y - x) * 1000:+.0f} 毫秒" if "秒" in k else ""
        print(f"{'达标' if ok else '不达标'} {k}:官方 {x:.3f},rbird {y:.3f}{diff}(各 {o.rounds} 次:{[round(v, 3) for v in got['bird'][k]]} / {[round(v, 3) for v in got['rbird'][k]]})" + (f";另一份 {statistics.median(got['also'][k]):.3f} {[round(v, 3) for v in got['also'][k]]}" if o.also else ""))
    sys.exit(bool(bad))


main()
