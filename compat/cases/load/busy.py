#!/usr/bin/env python3
"""整张表在更新、撤销、灌回、遍历的时候,控制口、OSPF、BFD 不能被拖住(RIB-008)。

  python3 -B compat/cases/load/busy.py [--routes 1000000] [--times 3] [--stall 0.6] bird 名字=程序 …
两路对端各发同一批前缀,第一路胜出;另有一路只收,旁边一个官方邻居跑 OSPF(hello 1 秒、dead 4 秒)和 BFD(100 毫秒 3 次)。
每一遍依次做五件事,做的同时每 50 毫秒敲一次控制口,记从敲下到答完的时间:
  更新   第一路整张表换一遍属性,到只收的那路全部收到
  撤销   关掉第一路,到只收的那路全部换成第二路的
  灌回   再打开第一路,到只收的那路全部换回来
  过滤   `show route where` 把整张表过一遍过滤器
  列出   `show route all` 把整张表列完
不加压力、不写内核。几份程序轮着跑,同一份输入。

判据(每件事分开看):
  1 控制口最慢一次不超过 0.2 秒;官方同场更慢的,不超过官方;
  2 邻居那头看,OSPF、BFD 一次没断;BGP 会话除了第一路那次关掉也没断过;
  3 每件事期间至少敲到 5 次,不然是没测到,不算过。
反证:--stall 0.6 在"更新"途中把被测停住 0.6 秒,必须两条都不过。
独占虚拟机;路由少于 20 万条时每件事太短,多半敲不到 5 次。
"""
import argparse
import json
import os
import re
import signal
import statistics
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "../../harness"), os.path.join(HERE, "..")]
import lab  # noqa: E402
from common import head, link  # noqa: E402

STEPS = ["更新", "撤销", "灌回", "过滤", "列出"]
ASK = ["show status", "show ospf neighbors", "show bfd sessions"]


def igp(k):
    return (
        'protocol bfd { interface "*" { min rx interval 100 ms; min tx interval 100 ms; multiplier 3; }; }\n'
        f"protocol ospf v2 o {{ ipv4 {{ import all; export none; }}; area 0 {{ stubnet 198.18.255.{k}/32 {{ cost 1; }}; "
        'interface "o0" { type ptp; cost 10; hello 1; dead 4; bfd yes; }; }; }\n'
    )


def read(path):
    return json.load(open(path)) if os.path.exists(path) else {}


def once(o, impl, prog):
    os.environ["RBIRD"] = prog
    with lab.Lab() as l:
        a, f, q = l.node("a"), l.node("f"), l.node("p")
        ips = ["192.0.2.10", "192.0.2.11", "192.0.2.12"]
        link(a, f, "f0", "f0", ["192.0.2.1/24"], [x + "/24" for x in ips], 1)
        link(a, q, "o0", "o0", ["198.18.8.1/30"], ["198.18.8.2/30"], 2)
        timers = "hold time 240; connect delay time 1; connect retry time 1; error wait time 1, 2;"
        conf = head(1) + igp(1)
        conf += "".join(f"protocol bgp s{i} {{ local 192.0.2.1 as 64500; neighbor {ips[i]} as {64510 + i}; {timers} ipv4 {{ import all; export none; }}; }}\n" for i in range(2))
        conf += f"protocol bgp out {{ local 192.0.2.1 as 64500; neighbor {ips[2]} as 64600; {timers} ipv4 {{ import none; export all; }}; }}\n"
        n = q.daemon("bird", head(2) + "debug protocols { events, states };\n" + igp(2))
        d = a.daemon(impl, conf)
        pid = d.pid()
        states, out = [f"{f.dir}/s{i}" for i in range(2)], f"{f.dir}/out"
        swap = ["python3", "-B", os.path.join(HERE, "swap.py")]
        for i, s in enumerate(states):
            f.ask(op="spawn", argv=[*swap, "sender", ips[i], str(64510 + i), "192.0.2.1", str(o.routes), s], cwd="/", output=f"{f.dir}/err{i}")
        lab.wait_until("邻居", lambda: "Full/" in n("show ospf neighbors").text and "Up" in n("show bfd sessions").text, 60)
        f.ask(op="spawn", argv=[*swap, "receiver", ips[2], "64600", "192.0.2.1", str(o.routes), out], cwd="/", output=f"{f.dir}/errout")
        lab.wait_until("装好表", lambda: all(read(s).get("ready") == 1 for s in states) and "0" in read(out), 300, 0.1)
        time.sleep(3)

        def step(do, done):
            """做一件事,同时敲控制口;返回用时和每次的应答时间。"""
            slow, over, err = [], threading.Event(), []

            def knock():
                k = 0
                while not over.is_set():
                    t = time.monotonic()
                    try:
                        d(ASK[k % len(ASK)])
                    except Exception as e:  # noqa: BLE001 答不上来就是不过,不能让线程悄悄没了
                        err.append(repr(e)[:200])
                        return
                    slow.append(time.monotonic() - t)
                    k += 1
                    over.wait(0.05)

            mark = len(n.log())
            w = threading.Thread(target=knock)
            w.start()
            t = time.monotonic()
            try:
                do()
                if done:
                    lab.wait_until("做完", lambda: done(t), 300, 0.02)
                took = time.monotonic() - t
                # 断线要过了检测时间才报得出来
                time.sleep(0.5)
            finally:
                over.set()
                w.join()
            lost = re.findall(r"BFD session down|changed state from Full|from Full to", n.log()[mark:])
            return {"用时": round(took, 2), "次": len(slow), "中位": round(statistics.median(slow or [0]), 4), "最慢": round(max(slow, default=0), 3), "断": len(lost), "错": err}

        def cmd():
            with open(states[0] + ".cmd.new", "w") as fh:
                fh.write("1")
            os.rename(states[0] + ".cmd.new", states[0] + ".cmd")
            if o.stall and impl == "rbird":
                time.sleep(0.3)
                os.kill(pid, signal.SIGSTOP)
                time.sleep(o.stall)
                os.kill(pid, signal.SIGCONT)

        def query(c):
            # 官方客户端边收边丢;输出几百 MB,不能攒在内存里
            r = a.ask(op="run", argv=["sh", "-c", f'"$0" -s "$1" "$2" | tail -c 200', lab.BIRDC, d.sock, c], timeout=300, cwd="/")
            if r["rc"] or not r["out"].strip():
                raise lab.Fail(f"{c}: {r}")

        since = lambda k: lambda t: read(out).get(k, 0) > t
        res = {
            "更新": step(cmd, since("1")),
            "撤销": step(lambda: d("disable s0"), since("-1")),
            "灌回": step(lambda: d("enable s0"), since("1")),
            "过滤": step(lambda: query("show route where bgp_path.len > 4 && bgp_community ~ [(65010, 7)]"), None),
            "列出": step(lambda: query("show route all"), None),
        }
        # 第一路自己被关过一次;第二路和只收的那路不该断
        text = d("show protocols").text
        res["会话"] = read(states[1]).get("drops") == 0 and read(states[0]).get("drops") == 1 and text.count("Established") == 3
        d.stop(timeout=120)
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--routes", type=int, default=1000000)
    ap.add_argument("--times", type=int, default=3)
    ap.add_argument("--stall", type=float, default=0, help="反证:更新途中把被测停住这么多秒")
    ap.add_argument("progs", nargs="+")
    o = ap.parse_args()
    progs = [("bird", "") if x == "bird" else tuple(x.split("=", 1)) for x in o.progs]
    got, ok = {n: [] for n, _ in progs}, True
    for t in range(o.times):
        for n, p in progs[::-1] if t % 2 else progs:
            try:
                r = once(o, "rbird" if p else "bird", p)
            except lab.Fail as e:
                ok = False
                print(f"第 {t + 1} 遍 {n}:失败 {e}", flush=True)
                continue
            got[n].append(r)
            print(f"第 {t + 1} 遍 {n}", json.dumps(r, ensure_ascii=False), flush=True)
    for n, p in progs:
        if not got[n]:
            continue
        ok &= not p or all(r["会话"] for r in got[n])
        print("达标" if all(r["会话"] for r in got[n]) else "不达标", n, "BGP 会话")
        for s in STEPS:
            rs = [r[s] for r in got[n]]
            top, lost = max(r["最慢"] for r in rs), sum(r["断"] for r in rs)
            ref = max((r[s]["最慢"] for r in got.get("bird", [])), default=0)
            few = min(r["次"] for r in rs) < 5
            good = top <= max(0.2, ref) and not lost and not any(r["错"] for r in rs)
            ok &= not p or good and not few
            print("没测到" if few and good else "达标" if good else "不达标", f"{n} {s}:控制口最慢 {top} 秒,邻居断 {lost} 次,做完中位 {statistics.median(r['用时'] for r in rs)} 秒")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
