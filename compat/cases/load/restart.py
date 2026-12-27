"""反复改一项必须重启会话的设置,量"会话 Established 之后多久内核里有它的路由"。找偶发的漏写。

  python3 -B compat/cases/load/restart.py --impl bird|rbird [--rounds 100] [--jobs 6]
超过 5 秒没出现算漏写,打印现场;全部结束后打印延迟分布。
"""
import argparse
import multiprocessing
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "../../harness"), os.path.join(HERE, "..")]
import lab  # noqa: E402
import reconflib as R  # noqa: E402
from common import every, link  # noqa: E402

WANT = ("198.51.100.0/24", "198.51.101.0/24")


def job(a):
    impl, rounds, no = a
    strip = lambda x: "\n".join(y for y in x.split("\n") if not y.startswith(("protocol bfd", "protocol ospf")))
    base = "debug protocols { states, events };\n" + strip(R.CONF)
    lat, bad = [], []
    with lab.Lab() as l:
        x, y = l.node("a"), l.node("b")
        link(x, y, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"], 1)
        link(x, y, "eth1", "eth1", ["192.0.2.5/30"], ["192.0.2.6/30"], 2)
        x.dummy("dum0", "198.18.1.1/24")
        d = x.daemon(impl, base)
        y.daemon("bird", strip(R.PEER))
        here = lambda: every(WANT, lambda w: w in x.routes(3100), len(WANT))
        lab.wait_until("初始", here, 40)
        for i in range(rounds):
            n = len(d.log())
            d.write(base.replace(R.UP, R.UP + "error forget time 100; ") if i % 2 == 0 else base)
            d("configure")
            lab.wait_until("重启", lambda: "Restarting protocol up" in d.log()[n:], 10, 0.01)
            time.sleep(0.05)
            lab.wait_until("会话", lambda: d("show protocols up").text.rstrip().endswith("Established"), 40, 0.01)
            t0 = time.monotonic()
            asked = d("show protocols up").code == 0 and time.monotonic() - t0
            while not here() and time.monotonic() - t0 < 5:
                time.sleep(0.01)
            t1 = time.monotonic() - t0
            lat.append(t1)
            if t1 > 0.3:
                print(f"第 {no} 组第 {i} 轮:会话 Established 后 {t1:.2f} 秒内核才有;控制口应答用了 {asked:.3f} 秒", flush=True)
            if t1 >= 5:
                bad.append(f"第 {no} 组第 {i} 轮\n内核:\n{x.routes(3100)}\n表:\n{d('show route all protocol up').raw}\n协议:\n{d('show protocols all up').raw}\n{d('show protocols all k4').raw}\n日志:\n{d.log()[n:]}")
                time.sleep(15)
                bad.append(f"再过 15 秒:{'出现了' if here() else '仍然没有'}")
                break
            time.sleep((i * 7 + no) % 13 / 10)
    return lat, bad


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--impl", required=True)
    ap.add_argument("--rounds", type=int, default=100)
    ap.add_argument("--jobs", type=int, default=6)
    ap.add_argument("--rtnl", action="store_true", help="旁边另一个命名空间反复批量增删 10 万条路由,占住整机共用的内核锁")
    ap.add_argument("--hold", type=int, default=0, metavar="次", help="旁边另一个命名空间里装 50 万条路由再删网卡,每次长时间占住内核锁一回")
    o = ap.parse_args()
    with lab.Lab() as side:
        if o.rtnl:
            # 只用专用表号;节点启动时已核对过不在主命名空间
            gen = "for i in range(100000): print(f'route add blackhole {20 + (i >> 16)}.{i >> 8 & 255}.{i & 255}.0/24 table 3999')"
            side.node("hog").ask(op="spawn", argv=["sh", "-c", f'while :; do python3 -c "{gen}" | ip -batch -; ip route flush table 3999; done'], cwd="/", output="/dev/null")
        if o.hold:
            gen = "print('link add hog0 type dummy'); print('link set hog0 up'); [print(f'route add {20 + (i >> 16)}.{i >> 8 & 255}.{i & 255}.0/24 dev hog0 table 3999') for i in range(500000)]"
            loop = f'for i in $(seq {o.hold}); do python3 -c "{gen}" | ip -batch -; a=$(date +%s.%N); ip link del hog0; b=$(date +%s.%N); echo "删网卡 $(python3 -c "print(round($b-$a,2))") 秒"; done'
            side.node("hold").ask(op="spawn", argv=["sh", "-c", loop], cwd="/", output=f"{side.dir}/hold.log")
        with multiprocessing.Pool(o.jobs, lab.die_with_parent) as p:
            r = p.map(job, [(o.impl, o.rounds, k) for k in range(o.jobs)])
        if o.hold:
            with open(f"{side.dir}/hold.log") as f:
                print("占锁:", " ".join(f.read().split("\n")))
    lat = sorted(x for a, _ in r for x in a)
    bad = [x for _, b in r for x in b]
    print("\n".join(bad))
    print(f"{o.impl}:{len(lat)} 次,漏写 {sum('轮' in b for b in bad)};延迟 中位 {lat[len(lat) // 2]:.3f} 九成 {lat[len(lat) * 9 // 10]:.3f} 最大 {lat[-1]:.3f} 秒;超过半秒 {sum(x > 0.5 for x in lat)} 次")
    sys.exit(bool(bad))
