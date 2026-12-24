#!/usr/bin/env python3
"""用虚构配置(gen.py)跑一种训练负载,被测是带计数的程序(-Cprofile-generate),正常退出时写出计数。

  python3 compat/bench/train/run.py <load|steady|query> <mrt_feed> <数据目录> <被测程序> <计数文件前缀>     只在专用实验机里跑

三种分开跑、分开收,合并时再配分量(build.sh):全表加载的执行次数比零散更新多上百倍,混在一起训练,
占绝大多数时间的零散更新就被淹没了。
- load    灌全表,断线重灌,链路断了再通
- steady  小表,每秒 30、80、500 条各跑一段,再来一小段 5000
- query   灌全表之后的各种查询、重配置、重新加载
"""
import argparse
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..")]
import shape  # noqa: E402  导入时就换进独立的网络命名空间,不是专用实验机直接退出


def calm(r):
    shape.until("OSPF 恢复", r.full, 300)
    shape.until("BGP 恢复", lambda: not r.down(), 300)
    shape.quiet(r.pid)


def again(r, names):
    """这几个对端断开,连回来之后重新把表发一遍。"""
    for k in names:
        with r.feeds[k].cv:
            r.feeds[k].lines.clear()
        r.feeds[k].cmd("drop")
        r.feeds[k].want("dropped")
    for k in names:
        r.feeds[k].want("connected", 120)
        r.feeds[k].cmd("announce")
    calm(r)


def main():
    kind, feed, data, dut, out = sys.argv[1:6]
    conf = tempfile.mkdtemp(prefix="train-")
    subprocess.run([sys.executable, HERE + "/gen.py", conf], check=True)
    a = argparse.Namespace(conf=conf, feed=feed, data=data, dut=dut, set=os.environ.get("TRAIN_SET", ""), dump="", keep="")
    env = (("LLVM_PROFILE_FILE", f"{out}-{kind}.profraw"),)
    r = shape.Rig(a, limit=20000 if kind == "steady" else 0, env=env)
    try:
        r.announce()
        calm(r)
        print("装好", shape.ctl(r.sock, "show route count").strip().split("\n")[-1], flush=True)
        if kind == "load":
            again(r, ["up_v4", "in1_v4"])
            again(r, ["up_v6", "in1_v6", "in2_v4", "in5_v4"])
            for i in ("tun1", "tun5"):
                r.net.d.sh(f"ip link set {i} down; sleep 2; ip link set {i} up")
                calm(r)
        elif kind == "steady":
            sent = lambda: sum(r.feeds[k].count()[2] for k, _ in r.src)
            for rate, secs in ((30, 60), (80, 60), (500, 120), (5000, 10)):
                n = sent()
                r.rate(rate)
                time.sleep(secs)
                if (n := sent() - n) < rate * secs * 0.7:
                    sys.exit(f"要每秒 {rate} 条,{secs} 秒只发了 {n} 条:白训了")
            r.rate(0)
            shape.quiet(r.pid)
        else:
            for c in ("show protocols", "show protocols all", "show route count", "show route for 1.1.1.1 all", "show route 8.8.8.0/24 all", "show route where bgp_path.len > 8 count", "show route protocol in1_v4 count",
                      "show route export up_v4 all", "show route export in1_v4 count", "show ospf neighbors", "show bfd sessions", "show status", "configure soft", "reload in up_v4", "reload out in1_v4"):
                shape.ctl(r.sock, c)
            calm(r)
        if r.dut.poll() is not None:
            sys.exit("被测没了:" + open(r.log).read()[-2000:])
        shape.ctl(r.sock, "down")
        r.dut.wait(120)
        print(kind, "退出码", r.dut.returncode, "计数", os.path.getsize(f"{out}-{kind}.profraw"), flush=True)
    finally:
        r.close()


main()
