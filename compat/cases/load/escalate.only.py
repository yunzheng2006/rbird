"""负载级别升高时新会话下发不能慢到不合用:触发 Elevated 和 High,看新建会话整表到对端的用时。

共用场版:10 万条路由、2 路,触发 Elevated 或 High(调低阈值);记新建第三路后对端收齐用时。
只跑 rbird(官方没有过载级别概念)。
"""
import importlib.util
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

# 与 OVL-034 有关,但还不算覆盖:缺 100 万条与官方对比、内核写齐、High 与 Critical。补齐后再写回编号
COVERS = []
HERE = os.path.dirname(os.path.abspath(__file__))
N = 100000
# 阈值调低让它进入 elevated 和 high
LIMITS = "memory-elevated = 40%\nmemory-high = 60%\nmemory-critical = 80%\n"
# 吃内存的程序,放进同一个 cgroup
MEMHOG = "import sys,time\nb=bytearray(int(sys.argv[1])<<20)\nfor i in range(0,len(b),4096): b[i]=1\nprint('ok',flush=True)\ninput()\n"


def conf(n):
    peers = ""
    for i in range(n):
        peers += f"protocol bgp s{i} {{ local 192.0.2.1 as 64500; neighbor 192.0.2.{10 + i} as {64510 + i}; hold time 90; ipv4 {{ import all; export none; }}; }}\n"
    return head(1) + peers


def run(t):
    import lab
    import subprocess

    sp = importlib.util.spec_from_file_location("oomcase", os.path.join(HERE, "oom.case.py"))
    oom = importlib.util.module_from_spec(sp)
    sp.loader.exec_module(oom)

    MIB = 512  # cgroup 上限
    a, b = t.lab.node("a"), t.lab.node("b")
    addrs_b = [f"192.0.2.{i}/24" for i in range(10, 14)]
    link(a, b, "eth0", "eth0", ["192.0.2.1/24"], addrs_b, 1)
    inject = os.path.join(HERE, "inject.py")

    g = oom.Group("escalate")
    hold = None
    try:
        g.put("memory.max", str(MIB << 20))
        g.put("memory.swap.max", "0")
        # 先只建两路
        d = g.start(a, lambda: t.dut(a, conf(2), files={"rbird.limits": LIMITS + f"state-dir = {a.dir}/state\n"}))

        for i in range(2):
            sf = f"{b.dir}/inj{i}"
            b.ask(op="spawn", argv=["python3", "-B", inject, f"192.0.2.{10 + i}", str(64510 + i), "192.0.2.1", str(N), sf],
                  cwd="/", output=f"{b.dir}/err{i}")

        lab.wait_until("两路灌满", lambda: int(re.search(r"(\d+) of", d("show route count").text)[1]) >= N, 300)
        time.sleep(3)

        # 记正常状态
        lv = re.search(r"Memory level:\s+(\w+)", d("show status load").text)
        normal_level = lv[1] if lv else "没有"
        t.rec("灌满后级别", normal_level)

        # 加一个吃内存的进程,把级别推到 elevated 或 high
        eat = int(MIB * 0.55)  # 吃掉 55% 的上限(rbird 自用约 20 MB,总计 ~75%,超过 elevated 阈值)
        hold = subprocess.Popen(["python3", "-c", MEMHOG, str(eat)],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                                preexec_fn=lambda: g.put("cgroup.procs", "0"))
        assert hold.stdout.readline().strip() == "ok"
        time.sleep(3)

        lv = re.search(r"Memory level:\s+(\w+)", d("show status load").text)
        stressed_level = lv[1] if lv else "没有"
        t.rec("加压后级别", stressed_level)
        assert stressed_level in ("elevated", "high", "critical"), f"没能把级别推上去:{stressed_level}"

        # 在加压状态下,增加第三路并记录从 enable 到收齐的用时
        d.write(conf(3))
        d("configure")
        sf2 = f"{b.dir}/inj2"
        b.ask(op="spawn", argv=["python3", "-B", inject, "192.0.2.12", "64512", "192.0.2.1", str(N), sf2],
              cwd="/", output=f"{b.dir}/err2")

        def route_count():
            m = re.search(r"(\d+) of", d("show route count protocol s2").text)  # 只数第三路:前两路早已超过 N
            return int(m[1]) if m else 0

        t0 = time.monotonic()
        lab.wait_until("第三路灌满", lambda: route_count() >= N, 300)
        fill_time = time.monotonic() - t0
        t.rec("加压下新会话灌满用时秒", round(fill_time, 1))

        # 检查途中级别确实在加压状态
        levels_seen = set(re.findall(r"Memory level:\s+(\w+)", d("show status load").text))
        t.rec("灌表途中看到的级别", str(sorted(levels_seen)))

        # 检查没被杀、会话没断
        log = d.log()
        t.rec("OOM 次数", g.kills())
        drops = len(re.findall(r"s[012]: (?:Error|Received|Connection)", log))
        t.rec("会话断开次数", drops)
        assert g.kills() == 0, "被 OOM 杀了"
        assert drops == 0, f"会话断了 {drops} 次"
    finally:
        if hold and hold.poll() is None:
            hold.communicate("\n")
        try:
            d.stop()
        except Exception:
            pass
        for x in g.get("cgroup.procs").split():
            try:
                os.kill(int(x), 9)
            except (ProcessLookupError, ValueError):
                pass
        g.close()
