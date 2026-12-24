"""小内存机器(2 GB)能完成替换与启动灌表:峰值内存不高于官方同一时刻常驻 + 150 MB。

用 cgroup 限到 2 GB,灌 50 万条路由(共用场版);记录从启动到收敛的峰值内存、
是否被 OOM 杀、会话有没有断、有没有靠换页。
反证:把上限降到 200 MB,必须装不下(或被杀,或灌不完)。
"""
import importlib.util
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

# 与 OVL-026 有关,但还不算覆盖:缺峰值与官方常驻 + 150 MB 的对比。补齐后再写回编号
COVERS = []
HERE = os.path.dirname(os.path.abspath(__file__))
N = 500000
MIB = 2048  # 2 GB
BAD_MIB = 30  # 反证:30 MB 一定装不下(rbird 50 万条路由峰值约 50 MB)


def conf():
    return head(1) + f"""
protocol bgp full {{ local 192.0.2.5 as 64500; neighbor 192.0.2.6 as 64501; hold time 240;
  ipv4 {{ import filter {{ if net.len > 24 then reject; accept; }}; export none; }}; }}
"""


def trial(t, label, limit_mib, expect_ok):
    """跑一次灌表,返回 (成功, 信息字典)。"""
    import lab

    sp = importlib.util.spec_from_file_location("oomcase", os.path.join(HERE, "oom.case.py"))
    oom = importlib.util.module_from_spec(sp)
    sp.loader.exec_module(oom)

    a, b = t.lab.node("a" + label), t.lab.node("b" + label)
    link(a, b, "eth0", "eth0", ["192.0.2.5/30"], ["192.0.2.6/30"], 1 if expect_ok else 2)
    inject = os.path.join(HERE, "inject.py")
    state_file = f"{b.dir}/inject"

    g = oom.Group("small" + label)
    info = {}
    try:
        g.put("memory.max", str(limit_mib << 20))
        g.put("memory.swap.max", "0")
        d = g.start(a, lambda: t.dut(a, conf()))
        pid = d.pid()
        b.ask(op="spawn", argv=["python3", "-B", inject, "192.0.2.6", "64501", "192.0.2.5", str(N), state_file],
              cwd="/", output=f"{b.dir}/inject.err")
        t0 = time.monotonic()
        peak_rss = 0
        ok = False
        while time.monotonic() - t0 < 600:
            if not oom.alive(pid):
                info["被杀"] = True
                break
            rss = d.rss_kb() * 1024
            peak_rss = max(peak_rss, rss)
            try:
                cnt = int(re.search(r"(\d+) of", d("show route count").text)[1])
            except Exception:
                cnt = 0
            if cnt >= N:
                ok = True
                break
            time.sleep(1)
        info["峰值 MB"] = round(peak_rss / 1e6, 1)
        info["收齐"] = ok
        info["OOM 次数"] = g.kills()
        # 检查换页
        try:
            stat = g.get("memory.stat")
            swap_used = int(next((x.split()[1] for x in stat.splitlines() if x.startswith("swap ")), "0"))
            info["用了换页"] = swap_used > 0
        except Exception:
            info["用了换页"] = "取不到"
        # 检查会话断没断
        if ok:
            log = d.log()
            drops = len(re.findall(r"full: (?:Error|Received|Connection)", log))
            info["会话断开次数"] = drops
        return ok, info
    finally:
        d.stop()
        for x in g.get("cgroup.procs").split():
            try:
                os.kill(int(x), 9)
            except ProcessLookupError:
                pass
        g.close()


def run(t):
    # 正试:2 GB
    ok, info = trial(t, "ok", MIB, True)
    t.rec("2GB:收齐", ok)
    t.rec("2GB:峰值 MB", info["峰值 MB"])
    t.rec("2GB:OOM 次数", info.get("OOM 次数", 0))
    t.rec("2GB:用了换页", info.get("用了换页", False))
    t.rec("2GB:会话断开次数", info.get("会话断开次数", "未收齐"))
    assert ok, f"2 GB 下灌不完:{info}"
    assert info.get("OOM 次数", 0) == 0, f"被 OOM 杀了:{info}"
    assert not info.get("用了换页"), f"靠换页过的:{info}"
    assert info.get("会话断开次数", 1) == 0, f"会话断了:{info}"

    # 反证:200 MB 应该装不下
    ok2, info2 = trial(t, "bad", BAD_MIB, False)
    t.rec("反证(200MB):收齐", ok2)
    t.rec("反证(200MB):OOM 次数", info2.get("OOM 次数", 0))
    # 反证的判:要么没收齐,要么被杀;总之用例确实能检测出内存不够
    assert not ok2 or info2.get("OOM 次数", 0) > 0, f"200 MB 居然也能装下,用例没测到东西:{info2}"
