"""`configure timeout` 的倒计时被一份坏配置取消之后:新版本留下,重启也不退回。"""

COVERS = []
EMPTY_OK = {
    "命令:重启后新路由还在": "记的是应答码,0 是查到了,没有这条是 8001",
    "SIGHUP:重启后新路由还在": "记的是应答码,0 是查到了,没有这条是 8001",
}
BASE = """
log "log" all;
router id 192.0.2.1;
protocol device {}
protocol static s { ipv4; route 198.51.100.0/24 unreachable; %s }
"""
NEW = BASE % "route 203.0.113.0/24 unreachable;"
MUTATE = ("198.51.100.0/24", "198.51.101.0/24")


def run(t):
    from lab import wait_until

    n = t.lab.node("a")
    d = t.dut(n, BASE % "")
    for how in ("命令", "SIGHUP"):
        d.write(BASE % "")
        d("configure")
        d.write(NEW)
        t.rec(f"{how}:带时限", d("configure timeout 60").code)
        d.write("rubbish")
        if how == "命令":
            t.rec(f"{how}:坏配置", d("configure").code)
        else:
            k = d.log().count("SIGHUP")
            import signal
            d.signal(signal.SIGHUP)
            wait_until("收到 SIGHUP", lambda: d.log().count("SIGHUP") > k)
        t.cmd(d, "configure confirm")
        t.cmd(d, "configure status")
        d.write(NEW)
        d.kill()
        wait_until("没了", lambda: d.pid() is None)
        d.start()
        t.rec(f"{how}:重启后新路由还在", d("show route 203.0.113.0/24").code)
