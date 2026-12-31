"""`show status load`:没有压力时的内容;受限模式下也能用;原有命令的输出不受影响。"""


def run(t):
    import re

    a = t.lab.node("a")
    d = t.dut(a, 'log "log" all;\nrouter id 192.0.2.1;\nprotocol device {}\nprotocol static s { ipv4; route 198.51.100.0/24 unreachable; }\n')
    import time

    time.sleep(0.6)  # 监视线程每 200 ms 采样一次
    r = d("show status load")
    print(r.raw)
    assert r[0][0] == 30 and r[-1][0] == 0, r.raw
    for w in ("Memory level:", "CPU level:", "Memory:", "Queue delay:", "Route updates:", "Usage:"):
        assert w in r.text, w
    assert re.search(r"Memory level: +normal \(none\)", r.text), r.text
    for w in ("No new routes:", "Routes dropped:", "Incomplete:"):
        assert w not in r.text, w
    s = d.ctl()
    s("restrict")
    assert s("show status load")[-1][0] == 0
    s.close()
    t.rec("平时的 show status load", r.raw)
