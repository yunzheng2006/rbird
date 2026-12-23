"""edge/* 用例的公用动作:按固定次序起全部会话、把每个视角都记下来。"""
import os
import time

import lab
from edgenet import EXT, INT, base, build, ext_conf, int_conf


class Edge:
    def __init__(self, t, rpki=True):
        self.t = t
        self.n, self.roas = build(t)
        main, files = base(rpki)
        self.main, self.files = main, files
        self.d = t.dut(self.n["a"], main, files=files)
        self.p = {}
        if rpki:
            lab.wait_until("ROA", lambda: "6 of 6" in self.d("show route table r4 count").text + self.d("show route table r6 count").text or "4 of 4" in self.d("show route table r4 count").text, 30)
        # 逐个起:非最优路由的先后取决于谁先到
        for x in (*INT, *EXT):
            self.p[x] = t.peer(self.n[x], int_conf(x) if x in INT else ext_conf(x))
            self.up(x)

    def info(self, name):
        x = next((y.split() for y in self.d("show protocols").text.split("\n") if y.split()[:1] == [name]), [""])
        return x[-1]

    def up(self, x, wait=60):
        for v in (4, 6):
            lab.wait_until(f"{x}_v{v}", lambda: self.info(f"{x}_v{v}") == "Established", wait)
        time.sleep(1.5)

    def converged(self):
        lab.wait_until("OSPF", lambda: self.d("show ospf neighbors core4").text.count("Full/") == 2 and self.d("show ospf neighbors core6").text.count("Full/") == 2, 60)
        self.steady()

    def steady(self, quiet=2.5, limit=60):
        """各视角的条数都不再变。"""
        def view():
            return (self.d("show route table all count").text, *(q("show route count").text for q in self.p.values() if q.pid()), *(len(self.n["a"].routes(x)) for x in (3100, 3101, 3102)))
        last, since, end = None, time.monotonic(), time.monotonic() + limit
        while time.monotonic() - since < quiet and time.monotonic() < end:
            now = view()
            if now != last:
                last, since = now, time.monotonic()
            time.sleep(0.2)

    def snap(self, w, full=True):
        t, d = self.t, self.d
        t.routes(w + ":主表", d("show route all" if full else "show route").raw)
        for x in ("side4", "side6", "exits4", "exits6"):
            t.routes(f"{w}:{x}", d(f"show route table {x} all").raw)
        for x in (3100, 3101, 3102):
            t.rec(f"{w}:内核 {x}", self.n["a"].routes(x))
        for x, q in self.p.items():
            if q.pid():
                for v in (4, 6):
                    t.routes(f"{w}:{x} 收到 v{v}", q(f"show route protocol x{v} all").raw)
        for v in (4, 6):
            t.routes(f"{w}:内部节点看到的 OSPF v{v}", self.p["r2"](f"show route protocol core{v} all").raw)
        t.rec(w + ":协议", "\n".join(" ".join(x.split()[:4] + x.split()[6:]) for x in d("show protocols").text.split("\n")[1:]))

    def write(self, name, text):
        self.d.write(text, name)
        self.files[name] = text

    def configure(self):
        """返回 (应答编号, 重启与重载了哪些)。"""
        import re
        k = len(self.d.log())
        r = self.d("configure")
        lab.wait_until("重配置完成", lambda: self.d("configure status").text.startswith("Daemon is up"), 30)
        time.sleep(0.5)
        return [c for c, _ in r], sorted({x.split("> ", 1)[1] for x in self.d.log()[k:].split("\n") if re.search(r"(Adding|Removing|Restarting|Reloading) ", x)})

    def remove(self, name):
        os.unlink(f"{self.d.dir}/{name}")
        del self.files[name]
