"""配置提交与回退用例的公用部分。**对 rbird 新命令的写法假设只写在这里**(提案见 docs/requests/spec.md):

- 模式与存档目录在 rbird.limits:`config-mode`、`state-dir`、`config-history`、`plan-time`。
- 拒绝一律应答码 ≥ 8000(官方 birdc 因此以 1 退出),成功 < 8000。
- `configure plan` 的应答里有一行 `Plan <编号>`;宣告增减写成 `会话.通道: +增 -减`,没算完写 `not finished`,
  入过滤器改动的影响不试算,写 `import filter: not counted`,没建立的会话写 `会话.通道: session down`。
- `configure history` 每个版本一行,行首是版本号,行里有 `confirmed` 或 `unconfirmed`,当前版本带 `current`。
- 运行版本与磁盘不一致时有 `differs from`:日志总是写;应答里只在两种情况下加:本次运行中用过新命令,或启动时用的是存档而不是磁盘。
  其余时候输出与 bird 一字不差;进程重启后"用过新命令"不保留。最后一行任何时候都不变。
"""
import os
import re
import shutil

import lab
from common import head

BASE = head() + """
protocol static s1 { ipv4; route 198.51.100.0/24 unreachable; }
"""
V2 = BASE.replace("198.51.100.0/24 unreachable;", "198.51.100.0/24 unreachable; route 203.0.113.0/24 unreachable;")
V3 = BASE.replace("198.51.100.0/24 unreachable;", "198.51.100.0/24 unreachable; route 198.18.3.0/24 unreachable;")
MARK2, MARK3 = "203.0.113.0/24", "198.18.3.0/24"


def need(ok, what):
    if not ok:
        raise AssertionError(what)


class C:
    """被测进程加几个动作。"""

    def __init__(self, t, node, conf, mode="compat", files=None, extra="", **kw):
        self.t = t
        self.d = d = t.dut(node, conf, files={**(files or {}), "rbird.limits": ""}, start=False, **kw)
        self.state = f"{d.dir}/state"
        d.write(f"config-mode = {mode}\nstate-dir = {self.state}\n{extra}", "rbird.limits")
        d.start()

    def ask(self, cmd, ok=True):
        """执行并检查成败;返回应答文字。"""
        r = self.d(cmd)
        need((r.code < 8000) == ok, f"`{cmd}` 应{'成功' if ok else '被拒绝'},得到:{r.raw}")
        return r.text

    def plan(self, conf=None, file=None):
        if conf is not None:
            self.d.write(conf)
        txt = self.ask("configure plan" + (f' "{file}"' if file else ""))
        m = re.search(r"^Plan (\S+)", txt, re.M)
        need(m, f"计划的应答里没有编号:{txt}")
        return m[1], txt

    def commit(self, conf, timeout=None, confirm=False):
        i, _ = self.plan(conf)
        self.ask(f"configure commit {i}" + (f" timeout {timeout}" if timeout else ""))
        if confirm:
            self.ask("configure confirm")
        return i

    def has(self, prefix):
        return self.d(f"show route {prefix}").code != 8001

    def running(self, v2=False, v3=False):
        need(self.has("198.51.100.0/24"), "基本路由不见了")
        need(self.has(MARK2) == v2, f"{MARK2} {'应在' if v2 else '不应在'}")
        need(self.has(MARK3) == v3, f"{MARK3} {'应在' if v3 else '不应在'}")

    def history(self):
        """[(版本号, 整行)]"""
        return [(m[1], ln) for ln in self.ask("configure history").split("\n") if (m := re.match(r"\s*(\S*\d\S*)\s", ln))]

    def wait(self, what, f, timeout=10):
        lab.wait_until(what, f, timeout)

    def crash(self):
        self.d.kill()
        self.wait("进程没了", lambda: self.d.pid() is None)

    def wipe(self):
        """删掉磁盘上的配置(留下 rbird.limits 与存档)。"""
        for f in os.listdir(self.d.dir):
            p = os.path.join(self.d.dir, f)
            if f.endswith(".conf"):
                os.unlink(p)
            elif os.path.isdir(p) and p != self.state:
                shutil.rmtree(p)
