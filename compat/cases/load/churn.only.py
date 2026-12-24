"""内存上限只比稳定占用高约 4% 时,长时间持续改路由不 OOM:包一层 steady.py 的"极端"模式。

共用场版:5 路各 10 万条(共 50 万条),改够 50 万份属性或满 10 分钟;
进程没死、会话没断、最后逐条相同;分片记账一秒最多涨不超过 1 MB。
steady.py 自建 Lab 和 cgroup,本用例只启动子进程、读结果 JSON。
"""
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

# 与 OVL-031 有关,但还不算覆盖:缺官方对照、一份会被杀的程序做反证。补齐后再写回编号
COVERS = []
HERE = os.path.dirname(os.path.abspath(__file__))


def run(t):
    out = os.path.join(t.lab.dir, "churn.json")
    # 极端模式(缺省):上限 = 稳定占用 / 0.96,改路由 150 秒并且换够 50 万份
    cmd = [sys.executable, "-B", os.path.join(HERE, "steady.py"),
           "--peers", "5", "--routes", "100000",
           "--churn", "150", "--swaps", "500000",
           "--json", out]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=1200)
    t.rec("steady.py 退出码", p.returncode)
    # 退出码 2 = 不限内存那一遍就过不了,属于严重错误
    if p.returncode == 2:
        t.rec("steady.py 标准输出(末尾)", p.stdout[-2000:])
        raise AssertionError(f"不限内存就跑不过:{p.stdout[-1000:]}")
    # 退出码 0 或 1 都会写 JSON(1 = 有非关键检查不通过)
    if not os.path.exists(out):
        raise AssertionError(f"steady.py 退出 {p.returncode} 且没有 JSON:\n{p.stdout[-1000:]}")
    with open(out) as f:
        data = json.load(f)
    # steady.py --json 输出格式:  [free, got, ok]
    #   free = 不限内存那一遍的统计
    #   got  = 限内存(贴着危急)那一遍的统计
    #   ok   = 各项判据(布尔值)
    free, got, ok = data[0], data[1], data[2]
    t.rec("不限:收齐秒数", free.get("收齐秒数"))
    t.rec("不限:稳定占用 MB", free.get("稳定占用 MB"))
    t.rec("限内存:收齐秒数", got.get("收齐秒数"))
    t.rec("限内存:稳定占用 MB", got.get("稳定占用 MB"))
    t.rec("限内存:换掉的属性份数", got.get("换掉的属性份数", 0))
    t.rec("限内存:碰到上限次数", got.get("碰到上限次数", "未知"))
    jump = got.get("分片记账最大一跳(MB, 第几秒)", (0, 0))
    t.rec("限内存:分片记账最大一跳 MB", jump[0] if isinstance(jump, (list, tuple)) else jump)

    # 判据:全部不达标项记录下来,但只断言关键项
    failed = [k for k, v in ok.items() if not v]
    t.rec("steady.py 不达标项", failed or "无")
    t.rec("逐条与不限时相同", ok.get("逐条与不限时相同", False))
    t.rec("100 秒内收齐", ok.get("100 秒内收齐", False))
    t.rec("换够了份数", ok.get("换够了份数", False))
    # OVL-031 关键判据:没被杀、收齐了、逐条相同、换够份数、分片不暴涨
    # "一次也没碰到上限"只记不判:steady.py 的极端模式写明可以碰到上限,但碰到时限速必须已经生效
    CRITICAL = {"没被杀", "收齐", "会话没断", "逐条与不限时相同", "换够了份数",
                "分片记账一秒里最多涨 1 MB", "100 秒内收齐", "实测倍数不超过留的 16 倍",
                "限速已经生效", "稳定时落在危急"}
    critical_failed = [k for k in failed if k in CRITICAL]
    assert not critical_failed, f"关键项不达标:{critical_failed}"
