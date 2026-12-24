"""开了 import table 时改导入过滤器:包一层 refilter.py --import-table,记录完成时间并与 t.rec() 存下。

共用场版:少量路由(5 万条)、2 核、1 轮,只验证功能正确;性能用 VM1 单独跑 refilter.py。
refilter.py 自建 Lab 和 cgroup,本用例只启动子进程、读结果 JSON。
"""
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

# 与 RIB-017 有关,但还不算覆盖:缺与官方同机对比(≤ 1.2 倍)、1 与 4 核、被抢占。补齐后再写回编号
COVERS = []
HERE = os.path.dirname(os.path.abspath(__file__))


def run(t):
    out = os.path.join(t.lab.dir, "refilter.json")
    cmd = [sys.executable, "-B", os.path.join(HERE, "refilter.py"),
           "--impl", "rbird", "--routes", "50000", "--cpus", "2",
           "--import-table", "--rounds", "1", "--json", out]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    t.rec("refilter --import-table 退出码", p.returncode)
    if p.returncode != 0:
        t.rec("refilter 标准输出", p.stdout[-2000:])
        t.rec("refilter 标准错误", p.stderr[-2000:])
        raise AssertionError(f"refilter.py --import-table 退出 {p.returncode}:\n{p.stdout[-1500:]}\n{p.stderr[-500:]}")
    with open(out) as f:
        r = json.load(f)
    # 输出格式:{"impl":..., "cpus":..., "table":true, "runs":[{"改":"导入","秒":...,"CPU 秒":...}, ...], "levels":[...]}
    t.rec("import-table 标志", r.get("table"))
    assert r.get("table"), "refilter.py 没开 import-table"
    runs = r.get("runs", [])
    t.rec("改过滤器的轮数", len(runs))
    assert runs, "runs 为空"
    for i, rn in enumerate(runs):
        t.rec(f"第 {i + 1} 轮({rn['改']}):用时", rn["秒"])
        t.rec(f"第 {i + 1} 轮({rn['改']}):CPU 秒", rn["CPU 秒"])
        assert rn["秒"] is not None, f"第 {i + 1} 轮 180 秒没完"
    # 至少有一轮是"导入"
    imp = [rn for rn in runs if rn["改"] == "导入"]
    t.rec("导入轮数", len(imp))
    assert imp, f"结果里没有'导入'轮:{[rn['改'] for rn in runs]}"
