"""eval roa_check:用 RTR 服务器灌入 ROA 记录后,eval 逐条检验 roa_check 的三种结果;
ROA 更新后再 eval 验证版本失效;show route where roa_check 对拍;
隐式 roa_check(表)、不存在的表名在 eval 里的报错;
aspa_check 在非测试模式下直接被解析器拒绝。
"""
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from common import head, link, wait_from  # noqa: E402

COVERS = ["FLT-028", "CMD-051"]
MUTATE = ("198.51.100.0/24", "198.51.100.0/25")

T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
CONF = head(1) + f"""
roa4 table r4;
roa6 table r6;
roa4 table r4empty;
protocol rpki rpki1 {{ roa4 {{ table r4; }}; roa6 {{ table r6; }}; remote "192.0.2.2" port 8282; retry 2; refresh 900; expire 172800; }}
protocol bgp up {{
    local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; {T}
    ipv4 {{ import all; export none; }};
}}
"""
PEER = head(2) + f"""
protocol static s4 {{ ipv4;
  route 198.51.100.0/24 unreachable;
  route 198.51.101.0/24 unreachable {{ bgp_path.prepend(65010); }};
}}
protocol bgp d {{ local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; {T} ipv4 {{ import none; export all; }}; }}
"""

# ROA 数据:第一版
#   198.51.100.0/24 max 24 AS64501  -> 对 198.51.100.0/24 AS64501 是 VALID
#   198.51.100.0/24 max 24 AS65000  -> 同一前缀另一条 ROA,ASN 不同
#   198.51.101.0/24 max 24 AS64501  -> 对 198.51.101.0/24 AS65010 是 INVALID(ASN 不匹配)
#   2001:db8:100::/48 max 48 AS64502
ROAS_V1 = [
    ["198.51.100.0/24", 24, 64501],
    ["198.51.100.0/24", 24, 65000],
    ["198.51.101.0/24", 24, 64501],
    ["2001:db8:100::/48", 48, 64502],
]

# ROA 数据:第二版 -- 把 198.51.100.0/24 AS64501 的 max_len 收窄到 23(比前缀本身短 -> 无效)
ROAS_V2 = [
    ["198.51.100.0/24", 23, 64501],
    ["198.51.100.0/24", 24, 65000],
    ["198.51.101.0/24", 24, 64501],
    ["2001:db8:100::/48", 48, 64502],
]


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30", "2001:db8:1::1/64"], ["192.0.2.2/30", "2001:db8:1::2/64"])

    db = f"{b.dir}/db1"
    with open(db, "w") as f:
        json.dump({"serial": 1, "roas": ROAS_V1, "mode": "ok"}, f)
    b.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "../rtr_server.py"), "8282", db, "1", f"{b.dir}/log1"], cwd="/", output=f"{b.dir}/err1")

    d = t.dut(a, CONF)
    t.peer(b, PEER)

    # 等 ROA 和路由都到齐
    lab.wait_until("ROA 到齐", lambda: "3 of 3" in d("show route table r4 count").text, 30)
    lab.wait_until("v6 ROA", lambda: "1 of 1" in d("show route table r6 count").text, 10)
    wait_from(d, "up", "198.51.100.0/24")
    time.sleep(1)

    # --- 第一组:eval roa_check 显式写法,逐条求值 ---
    EVAL = [
        # v4 VALID:前缀 198.51.100.0/24 AS64501 匹配 ROA(max_len=24)
        "roa_check(r4, 198.51.100.0/24, 64501)",
        # v4 VALID:同一前缀的另一条 ROA 也匹配
        "roa_check(r4, 198.51.100.0/24, 65000)",
        # v4 INVALID:前缀 198.51.100.0/24 存在但 ASN 不在任何 ROA 里
        "roa_check(r4, 198.51.100.0/24, 64999)",
        # v4 INVALID:前缀 198.51.101.0/24 max_len=24,来源 AS65010 不匹配
        "roa_check(r4, 198.51.101.0/24, 65010)",
        # v4 UNKNOWN:没有覆盖的前缀
        "roa_check(r4, 203.0.113.0/24, 64501)",
        # v4 UNKNOWN:空表
        "roa_check(r4empty, 198.51.100.0/24, 64501)",
        # v6 VALID
        "roa_check(r6, 2001:db8:100::/48, 64502)",
        # v6 INVALID:ASN 不匹配
        "roa_check(r6, 2001:db8:100::/48, 64999)",
        # v6 UNKNOWN:没有覆盖的前缀
        "roa_check(r6, 2001:db8:200::/48, 64502)",
        # max_len 测试:198.51.100.0/24 的 max_len 是 24,/25 的子网超出 -> INVALID
        "roa_check(r4, 198.51.100.128/25, 64501)",
        # 同前缀多条 ROA:其中一条匹配就是 VALID
        # 198.51.100.0/24 有 AS64501(max24) 和 AS65000(max24),查 AS64501 -> VALID
        "roa_check(r4, 198.51.100.0/24, 64501)",
        # 比较结果
        "roa_check(r4, 198.51.100.0/24, 64501) = ROA_VALID",
        "roa_check(r4, 198.51.100.0/24, 64999) = ROA_INVALID",
        "roa_check(r4, 203.0.113.0/24, 64501) = ROA_UNKNOWN",
    ]
    t.rec("eval:显式 roa_check", "\n".join(f"{e}  =>  {d('eval ' + e).raw}" for e in EVAL))

    # --- 第二组:eval 里用隐式 roa_check(表) 应该报错(没有路由上下文) ---
    t.rec("eval:隐式 roa_check", d("eval roa_check(r4)").raw)

    # --- 第三组:eval 里用不存在的表名 ---
    t.rec("eval:不存在的表", d("eval roa_check(nosuch, 198.51.100.0/24, 64501)").raw)

    # --- 第四组:show route where roa_check ---
    t.routes("show route where roa_check", d("show route where roa_check(r4, net, bgp_path.last_nonaggregated) = ROA_VALID").raw)

    # --- 第五组:ROA 更新后 eval 结果跟着变 ---
    # 更新前:198.51.100.0/24 AS64501 是 VALID
    t.rec("更新前", d("eval roa_check(r4, 198.51.100.0/24, 64501)").raw)
    # 更新:max_len 改成 23,198.51.100.0/24 对 AS64501 变成 INVALID(前缀长度 24 > max_len 23)
    with open(db + ".new", "w") as f:
        json.dump({"serial": 2, "roas": ROAS_V2, "mode": "ok"}, f)
    os.rename(db + ".new", db)
    # 等 ROA 表更新(观察 serial 变化:show route table r4 的内容会变)
    lab.wait_until(
        "ROA 更新",
        lambda: "ROA_VALID" not in d("eval roa_check(r4, 198.51.100.0/24, 64501)").text,
        30,
    )
    t.rec("更新后", d("eval roa_check(r4, 198.51.100.0/24, 64501)").raw)
    # max_len 23 时 AS65000 的 max_len 仍是 24,所以 AS65000 仍然 VALID
    t.rec("更新后:另一条 ROA 不受影响", d("eval roa_check(r4, 198.51.100.0/24, 65000)").raw)

    # --- 第六组:aspa_check 应该在解析时被拒绝 ---
    for expr in ("aspa_check(r4, +empty+, true)", "aspa_check_upstream(r4)", "aspa_check_downstream(r4)"):
        t.rec(f"eval:{expr}", d(f"eval {expr}").raw)
