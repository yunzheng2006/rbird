"""eval roa_check:用 RTR 服务器灌入 ROA 记录后,eval 逐条检验 roa_check 的三种结果;
ROA 更新后再 eval 验证版本失效;show route where roa_check 对拍;
隐式 roa_check(表)、不存在的表名在 eval 里的报错。
"""
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from common import head, link, wait_from  # noqa: E402

COVERS = ["FLT-028", "CMD-051"]
# 变异:把查询的 ASN 换成一定不匹配的值,所有 VALID 都变成 INVALID
MUTATE = ("define V = 64501;", "define V = 64999;")

T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
CONF = head(1) + f"""
define V = 64501;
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

# ROA 数据:第二版 -- 去掉 AS64501 的那条 ROA
# 198.51.100.0/24 AS64501:V1 是 VALID,V2 变成 INVALID(只剩 AS65000 的 ROA 覆盖,ASN 不匹配)
ROAS_V2 = [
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
    lab.wait_until("ROA v4 到齐", lambda: "3 of 3" in d("show route table r4 count").text, 30)
    lab.wait_until("ROA v6 到齐", lambda: "1 of 1" in d("show route table r6 count").text, 10)
    wait_from(d, "up", "198.51.100.0/24")
    time.sleep(1)

    # --- 第一组:eval roa_check 显式写法,逐条求值 ---
    EVAL = [
        # v4 VALID:前缀 198.51.100.0/24 AS64501(V) 匹配 ROA(max_len=24)
        "roa_check(r4, 198.51.100.0/24, V)",
        # v4 VALID:同一前缀的另一条 ROA 也匹配
        "roa_check(r4, 198.51.100.0/24, 65000)",
        # v4 INVALID:前缀 198.51.100.0/24 存在但 ASN 不在任何 ROA 里
        "roa_check(r4, 198.51.100.0/24, 64999)",
        # v4 INVALID:前缀 198.51.101.0/24 max_len=24,来源 AS65010 不匹配
        "roa_check(r4, 198.51.101.0/24, 65010)",
        # v4 UNKNOWN:没有覆盖的前缀
        "roa_check(r4, 203.0.113.0/24, V)",
        # v4 UNKNOWN:空表
        "roa_check(r4empty, 198.51.100.0/24, V)",
        # v6 VALID
        "roa_check(r6, 2001:db8:100::/48, 64502)",
        # v6 INVALID:ASN 不匹配
        "roa_check(r6, 2001:db8:100::/48, 64999)",
        # v6 UNKNOWN:没有覆盖的前缀
        "roa_check(r6, 2001:db8:200::/48, 64502)",
        # max_len 测试:198.51.100.0/24 的 ROA max_len 都是 24,/25 子网超出 -> INVALID
        "roa_check(r4, 198.51.100.128/25, V)",
        # 比较结果(布尔)
        "roa_check(r4, 198.51.100.0/24, V) = ROA_VALID",
        "roa_check(r4, 198.51.100.0/24, 64999) = ROA_INVALID",
        "roa_check(r4, 203.0.113.0/24, V) = ROA_UNKNOWN",
    ]
    t.rec("eval:显式 roa_check", "\n".join(f"{e}  =>  {d('eval ' + e).raw}" for e in EVAL))

    # --- 第二组:eval 里用隐式 roa_check(表) 应该报错(没有路由上下文) ---
    t.rec("eval:隐式 roa_check", d("eval roa_check(r4)").raw)

    # --- 第三组:eval 里用不存在的表名 ---
    t.rec("eval:不存在的表", d("eval roa_check(nosuch, 198.51.100.0/24, V)").raw)

    # --- 第四组:show route where roa_check ---
    t.routes("show route where roa_check", d("show route where roa_check(r4, net, bgp_path.last_nonaggregated) = ROA_VALID").raw)

    # --- 第五组:ROA 更新后 eval 结果跟着变 ---
    # 更新前:198.51.100.0/24 AS64501(V) 是 VALID
    t.rec("更新前", d("eval roa_check(r4, 198.51.100.0/24, V) = ROA_VALID").raw)
    # 更新:撤掉 AS64501 的 ROA,只剩 AS65000 -> 198.51.100.0/24 AS64501 变成 INVALID
    with open(db + ".new", "w") as f:
        json.dump({"serial": 2, "roas": ROAS_V2, "mode": "ok"}, f)
    os.rename(db + ".new", db)
    # 等 ROA 表更新:V1 有 3 条 v4 ROA,V2 只有 2 条
    lab.wait_until("ROA 更新", lambda: "2 of 2" in d("show route table r4 count").text, 30)
    time.sleep(1)
    # 更新后 eval 一次:AS64501(V) 现在应该是 INVALID
    t.rec("更新后", d("eval roa_check(r4, 198.51.100.0/24, V) = ROA_VALID").raw)
    # AS65000 的 ROA 没变,仍然 VALID
    t.rec("更新后:另一条 ROA 不受影响", d("eval roa_check(r4, 198.51.100.0/24, 65000) = ROA_VALID").raw)
