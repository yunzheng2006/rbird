"""OSPFv2 / v3:邻居、接口、拓扑、状态、数据库、路由来源与度量、等价多路径、内核。"""
import os
import socket
import struct
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from ospfnet import *  # noqa: E402, F403

from common import exits  # noqa: E402

COVERS = ["OSPF-001", "OSPF-003", "OSPF-004", "OSPF-005", "OSPF-008", "OSPF-009", "OSPF-010", "OSPF-014", "OSPF-016", "CMD-045", "CMD-046", "CMD-047", "CMD-048", "FLT-016"]
MUTATE = ("cost 20;", "cost 21;")


def _parse_ospf_hellos(pcap_path):
    """从 pcap 文件提取 OSPFv2 Hello 包的源 IP 和 Network Mask 字段。

    返回 [(src_ip, network_mask), ...]
    pcap 格式:全局头(24)+记录(16+数据),链路层=Ethernet(14)。
    """
    result = []
    try:
        with open(pcap_path, "rb") as f:
            hdr = f.read(24)
            if len(hdr) < 24:
                return result
            raw_magic = hdr[:4]
            if raw_magic == b'\xd4\xc3\xb2\xa1':
                pfx = "<"   # 小端
            elif raw_magic == b'\xa1\xb2\xc3\xd4':
                pfx = ">"   # 大端
            else:
                return result  # 非 pcap 格式
            while True:
                rec = f.read(16)
                if len(rec) < 16:
                    break
                incl_len = struct.unpack(f"{pfx}I", rec[8:12])[0]
                pkt = f.read(incl_len)
                if len(pkt) < incl_len:
                    break
                # Ethernet(14) + IP(>=20) + OSPF header(24) + Hello mask(4)
                if len(pkt) < 14 + 20 + 24 + 4:
                    continue
                ip_start = 14
                ver_ihl = pkt[ip_start]
                if (ver_ihl >> 4) != 4:
                    continue
                ihl = (ver_ihl & 0x0f) * 4
                if pkt[ip_start + 9] != 89:  # 不是 OSPF
                    continue
                src_ip = socket.inet_ntoa(pkt[ip_start + 12:ip_start + 16])
                ospf_start = ip_start + ihl
                if len(pkt) < ospf_start + 24 + 4:
                    continue
                ospf_ver = pkt[ospf_start]
                ospf_type = pkt[ospf_start + 1]
                if ospf_ver != 2 or ospf_type != 1:  # 只要 OSPFv2 Hello
                    continue
                hello_start = ospf_start + 24
                mask = socket.inet_ntoa(pkt[hello_start:hello_start + 4])
                result.append((src_ip, mask))
    except (FileNotFoundError, struct.error):
        pass
    return result


def _ospf003(t, ns, d, ps):
    """OSPF-003 断言:PTP netmask / address 抓包与 LSA 比对。

    DUT (a) 的 to-b 口配了 ptp netmask yes; ptp address yes;
    对端 b 的 to-a 口是默认(无 ptp netmask / ptp address)。
    两者组成 "一边 yes 一边 no" 的混合,此时邻居仍应到 Full。

    验证:
    1. 抓 Hello 包,记录双方 Network Mask 字段,供 Bird/rbird 逐字节比。
    2. DUT Router-LSA 有 PTP 子网的 stub 链接(ptp address yes 效果),
       通过 show ospf state 检查 stubnet 条目。
    3. 混合配置下两侧邻居都是 Full/PtP。
    """
    a_node = ns["a"]

    # ---- 1. 抓包:OSPF Hello 的 Network Mask 字段 ----
    pcap = f"/tmp/ospf003_{os.getpid()}.pcap"
    cap_log = f"{a_node.dir}/tcpdump_ospf003"
    cap = a_node.ask(op="spawn",
                     argv=["tcpdump", "-i", "to-b", "-w", pcap,
                            "-c", "10", "proto", "ospf"],
                     output=cap_log)
    # Hello 间隔 1 秒;等 4 秒收够双方的包
    time.sleep(4)
    a_node.sh(["kill", str(cap["pid"])], check=False)
    time.sleep(0.5)

    # 读取 pcap(节点内 /tmp → 外面经 /proc/.../root)
    pcap_outside = a_node.path(pcap)
    hellos = _parse_ospf_hellos(pcap_outside)

    # a-b 链路上:a = 192.0.2.5, b = 192.0.2.6
    dut_masks = [m for ip, m in hellos if ip == "192.0.2.5"]
    peer_masks = [m for ip, m in hellos if ip == "192.0.2.6"]

    # 记录 Hello mask 供 Bird/rbird 逐字节比(t.rec 处理差异)
    t.rec("OSPF-003 DUT Hello mask",
          dut_masks[0] if dut_masks else "无 Hello")
    t.rec("OSPF-003 peer Hello mask",
          peer_masks[0] if peer_masks else "无 Hello")

    # 确保确实抓到了 Hello 包
    assert dut_masks, "未抓到 DUT 的 OSPF Hello"
    assert peer_masks, "未抓到 peer 的 OSPF Hello"

    # 一致性:同一端的所有 Hello mask 应相同
    assert all(m == dut_masks[0] for m in dut_masks), \
        f"DUT Hello mask 不一致: {dut_masks}"
    assert all(m == peer_masks[0] for m in peer_masks), \
        f"peer Hello mask 不一致: {peer_masks}"

    # ---- 2. Router-LSA:ptp address yes → 有 stub 子网 ----
    # "show ospf state" 能看到 Router-LSA 展开后的 stubnet 条目。
    # DUT (router-id 192.0.2.1) 配了 ptp address yes,应有:
    #   stubnet 192.0.2.4/30 (to-b 子网)、stubnet 192.0.2.8/30 (to-c 子网)
    state_raw = d("show ospf state core4").text

    def router_section(text, rid):
        """从 show ospf state 输出中提取某 router 的段落。
        顶层 router 条目缩进 1 个 tab,子条目 2 个 tab。
        """
        lines = text.split("\n")
        in_sec = False
        indent = None  # 顶层 router 的缩进
        buf = []
        for ln in lines:
            stripped = ln.lstrip()
            depth = len(ln) - len(stripped)
            if stripped.startswith("router " + rid) and "metric" not in stripped:
                in_sec = True
                indent = depth
                buf = [ln]
            elif in_sec:
                # 同层或更浅的 router 行 → 新段落,结束
                if stripped.startswith("router ") and depth <= indent \
                        and "metric" not in stripped and rid not in stripped:
                    break
                buf.append(ln)
        return "\n".join(buf)

    dut_state = router_section(state_raw, "192.0.2.1")
    peer_state = router_section(state_raw, "192.0.2.2")

    dut_has_stub_b = "stubnet 192.0.2.4/30" in dut_state
    dut_has_stub_c = "stubnet 192.0.2.8/30" in dut_state
    peer_has_stub_a = "stubnet 192.0.2.4/30" in peer_state

    t.rec("OSPF-003 DUT stubnet to-b", dut_has_stub_b)
    t.rec("OSPF-003 DUT stubnet to-c", dut_has_stub_c)
    t.rec("OSPF-003 peer stubnet to-a", peer_has_stub_a)

    # DUT 配了 ptp address yes → 必须有 stub
    assert dut_has_stub_b, "DUT ptp address yes 但 state 无 192.0.2.4/30 stubnet"
    assert dut_has_stub_c, "DUT ptp address yes 但 state 无 192.0.2.8/30 stubnet"

    # 整段做 rec 供 Bird/rbird 逐项比对
    t.rec("OSPF-003 DUT state section", dut_state)
    t.rec("OSPF-003 peer state section", peer_state)

    # ---- 3. 混合配置(一边 yes 一边 no):邻居 Full ----
    nb4 = d("show ospf neighbors core4").text
    t.rec("OSPF-003 混合配置 to-b Full",
          "Full/" in [x for x in nb4.split("\n") if "to-b" in x][0]
          if any("to-b" in x for x in nb4.split("\n")) else False)
    # 对端 b 看 DUT 也应该是 Full
    nb_b = ps["b"]("show ospf neighbors core4").text
    t.rec("OSPF-003 对端 b 看 DUT Full",
          "Full/" in [x for x in nb_b.split("\n") if "to-a" in x][0]
          if any("to-a" in x for x in nb_b.split("\n")) else False)

DUT = head(1) + KERN + """
protocol direct { ipv4; ipv6; interface "edge*"; }
filter imp { if net ~ [ 192.0.2.16/30 ] then reject; accept; }
filter exp { if source = RTS_DEVICE && ifname ~ "edge*" && net.len ~ [ 32, 128 ] then { ospf_metric1 = 10; accept; } reject; }
""" + ospf("a", {"to-b": PTP.format(10) + " ptp netmask yes; ptp address yes;", "to-c": PTP.format(20) + " ptp netmask yes; ptp address yes;", "dmz": "stub; cost 3;"}, imp="filter imp", exp="filter exp")


def run(t):
    ns = build(t)
    ns["a"].dummy("dmz", "203.0.113.1/24", "2001:db8:d::1/64")
    ns["a"].dummy("edge0", "198.18.7.7/32", "198.18.8.1/24", "2001:db8:7::7/128")
    ps = peers(t, ns)
    d = t.dut(ns["a"], DUT)
    settle(t, d, "收敛", lambda: full(d, "core4", 2) and full(d, "core6", 2) and "198.51.101.0/24" in d("show route").text and "2001:db8:101::/48" in d("show route").text)
    _ospf003(t, ns, d, ps)

    # ---- OSPF-005:stubnet P { cost N; } 指令 ----
    # ospf() 配置含 stubnet 198.18.255.1/32 { cost 10; };
    # 应在 Router-LSA state 中出现为 stubnet 198.18.255.1/32 metric 10
    state4 = d("show ospf state core4").text
    t.rec("OSPF-005 loopback stubnet", "stubnet 198.18.255.1/32 metric 10" in state4)
    assert "stubnet 198.18.255.1/32 metric 10" in state4, \
        "stubnet 198.18.255.1/32 { cost 10; } 未出现在 Router-LSA state"
    # 对端能路由到该 stubnet
    b_lo = ps["b"]("show route for 198.18.255.1").text
    t.rec("OSPF-005 b 达 stubnet", "198.18.255.1" in b_lo)

    # ---- OSPF-004:stub 接口宣告网段但不发 Hello ----
    # dmz 配了 stub; cost 3; → 应在 Router-LSA 有 stubnet 203.0.113.0/24 metric 3
    # 且 dmz 不出现在 ospf interface 列表(stub 口不跑 OSPF hello)
    t.rec("OSPF-004 dmz stubnet", "stubnet 203.0.113.0/24 metric 3" in state4)
    assert "stubnet 203.0.113.0/24 metric 3" in state4, \
        "stub 接口 dmz 的 203.0.113.0/24 不在 Router-LSA state 中"
    iface4 = d("show ospf interface core4").text
    t.rec("OSPF-004 dmz 不在 interface", "dmz" not in iface4)

    # ---- OSPF-008:导入/导出过滤器 ----
    # 导入:192.0.2.16/30(b-c 跨链路)被 reject → 不应出现在 DUT 路由表
    rt = d("show route").text
    t.rec("OSPF-008 imp reject 192.0.2.16/30", "192.0.2.16/30" not in rt)
    # 导出:edge0 有 198.18.7.7/32(匹配 /32 → E1 metric 10)
    #       和 198.18.8.1/24(不匹配 net.len ~ [32,128] → 不导出)
    # 检查对端 b 的路由表
    b_rt = ps["b"]("show route").text
    t.rec("OSPF-008 exp 198.18.7.7/32 到 b", "198.18.7.7/32" in b_rt)
    t.rec("OSPF-008 exp 198.18.8.0/24 不到 b", "198.18.8.0/24" not in b_rt)

    for c in ("show ospf neighbors", "show ospf neighbors core4", "show ospf neighbors core6 \"to-b\"", "show ospf interface core4", "show ospf interface core6",
              "show ospf topology core4", "show ospf topology core6", "show ospf topology all core4", "show ospf state core4", "show ospf state all core6",
              "show ospf core4", "show ospf core6", "show route where source != RTS_DEVICE", "show protocols"):
        t.cmd(d, c)
    # 更新条数取决于 LSA 到达的分批,不比那几行
    t.times("协议详情", "\n".join(x for x in d("show protocols all core4").raw.split("\n") if "pdates:" not in x))
    t.routes("路由属性", d("show route all where source != RTS_DEVICE").raw)
    for v in ("core4", "core6"):
        t.rec("数据库 " + v, lsadb(d("show ospf lsadb " + v).raw))
        t.rec("自己的 " + v, lsadb(d("show ospf lsadb self " + v).raw))
    t.rec("内核", ns["a"].routes(3100))
    # 广播口上的 DR / BDR / Other 字样由对端之间看;对端看到的被测节点
    for n, p in ps.items():
        t.routes(f"{n} 的路由", p("show route where source != RTS_DEVICE && source != RTS_STATIC").raw)
    t.rec("b 看 a", "\n".join(x for x in ps["b"]("show ospf neighbors core4").text.split("\n") if "to-a" in x).replace("\t", "|").split("|")[2])
    t.cmd(d, "disable core6")
    exits(t, d, ("show", "ospf", "neighbors"), ("show", "ospf", "topology", "core6"), ("show", "ospf", "neighbors", "nosuch"))
