"""大配置的耗时与内存:两档——首台与五万条。

  python3 -B compat/cases/load/bigconf.py --tier 50k [--rounds 5] [--redproof]
  python3 -B compat/cases/load/bigconf.py --tier first [--scale local/bigconf_scale.py]

三臂:两份官方(甲、乙)加 rbird,每轮打乱次序。甲乙之间量噪声,
rbird 中位不高于甲乙中位的平均即达标。
两档分别判:50k 决定 CFG-010;首台档决定挡不挡首台。
红反证:给 rbird 加固定延时和内存(LD_PRELOAD),逐项确认判红。
"""
import argparse
import hashlib
import importlib.util
import os
import random
import re
import statistics
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "../../harness"), os.path.join(HERE, "..")]
import lab  # noqa: E402
from armcmp import ARMS, verdict as _verdict_fn  # noqa: E402


# ── 工具 ──


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def vmhwm_kb(pid):
    """峰值常驻内存(VmHWM),单位 kB。"""
    with open(f"/proc/{pid}/status") as f:
        m = re.search(r"VmHWM:\s+(\d+)", f.read())
        return int(m[1]) if m else 0


def impl_of(arm):
    return "bird" if arm.startswith("bird") else "rbird"


def _loaded(d):
    """守护程序是否已加载完配置(包括初次启动)。"""
    try:
        return d("configure status").text.startswith("Daemon is up")
    except Exception:
        return False


# ── 50K 配置 ──


def _50k():
    spec_m = importlib.util.spec_from_file_location(
        "big", os.path.join(HERE, "../conf/big.case.py"))
    B = importlib.util.module_from_spec(spec_m)
    spec_m.loader.exec_module(B)
    sess = "".join(
        f"filter in_{i} {{ if net.len > 24 || bgp_path ~ [= * {64512 + i} * =] "
        f"then reject; if !(net ~ BIG) then reject; "
        f"bgp_large_community.add((64500, 7, {i})); accept; }}\n"
        f"filter out_{i} {{ if source = RTS_STATIC then accept; reject; }}\n"
        f"protocol bgp s{i} {{ local 192.0.2.1 as 64500; "
        f"neighbor 198.18.{i >> 8}.{i & 255} as {65600 + i}; multihop; passive; "
        f"ipv4 {{ import filter in_{i}; export filter out_{i}; }}; }}\n"
        for i in range(300))
    base = B.CONF + sess
    steps = [
        ("一字不改", {}),
        ("改过滤器", {"bird.conf": base.replace("(64500, 7, 5)", "(64500, 8, 5)")}),
        ("换前缀", {"bird.conf": base.replace(
            "define BIG = [ 20.0.0.0/24{24,28}",
            "define BIG = [ 20.0.0.0/24{24,27}")}),
        ("改回", {"bird.conf": base}),
    ]
    return base, {}, steps


# ── 首台规模配置(参数化)──


def _first(scale):
    """生成首台规模的脱敏配置(多文件,含 include)。

    scale 字典支持的键(全部可选,缺省是中等规模):
      n_v4_sets, n_v6_sets  — v4/v6 前缀集个数
      max_v4, max_v6        — 最大 v4/v6 集的条数
      total                 — 总条数
      sessions              — BGP 会话数
      protocols             — 总协议数(填充用)
      filters, functions    — 过滤器/函数数
      static_routes         — 静态路由行数
      includes              — include 文件数
    返回 (主配置文本, include文件字典, configure步骤列表)。
    """
    from common import head

    n_v4 = scale.get("n_v4_sets", 8)
    n_v6 = scale.get("n_v6_sets", 8)
    max4 = scale.get("max_v4", 200)
    max6 = scale.get("max_v6", 400)
    tot = scale.get("total", 800)
    n_sess = scale.get("sessions", 12)
    n_filt = scale.get("filters", 24)
    n_func = scale.get("functions", 40)
    n_static = scale.get("static_routes", 50)
    n_protos = scale.get("protocols", 40)

    # ── 前缀集大小分配 ──
    def alloc(n, biggest, budget):
        if n == 0:
            return []
        sizes = [biggest]
        left = budget - biggest
        for i in range(1, n):
            sz = max(1, left // max(1, n - i))
            sizes.append(sz)
            left -= sz
        return sizes

    v4_budget = tot - max6
    if v4_budget < n_v4:
        v4_budget = n_v4
    v4_sizes = alloc(n_v4, max4, v4_budget)
    v6_sizes = alloc(n_v6, max6, tot - sum(v4_sizes))

    rng = random.Random(42)

    # ── 文件 1:defines.conf(前缀集 + 其他定义)──
    def_parts = []
    v4_names, off4 = [], 0
    for i, sz in enumerate(v4_sizes):
        name = f"irr_v4_{i}"
        pfxs = []
        for j in range(sz):
            k = off4 + j
            a, b, c = 20 + (k >> 16), (k >> 8) & 255, k & 255
            tail = rng.choice(["", "+", "{24,26}", "{25,30}"])
            # 头一条的写法定死:"换前缀"那一步改的是它
            pfxs.append(f"{a}.{b}.{c}.0/24" + (tail if k else "{24,28}"))
        off4 += sz
        def_parts.append(f"define {name} = [\n  " + ",\n  ".join(pfxs) + "\n];")
        v4_names.append(name)

    v6_names, off6 = [], 0
    for i, sz in enumerate(v6_sizes):
        name = f"irr_v6_{i}"
        pfxs = []
        for j in range(sz):
            pfxs.append(f"2001:db8:{off6 + j:04x}::/48"
                        + rng.choice(["", "+", "{48,56}", "{48,64}"]))
        off6 += sz
        def_parts.append(f"define {name} = [\n  " + ",\n  ".join(pfxs) + "\n];")
        v6_names.append(name)

    # 额外定义(凑到 scale 给的 define 总数)
    n_extra_def = max(0, scale.get("defines", 20) - n_v4 - n_v6)
    for i in range(n_extra_def):
        def_parts.append(f"define CONST_{i} = {64500 + i};")
    defines_conf = "\n".join(def_parts) + "\n"

    # ── 文件 2:functions.conf ──
    func_parts = []
    for i in range(n_func):
        # 合成函数:检查前缀长度、社区、路径等
        func_parts.append(
            f"function fn_{i}(int x) -> bool\n{{\n"
            f"  int y = x + {i};\n"
            f"  if bgp_path.len > {10 + i % 20} then return false;\n"
            f"  if y > 65535 then return false;\n"
            f"  return true;\n"
            f"}}")
    functions_conf = "\n".join(func_parts) + "\n"

    # ── 文件 3:filters.conf(导入/导出过滤器)──
    filt_parts = []
    made_filts = 0
    for j in range(n_sess):
        v4n = v4_names[j % len(v4_names)] if v4_names else None
        v6n = v6_names[j % len(v6_names)] if v6_names else None
        if v4n:
            filt_parts.append(
                f"filter f_in_{j} {{\n"
                f"  if net.len > 24 then reject;\n"
                f"  if !(net ~ {v4n}) then reject;\n"
                f"  if !fn_{j % n_func}(1) then reject;\n"
                f"  bgp_large_community.add((64500, 1, {j}));\n"
                f"  accept;\n"
                f"}}")
            filt_parts.append(
                f"filter f_out_{j} {{\n"
                f"  if source = RTS_STATIC then accept;\n"
                f"  reject;\n"
                f"}}")
            made_filts += 2
        if v6n:
            filt_parts.append(
                f"filter f6_in_{j} {{\n"
                f"  if net.len > 48 then reject;\n"
                f"  if !(net ~ {v6n}) then reject;\n"
                f"  bgp_large_community.add((64500, 2, {j}));\n"
                f"  accept;\n"
                f"}}")
            filt_parts.append(
                f"filter f6_out_{j} {{\n"
                f"  if source = RTS_STATIC then accept;\n"
                f"  reject;\n"
                f"}}")
            made_filts += 2
    # 凑到目标过滤器数
    for i in range(max(0, n_filt - made_filts)):
        filt_parts.append(
            f"filter f_extra_{i} {{\n"
            f"  if !fn_{i % n_func}(2) then reject;\n"
            f"  accept;\n"
            f"}}")
    filters_conf = "\n".join(filt_parts) + "\n"

    # ── 文件 4:sessions/bgp.conf ──
    bgp_parts = []
    for j in range(n_sess):
        v4n = v4_names[j % len(v4_names)] if v4_names else None
        v6n = v6_names[j % len(v6_names)] if v6_names else None
        asn = 65001 + j
        p = [f"protocol bgp s{j} {{",
             f"  local 192.0.2.1 as 64500;",
             f"  neighbor 198.18.{j >> 8}.{j & 255} as {asn};",
             f"  multihop;",
             f"  passive;",
             f"  hold time 90;"]
        if v4n:
            p.append(f"  ipv4 {{ import filter f_in_{j}; "
                     f"export filter f_out_{j}; }};")
        if v6n:
            p.append(f"  ipv6 {{ import filter f6_in_{j}; "
                     f"export filter f6_out_{j}; }};")
        p.append("}")
        bgp_parts.append("\n".join(p))
    bgp_conf = "\n".join(bgp_parts) + "\n"

    # ── 文件 5:sessions/static.conf ──
    static_parts = []
    # 静态协议,每个含几条 route
    n_st_protos = min(14, n_protos - n_sess - 17)  # 17 = kernel+pipe+direct+ospf+bfd+rpki+device
    if n_st_protos < 1:
        n_st_protos = 1
    per = max(1, n_static // n_st_protos)
    for i in range(n_st_protos):
        routes = " ".join(
            f"route {30 + (k >> 8)}.{k & 255}.0.0/16 unreachable;"
            for k in range(i * per, min((i + 1) * per, n_static)))
        static_parts.append(
            f"protocol static st{i} {{\n"
            f"  ipv4 {{ }};\n"
            f"  {routes}\n"
            f"}}")
    static_conf = "\n".join(static_parts) + "\n"

    # ── 文件 6:sessions/misc.conf(kernel,pipe,direct,ospf,bfd,rpki,device)──
    misc = []
    tbl = scale.get("tables", {"ipv4": 3, "ipv6": 3, "roa4": 2, "roa6": 2})
    # 一张表只能挂一个内核协议,各用各的内核表
    hang = [(fam, t) for fam in ("ipv4", "ipv6") for t in ["master" + fam[-1]] + [f"{fam}_extra_{i}" for i in range(tbl.get(fam, 1) - 1)]]
    for i, (fam, t) in enumerate(hang[:6]):
        misc.append(f"protocol kernel k{i} {{ kernel table {3100 + i}; {fam} {{ table {t}; export all; }}; }}")
    for i in range(min(4, tbl.get("ipv4", 1) - 1)):
        misc.append(f"protocol pipe p{i} {{ table master4; peer table "
                    f"ipv4_extra_{i}; import none; export all; }}")
    misc.append("protocol direct d0 { ipv4; ipv6; }")
    misc.append("protocol direct d1 { ipv4; }")
    misc.append("protocol ospf v2 o0 { area 0 { interface \"lo\" { }; }; }")
    misc.append("protocol ospf v3 o1 { ipv6 { }; area 0 "
                "{ interface \"lo\" { }; }; }")
    misc.append("protocol bfd b0 { }")
    # rpki 只声明,不连(passive)
    if tbl.get("roa4", 1) > 1:
        misc.append("protocol rpki rp0 { roa4 { table roa4_extra_0; }; remote 192.0.2.99 port 8282; }")
    misc_conf = "\n".join(misc) + "\n"

    # ── 文件 7:tables.conf ──
    tbl_parts = []
    for fam, n in tbl.items():
        for i in range(n - 1):  # master 表不用声明
            tbl_parts.append(f"{fam} table {fam}_extra_{i};")
    tables_conf = "\n".join(tbl_parts) + "\n" if tbl_parts else ""

    # ── 主文件(bird.conf)──
    main_conf = (
        head()
        + "include \"tables.conf\";\n"
        + "include \"defines.conf\";\n"
        + "include \"functions.conf\";\n"
        + "include \"filters.conf\";\n"
        + "include \"sessions/bgp.conf\";\n"
        + "include \"sessions/static.conf\";\n"
        + "include \"sessions/misc.conf\";\n"
    )

    files = {
        "tables.conf": tables_conf,
        "defines.conf": defines_conf,
        "functions.conf": functions_conf,
        "filters.conf": filters_conf,
        "sessions/bgp.conf": bgp_conf,
        "sessions/static.conf": static_conf,
        "sessions/misc.conf": misc_conf,
    }

    total_bytes = len(main_conf.encode())
    for t in files.values():
        total_bytes += len(t.encode())
    total_lines = main_conf.count("\n")
    for t in files.values():
        total_lines += t.count("\n")
    actual_entries = sum(v4_sizes) + sum(v6_sizes)

    print(f"  首台档:{len(files) + 1} 文件,{actual_entries} 条前缀,"
          f"{total_lines} 行,{total_bytes / 1024:.0f} KB,{n_sess} 会话")

    # configure 步骤:改 include 进来的文件
    mod_filters = filters_conf.replace("(64500, 1, 5)", "(64500, 3, 5)")
    mod_defines = defines_conf.replace("20.0.0.0/24{24,28}", "20.0.0.0/24{24,27}", 1)
    if mod_filters == filters_conf or mod_defines == defines_conf:
        raise ValueError("改动没有落到配置上")
    steps = [
        ("一字不改", {}),
        ("改过滤器", {"filters.conf": mod_filters}),
        ("换前缀", {"defines.conf": mod_defines}),
        ("改回", {"filters.conf": filters_conf, "defines.conf": defines_conf}),
    ]

    return main_conf, files, steps


def _load_scale(path):
    if not path or not os.path.exists(path):
        return {}
    spec_s = importlib.util.spec_from_file_location("scale", path)
    m = importlib.util.module_from_spec(spec_s)
    spec_s.loader.exec_module(m)
    return getattr(m, "SCALE", {})


# ── 红反证 ──


_INFLATE_C = """\
#include <stdlib.h>
#include <string.h>
__attribute__((constructor))
static void inflate(void) {
    const char *s = getenv("RED_EXTRA_MB");
    if (!s) return;
    size_t sz = (size_t)atol(s) << 20;
    void *p = malloc(sz);
    if (p) memset(p, 1, sz);
}
"""


def _build_red(real_bin, tmpdir):
    """生成红反证包装:延时脚本 + (如可能)LD_PRELOAD 加内存。
    返回 (wrapper_path, preload_path_or_None)。
    """
    # 检查动态链接
    preload = None
    try:
        r = subprocess.run(["ldd", real_bin], capture_output=True, text=True,
                           timeout=5)
        is_dyn = r.returncode == 0 and "not a dynamic" not in r.stdout
    except (FileNotFoundError, subprocess.TimeoutExpired):
        is_dyn = False

    if is_dyn:
        c_src = os.path.join(tmpdir, "inflate.c")
        so_path = os.path.join(tmpdir, "inflate.so")
        with open(c_src, "w") as f:
            f.write(_INFLATE_C)
        for cc in ("cc", "gcc"):
            try:
                r = subprocess.run([cc, "-shared", "-fPIC", "-O2",
                                    "-o", so_path, c_src],
                                   capture_output=True, text=True, timeout=30)
                if r.returncode == 0:
                    preload = so_path
                    break
            except FileNotFoundError:
                continue
        if not preload:
            print(f"  警告:编译 LD_PRELOAD 失败(需要 cc 或 gcc),跳过内存红反证")
    else:
        print(f"  注意:静态链接,LD_PRELOAD 不适用,跳过内存红反证")

    wrapper = os.path.join(tmpdir, "red_wrapper.sh")
    with open(wrapper, "w") as f:
        f.write(f'#!/bin/sh\n'
                f'sleep "${{RED_DELAY_S:-0.5}}"\n'
                f'if [ -n "$RED_PRELOAD" ] && [ -f "$RED_PRELOAD" ]; then\n'
                f'  export LD_PRELOAD="$RED_PRELOAD"\n'
                f'fi\n'
                f'exec "{real_bin}" "$@"\n')
    os.chmod(wrapper, 0o755)
    return wrapper, preload


# ── 量测 ──


def run_tier(conf, files, steps, rounds, seed=0):
    """三臂轮流量测。

    conf: 主配置(bird.conf)
    files: include 文件 {相对路径: 内容}
    steps: [("标签", {文件名: 内容})] — 只写变化的文件,空 dict 表示不改
    返回 {arm: {metric: [values]}}。
    """
    got = {a: {} for a in ARMS}

    for t in range(rounds):
        order = list(ARMS)
        random.Random(seed + t).shuffle(order)
        for arm in order:
            def put(k, v, _a=arm):
                got[_a].setdefault(k, []).append(v)

            impl = impl_of(arm)
            with lab.Lab() as el:
                d = el.node("a").daemon(impl, conf, start=False, files=files)

                # -p 检查
                t0 = time.monotonic()
                subprocess.run([d.bin, "-p", "-c", d.conf_path],
                               check=True, capture_output=True)
                put("-p 秒", time.monotonic() - t0)

                # 启动:量到配置加载完毕
                t0 = time.monotonic()
                d.start(wait=False)
                lab.wait_until("启动完成", lambda: _loaded(d), 120, 0.005)
                put("启动 秒", time.monotonic() - t0)

                time.sleep(0.5)
                put("常驻内存 MB", d.rss_kb() / 1024)
                put("峰值常驻 MB", vmhwm_kb(d.pid()) / 1024)

                # configure 循环
                for w, writes in steps:
                    for fname, text in writes.items():
                        d.write(text, fname)
                    t0 = time.monotonic()
                    d("configure")
                    lab.wait_until("重配置", lambda: _loaded(d), 120, 0.005)
                    put(f"configure({w}) 秒", time.monotonic() - t0)
                    time.sleep(0.3)

                put("重配置后常驻 MB", d.rss_kb() / 1024)
                put("重配置后峰值 MB", vmhwm_kb(d.pid()) / 1024)

    return got


def _verdict(got, label=""):
    """三臂判定(委托给 verdict.py,ratio=1.0 即不高于官方)。"""
    return _verdict_fn(got, ratio=1.0)


def _red_check(got):
    """红反证逐项检查。返回 (耗时红, 内存红)。"""
    t_red, m_red = False, False
    for k in got["bird_a"]:
        ma = statistics.median(got["bird_a"][k])
        mb = statistics.median(got["bird_b"][k])
        mr = statistics.median(got["rbird"][k])
        ref = max(ma, mb)
        is_red = mr > ref
        tag = "红" if is_red else "绿"
        print(f"  {tag} {k}: 甲 {ma:.3f}, 乙 {mb:.3f}, 包装 {mr:.3f}")
        if is_red and "秒" in k:
            t_red = True
        if is_red and "MB" in k:
            m_red = True
    return t_red, m_red


# ── 入口 ──


def main():
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tier", choices=["first", "50k", "both"], default="50k")
    ap.add_argument("--rounds", type=int, default=5)
    ap.add_argument("--scale", default="",
                    help="首台规模参数文件(缺省 local/bigconf_scale.py)")
    ap.add_argument("--redproof", action="store_true",
                    help="红反证:给 rbird 加延时和内存,确认判红")
    o = ap.parse_args()

    # 程序信息
    bird_bin = lab.BIRD
    rbird_bin = lab.rbird_path()
    if not os.environ.get("RBIRD"):
        print(f"警告:RBIRD 未设置,自动选取 {rbird_bin}(可能是调试版)")
    print(f"bird:  {bird_bin}  sha256:{sha256_file(bird_bin)}")
    print(f"rbird: {rbird_bin}  sha256:{sha256_file(rbird_bin)}")
    print()

    min_rounds = max(o.rounds, 9)  # 每档每臂至少 9 遍

    tiers = []
    if o.tier in ("first", "both"):
        sp = o.scale or os.path.join(HERE, "../../local/bigconf_scale.py")
        scale = _load_scale(sp)
        conf, files, steps = _first(scale)
        tiers.append(("首台", conf, files, steps))
    if o.tier in ("50k", "both"):
        conf, files, steps = _50k()
        tiers.append(("5万条", conf, files, steps))

    total_bad = 0
    for name, conf, files, steps in tiers:
        print(f"\n{'=' * 50}")
        print(f"  {name}  ({min_rounds} 轮)")
        print(f"{'=' * 50}")
        got = run_tier(conf, files, steps, min_rounds)
        fail, pend, inv, _ = _verdict(got, name)
        print(f"\n  小结:{fail} 不一致, {pend} 未定, {inv} 无效")
        if inv:
            print(f"  有无效项:噪声超 5%,建议增加轮数后重跑")
        if name == "首台":
            if fail:
                print(f"  首台结论:挡首台({fail} 项不一致)")
            elif pend:
                print(f"  首台结论:未定({pend} 项待协调方判)")
            else:
                print(f"  首台结论:不挡首台")
        elif name == "5万条":
            if fail:
                print(f"  CFG-010 结论:不一致({fail} 项)")
            elif pend:
                print(f"  CFG-010 结论:未定({pend} 项待协调方判)")
            else:
                print(f"  CFG-010 结论:达标")
        total_bad += fail

    if o.redproof:
        print(f"\n{'=' * 50}")
        print(f"  红反证")
        print(f"{'=' * 50}")

        with tempfile.TemporaryDirectory() as tmpdir:
            wrapper, preload = _build_red(rbird_bin, tmpdir)

            orig = os.environ.get("RBIRD")
            os.environ["RBIRD"] = wrapper
            os.environ["RED_DELAY_S"] = "0.5"
            if preload:
                os.environ["RED_PRELOAD"] = preload
                os.environ["RED_EXTRA_MB"] = "100"

            # 红反证用 50k 配置(量程大、易区分)
            conf, files, steps = _50k()
            got = run_tier(conf, files, steps, max(3, min_rounds), seed=9999)

            if orig:
                os.environ["RBIRD"] = orig
            else:
                os.environ.pop("RBIRD", None)
            for k in ("RED_DELAY_S", "RED_PRELOAD", "RED_EXTRA_MB"):
                os.environ.pop(k, None)

        t_red, m_red = _red_check(got)
        if t_red:
            print("  耗时红反证通过")
        else:
            print("  耗时红反证失败:包装后仍达标")
            total_bad += 1
        if preload:
            if m_red:
                print("  内存红反证通过")
            else:
                print("  内存红反证失败:包装后仍达标")
                total_bad += 1
        else:
            print("  内存红反证跳过(LD_PRELOAD 不可用)")

    sys.exit(bool(total_bad))


if __name__ == "__main__":
    main()
