"""改过滤器后全表重算完要多久:只改导入、只改导出、两边一起改,从 configure 到对端收齐全部新属性。

单 impl 模式(原有):
  python3 -B compat/cases/load/refilter.py --impl bird|rbird [--routes 1000000] [--cpus 2] [--hog | --side 10] [--import-table] [--rounds 2] [--json 文件]

三臂对比模式(不给 --impl):
  python3 -B compat/cases/load/refilter.py [--routes 1000000] [--cpus 2] [--rounds 9] [--json 文件]
  三臂(bird_a、bird_b、rbird)每轮打乱,判定:rbird <= 甲乙平均 * 1.2 为达标(RIB-014/015/016)。

结构:灌表对端(自制)→ 被测 → 接收对端(自制,数每个前缀最新的导入、导出版本)。两个对端都不绑核,被测和抢占程序绑在同样几个核上。
守护进程自己一个 cgroup,与 systemd 服务一样;内存上限按核数给:线程数同时看核数和内存上限,给小了 4 核也只开一个线程。rbird 每秒记一次过载级别;两边都每秒记对端发出与收到的字节,看有没有被限速。
"""
import argparse
import hashlib
import json
import os
import random
import statistics
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "../../harness"), os.path.join(HERE, "..")]
import lab  # noqa: E402
from common import head, link  # noqa: E402
from armcmp import ARMS, verdict  # noqa: E402

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def impl_of(arm):
    return "bird" if arm.startswith("bird") else "rbird"


# 进自己的组,一直算,顺带把缓存写脏
HOG = """import os, sys
open(sys.argv[1] + "/cgroup.procs", "w").write(str(os.getpid()))
b = bytearray(30 << 20)
while 1:
    for i in range(0, len(b), 4096): b[i] = 1
"""


def conf(i, e, table):
    return head(1) + f"""
filter imp {{
  if net.len > 24 || bgp_path ~ [= * 64500 * =] then reject;
  bgp_large_community.delete([(64500, *, *)]);
  bgp_local_pref = 100;
  bgp_large_community.add((64500, 101, {i}));
  accept;
}}
filter exp {{
  if proto != "full" then reject;
  bgp_large_community.add((64500, 102, {e}));
  accept;
}}
protocol bgp full {{ local 192.0.2.5 as 64500; neighbor 192.0.2.6 as 64501; hold time 240; ipv4 {{ {"import table on;" if table else ""} import filter imp; export none; }}; }}
protocol bgp sink {{ local 192.0.2.9 as 64500; neighbor 192.0.2.10 as 64502; hold time 240; ipv4 {{ import none; export filter exp; }}; }}
"""


def _run_one(impl, o, cpu_quota=None):
    """运行一个 impl 的所有 configure 种类,返回 [(kind, wall_seconds)] 和详细记录。

    wall_seconds 为 None 表示 180 秒内没完成。
    cpu_quota: 红反证用——限制 cgroup 的 CPU 配额(微秒/100ms 周期),如 5000 = 5%。
    """
    hogs = []
    cg = f"/sys/fs/cgroup/compat-refilter-{os.getpid()}-{impl}"
    out = []
    with lab.Lab() as l:
        a, f, s = (l.node(x) for x in "afs")
        link(a, f, "f0", "f0", ["192.0.2.5/30"], ["192.0.2.6/30"], 1)
        link(a, s, "s0", "s0", ["192.0.2.9/30"], ["192.0.2.10/30"], 2)
        os.mkdir(cg)
        with open(f"/proc/{a.p.pid}/cgroup") as fh:
            home = "/sys/fs/cgroup" + fh.read().strip().split("::", 1)[1]
        for k, v in (("memory.swap.max", "0"), ("memory.max", o.mem or ("2G" if o.cpus < 3 else "6G")), ("cgroup.procs", str(a.p.pid))):
            with open(f"{cg}/{k}", "w") as fh:
                fh.write(v)
        cpus = sorted(os.sched_getaffinity(0))[: o.cpus]
        whole = os.sched_getaffinity(a.p.pid)
        os.sched_setaffinity(a.p.pid, cpus)
        d = a.daemon(impl, conf(1, 1, o.import_table))
        os.sched_setaffinity(a.p.pid, whole)
        with open(f"{home}/cgroup.procs", "w") as fh:
            fh.write(str(a.p.pid))
        pid = d.pid()
        print(impl, "线程数", len(os.listdir(f"/proc/{pid}/task")), flush=True)
        got_path, src = f"{s.dir}/sink", f"{f.dir}/inj"

        def read(p):
            try:
                with open(p) as fh:
                    return json.load(fh)
            except (OSError, ValueError):
                return {}

        def want(i, e):
            with open(got_path + ".want.new", "w") as fh:
                fh.write(f"{i} {e}")
            os.rename(got_path + ".want.new", got_path + ".want")

        want(1, 1)
        with open(src + ".cmd", "w") as fh:
            fh.write("quiet")
        s.ask(op="spawn", argv=["python3", "-B", f"{HERE}/sink.py", "192.0.2.10", "64502", "192.0.2.9", got_path], cwd="/", output=f"{s.dir}/err")
        f.ask(op="spawn", argv=["python3", "-B", f"{HERE}/inject.py", "192.0.2.6", "64501", "192.0.2.5", str(o.routes), src], cwd="/", output=f"{f.dir}/err")
        full = lambda i, e: (x := read(got_path)).get("match") == o.routes and tuple(x["want"]) == (i, e)
        lab.wait_until("首次下发完", lambda: full(1, 1), 300, 0.2)
        if o.hog:
            for k in range(o.cpus * o.hog):
                g = f"{cg}-hog{k}"
                os.mkdir(g)
                hogs.append(g)
                a.ask(op="spawn", argv=["taskset", "-c", str(cpus[k % o.cpus]), "python3", "-c", HOG, g], cwd="/", output="/dev/null")
        if o.side:
            code = f"import time\nwhile 1:\n e=time.monotonic()+{o.side / 100}\n while time.monotonic()<e: pass\n time.sleep({1 - o.side / 100})\n"
            a.ask(op="spawn", argv=["taskset", "-c", ",".join(map(str, cpus)), "python3", "-c", code], cwd="/", output="/dev/null")
        time.sleep(15)  # 等级别回到平时

        # 红反证:限制 CPU 配额,让 configure 变慢
        if cpu_quota:
            try:
                with open(f"{cg}/cpu.max", "w") as fh:
                    fh.write(f"{cpu_quota} 100000")
                print(f"  红反证:cpu.max = {cpu_quota}/100000", flush=True)
            except OSError as ex:
                print(f"  警告:设置 cpu.max 失败({ex}),CPU 红反证可能不生效", flush=True)

        def threads():
            v = {}
            for th in os.listdir(f"/proc/{pid}/task"):
                try:
                    with open(f"/proc/{pid}/task/{th}/stat") as fh:
                        name, w = fh.read().split("(", 1)[1].rsplit(")", 1)
                except OSError:
                    continue
                w = w.split()
                v[name] = v.get(name, 0) + (int(w[11]) + int(w[12])) / os.sysconf("SC_CLK_TCK")
            return v

        i = e = 1
        for kind in o.only.split(","):
            i, e = i + (kind != "导出"), e + (kind != "导入")
            want(i, e)
            d.write(conf(i, e, o.import_table))
            k0, b0, t0, w0, curve = threads(), read(got_path).get("mb", 0), time.monotonic(), time.time(), []
            d("configure")
            tick = 0.0
            while not (done := full(i, e)) and time.monotonic() - t0 < 180:
                now = time.monotonic() - t0
                if now >= tick:
                    tick = now + 1
                    x = read(src)
                    sent = x.get("out_mb") if x.get("refresh_at", 0) > w0 - 1 else 0
                    lv = ""
                    if impl == "rbird":
                        try:
                            lv = " ; ".join(y.strip() for y in d("show status load").text.split("\n") if y.strip())[:400]
                        except (OSError, lab.Fail):
                            lv = "没答"
                    curve.append((round(now, 1), sent, round(read(got_path).get("mb", 0) - b0, 1), read(got_path).get("match"), lv))
                time.sleep(0.1)
            wall = time.monotonic() - t0
            k1, x = threads(), read(src)
            used = {n: round(v - k0.get(n, 0), 2) for n, v in k1.items() if v - k0.get(n, 0) >= 0.05}
            res = {"改": kind, "秒": round(wall, 1) if done else None, "CPU 秒": round(sum(used.values()), 1), "各线程": used, "曲线": curve}
            if x.get("refresh_at", 0) > w0 - 1:
                res["对端重发"] = {"第几秒收到请求": round(x["refresh_at"] - w0, 1), "第几秒发完": x.get("resent_at") and round(x["resent_at"] - w0, 1), "MB": x.get("resent_mb")}
                if done and x.get("resent_at"):
                    res["重发完到收齐"] = round(wall - (x["resent_at"] - w0), 2)
            out.append(res)
            label = f"抢占每核 {o.hog} 个" if o.hog else f"旁路 {o.side}%" if o.side else "不抢占"
            print(impl, f"{o.cpus} 核", label, kind,
                  res["秒"] if done else "180 秒没完", "秒;CPU",
                  res["CPU 秒"], "秒;", res.get("对端重发", ""),
                  "重发完到收齐", res.get("重发完到收齐", "-"),
                  used, flush=True)
            time.sleep(12)
        levels = [x for x in d.log().split("\n") if "Load level" in x]
    # Lab 由 with 自己关;cgroup 目录等进程退出后才能删
    for g in [cg, *hogs]:
        for _ in range(100):
            try:
                os.rmdir(g)
                break
            except OSError:
                time.sleep(0.1)
    return out, levels


def main():
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--impl", help="单 impl 模式(不给则三臂对比)")
    ap.add_argument("--routes", type=int, default=1000000)
    ap.add_argument("--cpus", type=int, default=2)
    ap.add_argument("--hog", type=int, nargs="?", const=2, default=0,
                    help="每个核上放几个抢 CPU 的程序,各在自己的 cgroup 里")
    ap.add_argument("--side", type=int, default=0,
                    help="旁边另有一个程序,每秒忙百分之几")
    ap.add_argument("--import-table", action="store_true")
    ap.add_argument("--rounds", type=int, default=9)
    ap.add_argument("--mem",
                    help="守护进程的内存上限")
    ap.add_argument("--only", default="导入,导出,一起", help="只改哪几种")
    ap.add_argument("--redcpu", type=int, default=0,
                    help="红反证:给 rbird 限 CPU 配额(微秒/100ms 周期),如 5000 = 5%%。"
                         "三臂时只限 rbird 臂;单 impl 时限被测进程")
    ap.add_argument("--json")
    o = ap.parse_args()

    if o.impl:
        # 旧模式:单 impl,原始数据,不判
        all_out, levels = [], []
        q = o.redcpu or None
        for r in range(o.rounds):
            out, lv = _run_one(o.impl, o, cpu_quota=q)
            for x in out:
                x["第几遍"] = r + 1
            all_out.extend(out)
            levels.extend(lv)
        if o.json:
            with open(o.json, "w") as fh:
                json.dump({"impl": o.impl, "cpus": o.cpus, "hog": o.hog,
                           "side": o.side, "table": o.import_table,
                           "runs": all_out, "levels": levels},
                          fh, ensure_ascii=False, indent=1)
        sys.stdout.flush()
        os._exit(any(x["秒"] is None for x in all_out))

    # ── 三臂对比模式 ──
    min_rounds = o.rounds  # 缺省 9;走通用 --rounds 3

    bird_bin = lab.BIRD
    rbird_bin = lab.rbird_path()
    print(f"bird:  {bird_bin}  sha256:{sha256_file(bird_bin)}")
    print(f"rbird: {rbird_bin}  sha256:{sha256_file(rbird_bin)}")
    print()

    kinds = o.only.split(",")
    # got[arm][metric] = [values]
    got = {a: {} for a in ARMS}

    for t in range(min_rounds):
        order = list(ARMS)
        random.Random(t).shuffle(order)
        print(f"\n--- 第 {t + 1}/{min_rounds} 轮,次序:{order} ---")
        for arm in order:
            impl = impl_of(arm)
            q = o.redcpu if o.redcpu and arm == "rbird" else None
            out, _ = _run_one(impl, o, cpu_quota=q)
            for rec in out:
                k = rec["改"]
                wall = rec["秒"]
                if wall is None:
                    # 没完成:记一个很大的值,在中位数里体现出来
                    wall = 999.0
                got[arm].setdefault(f"{k} 秒", []).append(wall)

    # ── 判定(RIB-014/015/016 要求 <= 1.2 倍)──
    print(f"\n{'=' * 50}")
    print(f"  三臂判定 ({o.cpus} 核, "
          f"{'抢占每核 ' + str(o.hog) + ' 个' if o.hog else '旁路 ' + str(o.side) + '%' if o.side else '不抢占'})")
    print(f"{'=' * 50}")
    fail, pend, inv, _ = verdict(got, ratio=1.2)
    print(f"\n  小结:{fail} 不一致, {pend} 未定, {inv} 无效")
    if inv:
        print(f"  有无效项:噪声超 5%,建议增加轮数后重跑")

    rid_map = {"导入": "RIB-014", "导出": "RIB-015", "一起": "RIB-016"}
    for k in kinds:
        metric = f"{k} 秒"
        if metric in got["bird_a"]:
            ma = statistics.median(got["bird_a"][metric])
            mb = statistics.median(got["bird_b"][metric])
            mr = statistics.median(got["rbird"][metric])
            avg = (ma + mb) / 2
            ratio_actual = mr / max(avg, 0.001)
            rid = rid_map.get(k, "?")
            print(f"  {rid}({k}):rbird/官方 = {ratio_actual:.2f} 倍")

    if o.json:
        with open(o.json, "w") as fh:
            json.dump({"cpus": o.cpus, "hog": o.hog, "side": o.side,
                       "table": o.import_table, "rounds": min_rounds,
                       "got": {a: {k: v for k, v in arm.items()}
                               for a, arm in got.items()},
                       "fail": fail, "pend": pend, "inv": inv},
                      fh, ensure_ascii=False, indent=1)

    sys.stdout.flush()
    os._exit(bool(fail))


if __name__ == "__main__":
    main()
