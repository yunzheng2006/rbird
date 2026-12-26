#!/usr/bin/env python3
"""feed 系列用例的判定,只算数,不碰系统。`python3 -B compat/cases/load/feed_judge.py` 跑自检。

两本账分开,互不影响:
  快慢  写齐每一遍都不超过同一遍官方的 1.5 倍;收齐取中位,也是 1.5 倍("平常"只当参照,不比收齐)。
        不管那一遍停在哪一级。只有情形"危急"豁免,是按情形定的:自己慢到进了危急级的照判。
  旁边  "轻载"里旁边程序的 p99,每遍各与同一遍官方相比,三遍以上取中位,不超过 1.05 倍。
  级别  偏高、高、危急各有没有哪一遍真的停住(八成以上时间)。没有就记"没测到"。
退出码:有不达标是 1;没有不达标、但有没测到的是 2;全达标才是 0。
"""
import statistics
import sys

ORDER = ["normal", "elevated", "high", "critical"]
TIMES, BESIDE, ROUNDS = 1.5, 1.05, 3


def main_level(stay):
    """停留最久的级别,而且要占到八成;来回变的不归任何一档。"""
    k = max(stay, key=stay.get)
    return ORDER.index(k) if stay[k] >= 0.8 * sum(stay.values()) else None


def judge(progs, cases, got):
    """`got[(程序, 情形)]` 是各遍的结果,每条带"遍"。返回 [(过没过, 说明)],`None` 是没测到。"""
    out = []
    mid = lambda v: round(statistics.median(v), 2) if v else None
    for n in progs:
        if n == "bird":
            continue
        rows = [(c, r) for c in cases for r in got.get((n, c), [])]
        out.append((not any(r["会话断过"] for _, r in rows) if rows else None, f"{n} 会话没断"))
        for c in cases:
            mine, ref = got.get((n, c), []), {r["遍"]: r for r in got.get(("bird", c), [])}
            if c == "一瞬":
                continue
            if c == "危急":
                out.append((True if mine else None, f"{n} 危急:做完 {len(mine)} 遍,写齐 {mid([r['写齐'] for r in mine])} 秒"))
                continue
            if not mine:
                out.append((None, f"{n} {c}:一遍都没有数"))
            for r in mine:
                x, y = r["写齐"], ref.get(r["遍"], {}).get("写齐")
                out.append((None if y is None else x <= TIMES * y, f"{n} {c} 第 {r['遍']} 遍写齐:{x} 秒,同遍官方 {y} 秒" + (f",{x / y:.2f} 倍" if y else "")))
            if c != "平常" and mine:
                x, y = mid([r["收齐"] for r in mine]), mid([r["收齐"] for r in ref.values()])
                out.append((None if y is None else x <= TIMES * y, f"{n} {c} 收齐:{x} 秒,官方 {y} 秒"))
            if c == "轻载" and mine:
                p = lambda r: r.get("旁边写齐时", {}).get("p99")
                v = [p(r) / p(ref[r["遍"]]) for r in mine if p(r) is not None and p(ref.get(r["遍"], {}))]
                out.append((statistics.median(v) <= BESIDE if len(v) >= ROUNDS else None, f"{n} 轻载 旁边 p99 与同遍官方之比:{' '.join(f'{x:.2f}' for x in v)},要 {ROUNDS} 遍以上"))
        rs = got.get((n, "一瞬"), [])
        if rs:
            x, y = mid([r["收齐"] for r in rs if r["升过"]]), mid([r["收齐"] for r in got.get((n, "平常"), [])])
            out.append((None if x is None or y is None else x <= y + 2, f"{n} 一瞬:{x} 秒,平常 {y} 秒"))
        for k in ("收齐", "写齐"):
            for lv, name in ((1, "偏高"), (2, "高"), (3, "危急")):
                hit = [c for c, r in rows if c not in ("平常", "一瞬") and main_level(r[k + "停留"]) == lv]
                out.append((True if hit else None, f"{n} 级别 {name} {k}:" + (f"停住 {len(hit)} 遍" if hit else "没有哪一遍停在这一级")))
    return out


def finish(res, bad=False):
    """印出来,返回退出码。`bad`:有哪一遍没做完。"""
    for ok, what in res:
        print({True: "达标", False: "不达标", None: "没测到"}[ok], what)
    if bad or any(ok is False for ok, _ in res):
        return 1
    return 2 if not res or any(ok is None for ok, _ in res) else 0


def selftest():
    def row(i, write, stay, p99=20.0, recv=1.3):
        return {"遍": i, "写齐": write, "写齐停留": stay, "收齐": recv, "收齐停留": {"normal": recv}, "会话断过": False, "升过": 1, "旁边写齐时": {"p99": p99}}

    def red(rows, case="轻载", off=5.9):
        ref = [row(i, off, {"normal": off}, 20.0, 2.8) for i in (1, 2, 3)]
        return [w for ok, w in judge(["bird", "x"], [case], {("bird", case): ref, ("x", case): rows}) if ok is False]

    calm = {"normal": 8.0}
    ok = [row(i, 8.0, calm) for i in (1, 2, 3)]
    mixed = {"normal": 2.383, "elevated": 7.092}  # 实测漏判的那一遍:哪一级都没占到八成
    checks = [
        ("都在线内不红", red(ok) == []),
        ("1.61 倍、级别来回变,要红", len(red([ok[0], row(2, 9.48, mixed), ok[2]])) == 1),
        ("1.61 倍、一直正常级,要红", len(red([ok[0], row(2, 9.48, calm), ok[2]])) == 1),
        ("自己慢到危急级,不豁免", len(red([ok[0], row(2, 9.48, {"critical": 9.48}), ok[2]])) == 1),
        ("平常情形也比写齐", len(red([ok[0], row(2, 9.48, calm), ok[2]], "平常")) == 1),
        ("情形危急豁免", red([row(1, 40.0, {"critical": 40.0})], "危急") == []),
        ("正好 1.5 倍不红", red([row(1, 9.0, calm)], off=6.0) == []),
        ("旁边一遍差、中位不差,不红", red([row(1, 8.0, calm, 40.0), *ok[1:]]) == []),
        ("旁边两遍差,要红", len(red([row(1, 8.0, calm, 40.0), row(2, 8.0, calm, 21.5), ok[2]])) == 1),
        ("级别没测到不改快慢的判定", any(o is None and "级别 高" in w for o, w in judge(["bird", "x"], ["轻载"], {("x", "轻载"): ok}))),
        ("没有官方对照不算过", not any(o for o, w in judge(["x"], ["轻载"], {("x", "轻载"): ok}) if "写齐:" in w and "第" in w)),
        ("退出码 0/1/2", [finish(v) for v in ([(True, "-")], [(None, "-"), (False, "-")], [(True, "-"), (None, "-")], [])] == [0, 1, 2, 2]),
    ]
    for name, good in checks:
        print("过" if good else "没过", name)
    return 0 if checks and not [n for n, g in checks if not g] else 1


if __name__ == "__main__":
    sys.exit(selftest())
