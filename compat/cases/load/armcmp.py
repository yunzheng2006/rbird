"""三臂判定:两份官方(甲、乙)加 rbird。

判线(跑之前写死):
- 甲乙中位相差超 5%:该指标无效,建议重跑
- rbird 中位 <= 甲乙中位平均 * ratio:达标
- 超出但不到 5%:未定(报协调方)
- 超过 5%:不一致

ratio=1.0 用于 CFG-010(不高于官方)。
ratio=1.2 用于 RIB-014/015/016(不超过官方的 1.2 倍)。
"""
import statistics

ARMS = ("bird_a", "bird_b", "rbird")


def verdict(got, ratio=1.0):
    """三臂判定。

    got: {arm: {metric: [values]}} — 每臂每指标的量测值列表
    ratio: rbird 允许的倍率(1.0 = 不高于官方, 1.2 = 不超过 1.2 倍)
    返回 (不一致数, 未定数, 无效数, 各项详情)。
    """
    fail, pend, inv = 0, 0, 0
    details = []

    for k in got["bird_a"]:
        ma = statistics.median(got["bird_a"][k])
        mb = statistics.median(got["bird_b"][k])
        mr = statistics.median(got["rbird"][k])

        avg = (ma + mb) / 2
        noise = abs(ma - mb) / max(avg, 0.001)
        ref = avg * ratio
        excess = (mr - ref) / max(ref, 0.001) if ref > 0.001 else 0.0

        if noise > 0.05:
            tag = "无效"
            inv += 1
        elif mr <= ref:
            tag = "达标"
        elif excess <= 0.05:
            tag = "未定"
            pend += 1
        else:
            tag = "不一致"
            fail += 1

        line = (f"  {tag} {k}: 甲 {ma:.3f}, 乙 {mb:.3f}, rbird {mr:.3f}"
                f"  (基准 {ref:.3f}, 超基准 {excess:+.1%}, 噪声 {noise:.1%})")
        details.append(line)
        print(line)

    return fail, pend, inv, details
