"""能力协商与首轮下发:对端看到的每个字节。"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from wirelib import check  # noqa: E402

COVERS = ["BGP-020", "BGP-021"]
MUTATE = ("bgp_community.add((9, 9));", "bgp_community.add((9, 8));")


def run(t):
    check(t, 'open')
