"""条件宣告 v4:全部步骤与反例。"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from condnet import steps  # noqa: E402

COVERS = ["SW-003", "CFG-093", "EXC-005"]
MUTATE = ("export where dest = RTD_UNICAST", "export all")


def run(t):
    steps(t, 4)
