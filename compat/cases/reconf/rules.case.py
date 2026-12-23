"""重配置:逐项改一处,看哪些协议重启、哪些原地生效、日志写什么、会话断没断、内核动没动。"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from reconflib import check  # noqa: E402

COVERS = ["RCF-001", "RCF-002", "RCF-004", "RCF-011", "RCF-012", "RCF-019", "RCF-003", "RCF-005", "FLT-032"]
MUTATE = ("import filter imp;", "import all;")


def run(t):
    check(t, False)
