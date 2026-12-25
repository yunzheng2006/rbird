"""重配置:逐项改一处,看哪些协议重启、哪些原地生效、日志写什么、会话断没断、内核动没动。"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from reconflib import check  # noqa: E402

COVERS = ["RCF-001", "RCF-002", "RCF-004", "RCF-011", "RCF-012", "RCF-019", "RCF-003", "RCF-005", "FLT-032"]
EMPTY_OK = {"一字不改": "没变就不该有会话重启、新增、删除;换别的配置时这三项都有内容,证明量得到", "soft": "只换配置不重载,同样不该动会话"}
MUTATE = ("import filter imp;", "import all;")


def run(t):
    check(t, False)
