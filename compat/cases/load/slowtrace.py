"""整场录下调度与内核锁的事件,事后只留超时那几遍前后的,其余删掉。没有 perf 时不录,照常跑。
环境变量 SLOWTRACE=毫秒 才录(定稿后的重跑一律设 10):录制本身占一点 CPU,同一批对比要么都录要么都不录。

  t = Slow(目录); …跑…; t.keep([(起点, 毫秒), …], "名字")     起点是 time.time() 的秒
"""
import atexit
import glob
import os
import shutil
import signal
import subprocess
import time

EVENTS = "sched:sched_switch,sched:sched_wakeup,lock:contention_begin,lock:contention_end"


class Slow:
    def __init__(self, where):
        self.limit, self.base, self.p = float(os.environ.get("SLOWTRACE") or 0), os.path.join(where, "slow.data"), None
        if not self.limit:
            return
        if not shutil.which("perf"):
            print("  没有 perf,超时的遍留不下记录", flush=True)
            return
        self.err = open(os.path.join(where, "perf.err"), "w+")
        # 每 20 秒换一个文件:取的时候只解析用得上的那几个
        self.p = subprocess.Popen(["perf", "record", "-q", "-a", "-k", "CLOCK_MONOTONIC", "-m", "8M", "--switch-output=20s", "-e", EVENTS, "-o", self.base],
                                  stdout=subprocess.DEVNULL, stderr=self.err)
        atexit.register(self.p.kill)  # 中途出错退出时别留在后台
        time.sleep(1)
        if self.p.poll() is not None:
            self.err.seek(0)
            print("  perf 没起来,超时的遍留不下记录:" + self.err.read()[:200], flush=True)
            self.p = None

    def keep(self, rows, name, out="/tmp"):
        """`rows` 里超过上限的,各留起点前 5 毫秒到结束后 5 毫秒。返回写了几份。"""
        if not self.p:
            return 0
        shift = time.time() - time.monotonic()
        self.p.send_signal(signal.SIGINT)
        self.p.wait(60)
        files, n = sorted(glob.glob(self.base + "*")), 0
        for t, ms in rows:
            if ms is None or ms <= self.limit:
                continue
            a, b = t - shift - 0.005, t - shift + ms / 1000 + 0.005
            text = "".join(subprocess.run(["perf", "script", "-i", f, "--time", f"{a:.6f},{b:.6f}", "-F", "comm,tid,cpu,time,event,trace"],
                                          capture_output=True, text=True).stdout for f in files)
            n += 1
            path = f"{out}/slow-{name}-{n}.txt"
            with open(path, "w") as g:
                g.write(f"起点 {t - shift:.6f}(单调钟),用时 {ms} 毫秒\n{text}")
            print(f"  超过 {self.limit} 毫秒:{ms} 毫秒,记录 {path}({text.count(chr(10))} 行)", flush=True)
        for f in files:
            os.remove(f)
        self.p = None
        return n
