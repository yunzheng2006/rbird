#!/bin/bash
# 编译正式版。正式程序只许用这个脚本编,不要手敲 cargo 命令。
# 用法:在干净的检出里执行 tools/release.sh;产物在 target/formal/release/ 下。
# 可用的环境变量:CARGO_HOME(依赖缓存)、RUSTUP_HOME、CARGO_BUILD_JOBS(并行度)。其余一律不带进编译。
# 退出码:0 编成;1 编译失败;3 条件不满足,没有编。
set -euo pipefail
no() { echo "拒绝:$*" >&2; exit 3; }

cd "$(dirname "$0")/.."
src=$(pwd -P)
[ "$(git rev-parse --show-toplevel 2>/dev/null)" = "$src" ] || no "不是独立的 git 检出,没法确认编的是哪个提交"
commit=$(git rev-parse HEAD)
dirty=$(git status --porcelain --untracked-files=all) || no "查不了工作区"
[ -z "$dirty" ] || no "工作区不干净:"$'\n'"$dirty"
# 标成"当作没改"的文件,上面查不出来
hidden=$(git ls-files -v | grep -v '^H ' || true)
[ -z "$hidden" ] || no "有文件被标成不检查改动:"$'\n'"$hidden"

home=${CARGO_HOME:-$HOME/.cargo}
[ -d "$home" ] || mkdir -p "$home"
home=$(cd "$home" && pwd -P)
# cargo 会沿上级目录和依赖缓存目录找配置,里面的编译参数会悄悄改变结果
d=$src
while :; do
    for f in "$d/.cargo/config.toml" "$d/.cargo/config"; do [ ! -e "$f" ] || no "有额外的 cargo 配置:$f"; done
    [ "$d" != / ] || break
    d=$(dirname "$d")
done
for f in "$home/config.toml" "$home/config"; do [ ! -e "$f" ] || no "有额外的 cargo 配置:$f"; done

# 从空环境起,免得外面的 RUSTFLAGS、CARGO_PROFILE_* 之类混进来
run() {
    env -i PATH="$PATH" HOME="$HOME" CARGO_HOME="$home" LC_ALL=C \
        ${RUSTUP_HOME:+RUSTUP_HOME="$RUSTUP_HOME"} ${CARGO_BUILD_JOBS:+CARGO_BUILD_JOBS="$CARGO_BUILD_JOBS"} "$@"
}
want=$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)
rustc=$(run rustc -V)
[ "$(echo "$rustc" | cut -d' ' -f2)" = "$want" ] || no "工具链是 $rustc,要求 $want"

echo "提交 $commit"
echo "工作区 干净"
echo "工具链 $rustc;$(run cargo -V)"
echo "系统 $(cc --version | head -1);$(getconf GNU_LIBC_VERSION)"

# 每次从头编,不用上次留下的中间产物
out=$src/target/formal
[ ! -d "$out" ] || run cargo clean -q --target-dir "$out"
# 源码目录和依赖缓存的绝对路径会写进程序;不改写,换个目录编出来 sha256 就不一样
# 提交短号写进程序,`show status` 和启动日志里报;固定取 8 位,不随仓库大小变
run RBIRD_COMMIT="${commit:0:8}" RUSTFLAGS="--remap-path-prefix=$src=/rbird --remap-path-prefix=$home=/cargo" \
    cargo build -q --locked --release --target-dir "$out" --bin rbird --bin birdc || exit 1

[ -z "$(git status --porcelain --untracked-files=all)" ] && [ "$(git rev-parse HEAD)" = "$commit" ] || no "编译期间工作区变了,产物作废"
for b in rbird birdc; do
    for p in "$src/" "$home/"; do
        ! grep -qaF -- "$p" "$out/release/$b" || no "$b 里还留着编译机的路径,产物作废"
    done
done
for b in rbird birdc; do echo "$b $(sha256sum < "$out/release/$b" | cut -d' ' -f1)"; done
