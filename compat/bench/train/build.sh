#!/bin/bash
# 按训练数据编发布版(PGO)。编译器版本由 rust-toolchain.toml 定死,同一份源码、同一份训练数据、同一个路径编出来逐字节相同。
#
#   build.sh gen <输出>                编带计数的程序,拿去跑 run.py
#   build.sh merge <计数文件前缀>      三种负载的计数合成 compat/bench/train/rbird.profdata,各占相近的分量
#   build.sh release <输出>            编发布版;有训练数据就用,没有就是普通的发布编译
#
# 训练数据与源码对不上时,只是对不上的函数按普通方式编,不影响能不能编过,也不改变行为。
# 编出来的程序与普通编译是两份不同的程序:正确性门、全表逐条比对都要重跑。
set -euo pipefail
cd "$(dirname "$0")/../../.."
data=$PWD/compat/bench/train/rbird.profdata
tool() { echo "$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-profdata"; }
export CARGO_PROFILE_RELEASE_LTO=fat CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1
target=${CARGO_TARGET_DIR:-$PWD/target}

case ${1:-} in
gen)
  CARGO_TARGET_DIR=$target/pgo-gen RUSTFLAGS="-Cprofile-generate=/nonexistent" cargo build --release --bin rbird
  cp "$target/pgo-gen/release/rbird" "$2"
  ;;
merge)
  t=$(mktemp -d)
  args=() max=0
  for k in load steady query; do
    "$(tool)" merge -o "$t/$k" "$2-$k.profraw"
    # 总计数:全部函数的全部计数器之和
    n=$("$(tool)" merge -text -o - "$t/$k" | awk '/^# Num Counters:/{getline c; getline; for(i=0;i<c;i++){getline x; s+=x}} END{printf "%.0f", s}')
    echo "$k 总计数 $n"
    echo "$k $n" >>"$t/n"
  done
  max=$(awk '$2>m{m=$2} END{printf "%.0f", m}' "$t/n")
  while read -r k n; do
    w=$(awk -v m="$max" -v n="$n" 'BEGIN{w=int(m/n+.5); print w<1?1:w}')
    echo "$k 分量 $w"
    args+=("--weighted-input=$w,$t/$k")
  done <"$t/n"
  "$(tool)" merge --sparse -o "$data" "${args[@]}"
  ls -l "$data"
  # 仓库是公开的:里面只该有函数名和计数
  if strings "$data" | grep -nE '/(home|root|Users|var|tmp)/|([0-9]{1,3}\.){3}[0-9]{1,3}' | head -5 | grep .; then
    echo "训练数据里有路径或地址,不能入库" >&2
    exit 1
  fi
  ;;
release)
  flags=
  # 试过再加 -enable-split-machine-functions(把函数里的冷分支挪走):一级指令缓存不命中没有可靠的减少,不用
  if [ -f "$data" ]; then flags="-Cprofile-use=$data"; else echo "没有训练数据,按普通方式编" >&2; fi
  CARGO_TARGET_DIR=$target/pgo-use RUSTFLAGS="$flags" cargo build --release --bin rbird --bin birdc
  cp "$target/pgo-use/release/rbird" "$2"
  ;;
*)
  sed -n '2,11s/^# \{0,1\}//p' "$0"
  exit 2
  ;;
esac
