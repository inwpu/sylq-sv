#!/usr/bin/env bash
# =============================================================================
# SylQ-SV 环境搭建与 Debug 修复脚本
#
# 适用：Ubuntu 20.04 / 22.04，Linux x86_64
# Python：3.12（pyslang 7.0 wheel 仅支持 cp312）
# pyslang：从本地或指定 URL 的 wheel 离线安装，不走 pip 在线安装
#
# 用法：
#   bash setup.sh [/path/to/pyslang-7.0-cp312-*.whl]
#
#   若不传 wheel 路径，脚本自动从 PyPI 文件服务器下载。
# =============================================================================

set -euo pipefail

REPO_URL="https://github.com/HWSec-UNC/SylQ-SV.git"
PYSLANG_WHEEL_URL="https://files.pythonhosted.org/packages/91/ee/d213b57bd4aa0dc6ae06a36297b47364d0e1ada1ef29f365548ec147c676/pyslang-7.0-cp312-cp312-manylinux_2_27_x86_64.manylinux_2_28_x86_64.whl"
PYSLANG_WHEEL_NAME="pyslang-7.0-cp312-cp312-manylinux_2_27_x86_64.manylinux_2_28_x86_64.whl"

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'
info()  { echo -e "${GREEN}[INFO]${NC} $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC} $*"; }
error() { echo -e "${RED}[ERROR]${NC} $*" >&2; exit 1; }

# 若以 root 运行（如 Docker 容器），sudo 不存在；统一用 SUDO 变量
if [ "$(id -u)" -eq 0 ]; then
    SUDO=""
else
    SUDO="sudo"
fi

# =============================================================================
# 1. 克隆仓库
# =============================================================================
info "克隆 SylQ-SV 仓库..."
if [ -d "SylQ-SV" ]; then
    warn "目录 SylQ-SV 已存在，跳过克隆"
else
    git clone "$REPO_URL"
fi
cd SylQ-SV

# 修复 git 安全目录检查（当仓库由其他用户 cp/docker cp 进来时会有 ownership 报错）
git config --global safe.directory '*' 2>/dev/null || true

# =============================================================================
# 2. 初始化 benchmarks 子模块（verification-benchmarks + buggy-or1200）
# =============================================================================
info "初始化 designs/benchmarks 子模块..."
if [ -f "designs/benchmarks/README.md" ]; then
    warn "designs/benchmarks 已存在，跳过子模块初始化"
else
    git submodule update --init designs/benchmarks
fi

info "初始化 or1200/buggy-or1200 子模块..."
if [ -f "designs/benchmarks/or1200/buggy-or1200/or1200_alu.v" ]; then
    warn "or1200/buggy-or1200 已存在，跳过子模块初始化"
else
    (cd designs/benchmarks && git submodule update --init or1200/buggy-or1200)
fi

# =============================================================================
# 3. 安装系统依赖
# =============================================================================
info "安装系统依赖（python3.12-venv、redis-server）..."
$SUDO apt-get install -y python3.12-venv redis-server

# =============================================================================
# 4. 准备 pyslang 7.0 wheel 文件
# =============================================================================
if [ -n "${1:-}" ] && [ -f "$1" ]; then
    WHEEL_PATH="$1"
    info "使用本地 wheel：$WHEEL_PATH"
    # pip 要求 wheel 文件名符合 PEP 427 规范，若名称不对则复制一份
    if [ "$(basename "$WHEEL_PATH")" != "$PYSLANG_WHEEL_NAME" ]; then
        cp "$WHEEL_PATH" "$PYSLANG_WHEEL_NAME"
        WHEEL_PATH="$PYSLANG_WHEEL_NAME"
    fi
else
    info "下载 pyslang 7.0 wheel（cp312）..."
    wget -q "$PYSLANG_WHEEL_URL" -O "$PYSLANG_WHEEL_NAME"
    WHEEL_PATH="$PYSLANG_WHEEL_NAME"
fi

# =============================================================================
# 5. 创建 Python 3.12 虚拟环境并安装依赖
# =============================================================================
info "创建 Python 3.12 虚拟环境 venv312..."
python3.12 -m venv venv312
source venv312/bin/activate

info "安装 pyslang 7.0..."
pip install --quiet "$WHEEL_PATH"

info "安装其余 Python 依赖..."
pip install --quiet redis z3-solver jinja2 ply networkx matplotlib

# =============================================================================
# 6. 将 pyslang 7.0 .so 改造为带子模块的 Python 包
#
# 问题根因：
#   pyslang 7.0 wheel 安装后只产生一个顶层 .so 文件
#   （pyslang.cpython-312-x86_64-linux-gnu.so），所有符号都在 pyslang
#   命名空间下直接暴露，没有任何子模块。
#   但项目代码使用 `import pyslang.driver/syntax/ast` 等子模块形式，
#   直接 import 会触发 ModuleNotFoundError。
#
# 修复方案：
#   将 .so 移入 pyslang/ 包目录。根据 Python 扩展模块命名约定，
#   包目录内名为 pyslang.cpython-312-*.so 的文件会被识别为
#   pyslang.pyslang 子模块（init 函数名 PyInit_pyslang 保持不变）。
#   再用 __init__.py 重新导出所有符号，并创建三个 shim 子模块。
# =============================================================================
info "改造 pyslang 7.0 为带子模块的 Python 包..."

SITE="venv312/lib/python3.12/site-packages"
SO_FILE="$SITE/pyslang.cpython-312-x86_64-linux-gnu.so"

[ -f "$SO_FILE" ] || error "找不到 pyslang .so：$SO_FILE"

mkdir -p "$SITE/pyslang"
mv "$SO_FILE" "$SITE/pyslang/pyslang.cpython-312-x86_64-linux-gnu.so"

# __init__.py：把 pyslang.pyslang（.so）的所有名字导出到顶层包
cat > "$SITE/pyslang/__init__.py" << 'HEREDOC'
from pyslang.pyslang import *
HEREDOC

# driver.py shim
cat > "$SITE/pyslang/driver.py" << 'HEREDOC'
from pyslang.pyslang import Driver
HEREDOC

# syntax.py shim
# 注：AlwaysConstructSyntax / InitialConstructSyntax 等在 pyslang 7.0 中不存在，
#     代码里已用 hasattr() 保护性判断，无需在此导入。
cat > "$SITE/pyslang/syntax.py" << 'HEREDOC'
from pyslang.pyslang import (
    BlockStatementSyntax,
    CaseItemSyntax,
    CaseStatementSyntax,
    ConditionalStatementSyntax,
    DoWhileStatementSyntax,
    ForeachLoopStatementSyntax,
    ForLoopStatementSyntax,
    IdentifierNameSyntax,
    LoopStatementSyntax,
    ModuleDeclarationSyntax,
    StatementSyntax,
    SyntaxKind,
    TokenKind,
)
HEREDOC

# ast.py shim
cat > "$SITE/pyslang/ast.py" << 'HEREDOC'
from pyslang.pyslang import (
    BinaryOperator,
    CaseStatementCondition,
    EvalContext,
    Expression,
    ExpressionKind,
    LookupLocation,
    ProceduralBlockKind,
    StatementKind,
    Symbol,
    SymbolKind,
    UnaryOperator,
    UnboundedLiteral,
    VisitAction,
)
HEREDOC

# 验证子模块可正常导入
python3 -c "
import pyslang.driver as d
import pyslang.syntax as s
import pyslang.ast as a
assert hasattr(d, 'Driver')
assert hasattr(s, 'SyntaxKind')
assert hasattr(a, 'SymbolKind')
print('  pyslang 子模块导入验证通过')
"

# =============================================================================
# 7. 修复 A：Symbol.visit() API 不兼容
#
# 问题根因：
#   pyslang 任何版本的 Symbol.visit() 只接受一个位置参数 f（可调用对象），
#   签名为 visit(self, f) -> None。
#   但项目代码全部使用关键字参数形式：symbol.visit(lookup_table=dict)，
#   运行时会触发：
#     TypeError: visit(): incompatible function arguments.
#
# 修复方案：
#   (1) 在 helpers/visitor_helpers.py 中追加 visit_with_table() 适配器，
#       将 lookup_table 字典包装为符合 pyslang API 的 dispatcher 函数；
#   (2) 用 sed + python 正则批量替换：
#       engine/cfg.py            中的 2 处调用
#       engine/basic_block_visitor.py 中的 7 处调用
# =============================================================================
info "修复 A：Symbol.visit() API 不兼容..."

# ── helpers/visitor_helpers.py：追加 visit_with_table ──────────────────────
if ! grep -q "def visit_with_table" helpers/visitor_helpers.py; then
    cat >> helpers/visitor_helpers.py << 'HEREDOC'


def visit_with_table(symbol, lookup_table):
    """Adapter: calls symbol.visit(f) dispatching by node.kind via lookup_table dict.

    pyslang 的 Symbol.visit() 只接受一个位置参数 f（可调用对象），
    不支持 visit(lookup_table=dict) 关键字调用方式。
    此函数将 lookup_table 分发表包装成符合 pyslang API 的 dispatcher，
    再调用原生 visit()。
    """
    import pyslang.ast as ps_ast

    def dispatcher(node):
        kind = getattr(node, 'kind', None)
        handler = lookup_table.get(kind)
        if handler is not None:
            return handler(node)
        return ps_ast.VisitAction.Advance

    symbol.visit(dispatcher)
HEREDOC
    info "  已修复：helpers/visitor_helpers.py"
else
    warn "  已跳过（已修复）：helpers/visitor_helpers.py"
fi

# ── engine/cfg.py：替换 2 处 visit(lookup_table=...) ──────────────────────
sed -i \
    's|from helpers\.visitor_helpers import handles, build_lookup_table$|from helpers.visitor_helpers import handles, build_lookup_table, visit_with_table|' \
    engine/cfg.py
sed -i \
    's|ast\.visit(lookup_table=visitor\.lookup_table)|visit_with_table(ast, visitor.lookup_table)|' \
    engine/cfg.py
sed -i \
    's|always_block\.visit(lookup_table=self\.basic_block_visitor\.lookup_table)|visit_with_table(always_block, self.basic_block_visitor.lookup_table)|' \
    engine/cfg.py
info "  已修复：engine/cfg.py"

# ── engine/basic_block_visitor.py：替换 7 处 .visit(lookup_table=...) ──────
# sed 难以可靠捕获点号分隔的变量名（如 node.ifTrue），用 Python 正则处理。
sed -i \
    's|from helpers\.visitor_helpers import handles, build_lookup_table$|from helpers.visitor_helpers import handles, build_lookup_table, visit_with_table|' \
    engine/basic_block_visitor.py

python3 - << 'PYEOF'
import re

path = "engine/basic_block_visitor.py"
with open(path) as fh:
    src = fh.read()

# 匹配形如 word.word.visit(lookup_table=self.lookup_table)
# 或        word.visit(lookup_table=self.lookup_table)
src = re.sub(
    r"([\w]+(?:\.[\w]+)*)\.visit\(lookup_table=self\.lookup_table\)",
    lambda m: "visit_with_table({}, self.lookup_table)".format(m.group(1)),
    src
)

with open(path, "w") as fh:
    fh.write(src)
print("  已修复：engine/basic_block_visitor.py")
PYEOF

# =============================================================================
# 8. 修复 B：大型设计上的 MemoryError
#
# 问题根因：
#   execution_engine.py 在整合各 cycle 的路径结果时，
#   对 ReplayableMergeResults / LazyProduct 等惰性迭代器调用 list()，
#   强制将所有路径物化到内存。OR1200 等大型设计路径数量极多，
#   会触发 MemoryError。
#
# 修复方案：
#   改用 itertools.chain 保持惰性求值，
#   只在 DFS 实际消费路径时才逐条产生，避免整体物化。
# =============================================================================
info "修复 B：大型设计上的 MemoryError..."

python3 - << 'PYEOF'
import re, sys

path = "engine/execution_engine.py"
with open(path) as fh:
    src = fh.read()

# 幂等检查：已修复则跳过
if "itertools.chain" in src:
    print("  已跳过（已修复）：engine/execution_engine.py")
    sys.exit(0)

# 定位标志：这一行在原始代码中唯一存在
if "merged = list(merged)" not in src:
    print("  警告：未找到目标代码段，请手动检查 engine/execution_engine.py",
          file=sys.stderr)
    sys.exit(0)

# 用正则替换整个代码块（从 "# NEW" 注释到 .extend(merged) 行）
pattern = re.compile(
    r"( {8}# NEW.*?combined_per_module\[module_name\]\.extend\(merged\))",
    re.DOTALL
)
new_block = (
    "        # Flatten all cycles into one combined per-module result list.\n"
    "        # Use itertools.chain to avoid materializing large lazy iterators into memory.\n"
    "        import itertools\n"
    "        combined_per_module = {}\n"
    "        for module_name in keys:\n"
    "            cycle_iters = [cycle_results.get(module_name, []) for cycle_results in per_cycle_results]\n"
    "            if len(cycle_iters) == 1:\n"
    "                combined_per_module[module_name] = cycle_iters[0]\n"
    "            else:\n"
    "                combined_per_module[module_name] = itertools.chain(*cycle_iters)"
)

src, n = pattern.subn(new_block, src)
if n:
    with open(path, "w") as fh:
        fh.write(src)
    print("  已修复：engine/execution_engine.py")
else:
    print("  警告：正则匹配失败，请手动修复 engine/execution_engine.py",
          file=sys.stderr)
PYEOF

# =============================================================================
# 9. 启动 Redis（供 --use_cache 选项使用）
# =============================================================================
info "启动 Redis..."
if redis-cli ping &>/dev/null; then
    warn "Redis 已在运行"
else
    redis-server --daemonize yes --logfile /tmp/redis-sylqsv.log
    sleep 1
    redis-cli ping | grep -q PONG \
        && info "  Redis 启动成功" \
        || error "Redis 启动失败，请检查 /tmp/redis-sylqsv.log"
fi

# =============================================================================
# 10. 冒烟测试（updowncounter，应在 1 秒内找到 4 条可行路径）
# =============================================================================
info "冒烟测试（designs/test-designs/updowncounter.v）..."
smoke_out=$(python3 -m main 1 --sv designs/test-designs/updowncounter.v \
               --explore_time=10 2>&1)
if echo "$smoke_out" | grep -q "Paths explored (feasible): 4"; then
    info "  冒烟测试通过 ✓  （找到 4 条可行路径）"
else
    warn "  冒烟测试输出异常，请检查："
    echo "$smoke_out" | tail -20
fi

deactivate

# =============================================================================
# 完成提示
# =============================================================================
echo ""
echo -e "${GREEN}======================================================"
echo " SylQ-SV 环境搭建完成！"
echo "======================================================${NC}"
echo ""
echo "每次使用前（若已在 SylQ-SV 目录下，省略 cd 步骤）："
echo "  cd SylQ-SV"
echo "  source venv312/bin/activate"
echo "  redis-server --daemonize yes   # 若 Redis 未运行"
echo ""
echo "Kick-the-tires 测试（OR1200，5 分钟，启用缓存）："
echo "  python3 -m main 1 --sv designs/benchmarks/or1200/or1200.F \\"
echo "          --use_cache --explore_time=300 > out.txt"
echo ""
echo "探索模式（无断言，1 小时；两条命令用于对比缓存效果）："
echo "  python3 -m main 1 --sv designs/benchmarks/or1200/or1200.F \\"
echo "          --use_cache --explore_time=3600 > out-cache.txt"
echo "  python3 -m main 1 --sv designs/benchmarks/or1200/or1200.F \\"
echo "          --explore_time=3600 > out-nocache.txt"
echo ""
echo "断言检查（先在顶层模块中嵌入 SVA 断言，最多探索 6 个时钟周期）："
echo "  python3 -m main 6 --sv designs/benchmarks/or1200/or1200.F \\"
echo "          --use_cache > out.txt"
echo ""
echo "常用选项："
echo "  --sv                      启用 SystemVerilog 解析器"
echo "  --use_cache               启用 Redis SMT 查询缓存"
echo "  --explore_time=N          N 秒后超时停止"
echo "  --max-cross-module-paths=N  限制跨模块路径组合数上限"
echo "  --log-level=DEBUG/INFO    控制日志详细程度"
echo "  --top MODULE              指定顶层模块名"
