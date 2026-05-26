#!/usr/bin/env python3
"""
peelipa — IPA 脱壳 & ObjC 头文件导出工具

功能:
  1. 解析 .ipa 文件，检测 Mach-O 是否已解密
  2. 若已解密 → class-dump 导出头文件 + 重新打包
  3. 若未解密 → 提示并提供替换解密的二进制指引

依赖:
  - Python 3 (macOS 自带)
  - class-dump: https://github.com/nygard/class-dump
  - Xcode Command Line Tools (otool, lipo)
"""

import argparse
import json
import os
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


# ── 常量 ──────────────────────────────────────────────────────────────

SCRIPT_DIR = Path(__file__).resolve().parent
BIN_DIR = SCRIPT_DIR / "bin"
CLASS_DUMP_PATH = BIN_DIR / "class-dump"
DEFAULT_OUTPUT = Path.cwd() / "output"

MACHO_HEADER_MAGIC = {
    b"\xfe\xed\xfa\xce": "fat_binary",
    b"\xce\xfa\xed\xfe": "fat_binary_swapped",
    b"\xfe\xed\xfa\xcf": "x86_64",
    b"\xcf\xfa\xed\xfe": "x86_64_swapped",
    b"\xca\xfe\xba\xbe": "fat_binary",
    b"\xbe\xba\xfe\xca": "fat_binary_swapped",
    b"\xfa\xed\xfe\xcf": "arm64",
    b"\xcf\xfe\xed\xfa": "arm64_swapped",
}


# ── 日志 ──────────────────────────────────────────────────────────────

def info(msg: str):
    print(f"  [*] {msg}")

def success(msg: str):
    print(f"  [+] {msg}")

def warn(msg: str):
    print(f"  [!] {msg}")

def error(msg: str):
    print(f"  [-] {msg}")


# ── 数据结构 ──────────────────────────────────────────────────────────

@dataclass
class AppReport:
    """Machine-readable report for --json and --markdown output."""
    app_name: str = ""
    decrypted: bool = False
    archs: dict = field(default_factory=dict)
    header_count: int = 0
    class_count: int = 0
    protocol_count: int = 0
    method_count: int = 0
    class_names: list[str] = field(default_factory=list)
    protocol_names: list[str] = field(default_factory=list)
    output_ipa: str = ""
    headers_dir: str = ""

    def to_json(self) -> str:
        return json.dumps({
            "app_name": self.app_name,
            "decrypted": self.decrypted,
            "archs": self.archs,
            "header_count": self.header_count,
            "class_count": self.class_count,
            "protocol_count": self.protocol_count,
            "method_count": self.method_count,
            "output_ipa": self.output_ipa,
            "headers_dir": self.headers_dir,
        }, indent=2, ensure_ascii=False)

    def to_markdown(self) -> str:
        lines = [
            f"# {self.app_name} — Header Summary",
            "",
            f"- **Decrypted**: {'Yes' if self.decrypted else 'No'}",
            f"- **Headers**: {self.header_count}",
            f"- **Classes**: {self.class_count}",
            f"- **Protocols**: {self.protocol_count}",
            f"- **Methods**: {self.method_count}",
            "",
        ]
        if self.class_names:
            lines.append("## Classes")
            lines.append("")
            for name in sorted(self.class_names):
                lines.append(f"- `{name}`")
            lines.append("")
        if self.protocol_names:
            lines.append("## Protocols")
            lines.append("")
            for name in sorted(self.protocol_names):
                lines.append(f"- `{name}`")
            lines.append("")
        return "\n".join(lines)


def count_header_stats(headers_dir: Path) -> tuple[int, int, int, list[str], list[str]]:
    """
    Scan dumped headers to count classes, protocols, and methods.
    Returns (class_count, protocol_count, method_count, class_names, protocol_names).
    """
    classes = set()
    protocols = set()
    total_methods = 0

    for h_file in sorted(headers_dir.glob("*.h")):
        content = h_file.read_text(encoding="utf-8", errors="replace")

        # Count @interface declarations
        found_classes = re.findall(r"@interface\s+(\w+)", content)
        classes.update(found_classes)

        # Count @protocol declarations
        found_protocols = re.findall(r"@protocol\s+(\w+)", content)
        protocols.update(found_protocols)

        # Count method declarations
        total_methods += len(re.findall(r"^[-+]\s*\(", content, re.MULTILINE))

    return len(classes), len(protocols), total_methods, sorted(classes), sorted(protocols)


# ── 工具函数 ──────────────────────────────────────────────────────────

def check_dependencies() -> bool:
    """检查所需外部���具是否可用。"""
    ok = True

    # class-dump
    if not CLASS_DUMP_PATH.exists():
        warn(f"class-dump 未找到: {CLASS_DUMP_PATH}")
        warn("请运行 install.sh 安装 class-dump, 或手动放置到 bin/ 目录")
        ok = False
    else:
        st = os.stat(CLASS_DUMP_PATH)
        if not st.st_mode & stat.S_IXUSR:
            CLASS_DUMP_PATH.chmod(st.st_mode | stat.S_IXUSR)

    # otool
    if not shutil.which("otool"):
        warn("otool 未找到，请安装 Xcode Command Line Tools")
        ok = False

    # lipo
    if not shutil.which("lipo"):
        warn("lipo 未找到，请安装 Xcode Command Line Tools")
        ok = False

    return ok


def find_main_executable(app_dir: Path) -> Optional[Path]:
    """
    在解压后的 .app 目录中找到主可执行文件。
    从 Info.plist 的 CFBundleExecutable 字段获取。
    """
    plist_path = app_dir / "Info.plist"
    if not plist_path.exists():
        # 搜索子目录
        for sub in app_dir.iterdir():
            if sub.suffix == ".app":
                return find_main_executable(sub)
        return None

    try:
        with open(plist_path, "rb") as f:
            plist = plistlib.load(f)
        executable_name = plist.get("CFBundleExecutable")
        if executable_name:
            exe_path = app_dir / executable_name
            if exe_path.exists():
                return exe_path
            # 递归搜索子 app
            for sub in app_dir.iterdir():
                if sub.suffix == ".app":
                    result = find_main_executable(sub)
                    if result:
                        return result
        return None
    except Exception:
        return None


def check_encryption(macho_path: Path) -> dict:
    """
    使用 otool 检测 Mach-O 加密状态。
    返回: {"encrypted": bool, "cryptid": int, "archs": dict}
    """
    result = {"encrypted": False, "cryptid": 0, "archs": {}}

    try:
        output = subprocess.check_output(
            ["otool", "-l", str(macho_path)],
            stderr=subprocess.STDOUT,
            timeout=30,
        ).decode("utf-8", errors="replace")
    except subprocess.CalledProcessError as e:
        warn(f"otool 执行失败: {e}")
        return result
    except subprocess.TimeoutExpired:
        warn("otool 超时")
        return result

    current_arch = None
    for line in output.split("\n"):
        line = line.strip()

        # 检测架构段
        if "Load command" in line:
            if current_arch and current_arch.get("cryptid") is not None:
                result["archs"][current_arch["name"]] = current_arch["cryptid"]
            current_arch = None
        if line.startswith("arch "):
            current_arch = {"name": line.split("arch ")[-1].strip(), "cryptid": None}
        elif current_arch is None and line.startswith("cmd LC_ENCRYPTION_INFO"):
            current_arch = {"name": "arm64", "cryptid": None}

        if "cmd LC_ENCRYPTION_INFO" in line or "cmd LC_ENCRYPTION_INFO_64" in line:
            if current_arch is None:
                current_arch = {"name": "unknown", "cryptid": None}

        if current_arch is not None and "cryptid" in line:
            try:
                cryptid = int(line.split()[-1])
                current_arch["cryptid"] = cryptid
                result["archs"][current_arch["name"]] = cryptid
            except (ValueError, IndexError):
                pass

    # 检查未关闭的 arch
    if current_arch and current_arch.get("cryptid") is not None and current_arch["name"] not in result["archs"]:
        result["archs"][current_arch["name"]] = current_arch["cryptid"]

    if not result["archs"]:
        result["archs"]["unknown"] = 0

    # 任意架构加密即为加密
    result["encrypted"] = any(cid != 0 for cid in result["archs"].values())
    result["cryptid"] = max(result["archs"].values()) if result["archs"] else 0

    return result


def run_class_dump(macho_path: Path, output_dir: Path, arch: Optional[str] = None) -> bool:
    """运行 class-dump 导出 ObjC 头文件。"""
    cmd = [str(CLASS_DUMP_PATH), "-H", "-o", str(output_dir)]
    if arch:
        cmd.extend(["--arch", arch])
    cmd.append(str(macho_path))

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=120,
        )
        if result.returncode != 0:
            warn(f"class-dump 返回错误: {result.returncode}")
            if result.stderr:
                for line in result.stderr.split("\n")[:5]:
                    warn(f"  {line}")
            return False

        # 检查是否导出了头文件
        header_count = sum(1 for _ in output_dir.glob("*.h"))
        if header_count == 0:
            warn("class-dump 未导出任何头文件（可能只含 Swift 代码）")
            return False

        success(f"导出了 {header_count} 个头文件")
        return True

    except subprocess.TimeoutExpired:
        warn("class-dump 超时")
        return False
    except FileNotFoundError:
        warn("class-dump 未找到")
        return False


def repack_ipa(extract_dir: Path, output_path: Path) -> bool:
    """将解压后的 Payload 重新打包为 .ipa（不带签名）。"""
    payload_dir = extract_dir / "Payload"
    if not payload_dir.exists():
        error("未找到 Payload 目录，无法打包")
        return False

    try:
        with zipfile.ZipFile(output_path, "w", zipfile.ZIP_DEFLATED) as zf:
            for root, dirs, files in os.walk(payload_dir):
                for file in files:
                    file_path = Path(root) / file
                    arcname = f"Payload/{file_path.relative_to(payload_dir.parent / 'Payload')}"
                    zf.write(file_path, arcname)

        success(f"脱壳 IPA 已生成: {output_path}")
        return True

    except Exception as e:
        error(f"打包失败: {e}")
        return False


def remove_code_signature(app_dir: Path) -> bool:
    """
    移除代码签名（_CodeSignature 和 code signature 资源）。
    注意：这不会让未解密的 IPA 变成解密状态，仅用于重新打包。
    """
    code_sig = app_dir / "_CodeSignature"
    if code_sig.exists():
        shutil.rmtree(code_sig)

    # 移除 CodeResources 签名相关
    for f in app_dir.rglob("CodeResources"):
        try:
            f.unlink()
        except OSError:
            pass

    return True


def handle_encrypted_ipa(macho_path: Path, app_dir: Path, enc_info: dict):
    """处理加密的 IPA — 给出替换指引。"""
    app_name = app_dir.name
    print()
    warn(f"{'='*60}")
    warn(f"  此 IPA 仍处于加密状态 (cryptid={enc_info['cryptid']})")
    warn(f"{'='*60}")
    print()
    info("脱壳加密 IPA 需要已解密的二进制文件。")
    info("替换步骤:")
    print(f"    1. 在越狱设备上获取已解密的二进制（如通过 dumpdecrypted 或 frida-ios-dump）")
    print(f"    2. 将解密的二进制文件放到本地")
    print(f"    3. 用以下命令替换加密的二进制:")
    print(f"       cp /path/to/decrypted_binary '{macho_path}'")
    print(f"    4. 重新运行 dumptool 对此 IPA 进行操作")
    print()

    # 显示可用的架构和加密信息
    info("加密信息:")
    for arch_name, cryptid in enc_info["archs"].items():
        status = "加密" if cryptid != 0 else "未加密"
        print(f"      {arch_name}: cryptid={cryptid} ({status})")
    print()

    return False


# ── 主逻辑 ────────────────────────────────────────────────────────────

def process_ipa(ipa_path: Path, output_dir: Path, force: bool = False, no_repack: bool = False) -> tuple:
    """处理一个 IPA 文件的主流程。返回 (ok, app_output, headers_dir, unsigned_ipa_path)."""
    ipa_name = ipa_path.stem
    app_output = output_dir / ipa_name
    header_output = app_output / "Headers"
    unsigned_ipa = app_output / f"{ipa_name}-unsigned.ipa"
    headers_dir: Optional[Path] = header_output if header_output.exists() else None

    # 检查输出目录
    if app_output.exists():
        if not force:
            error(f"输出目录已存在: {app_output} (使用 -f 覆盖)")
            return False, None, None, None
        shutil.rmtree(app_output)
    app_output.mkdir(parents=True)

    # ── 1. 解包 IPA ──
    info(f"正在解包: {ipa_path.name}")
    extract_dir = Path(tempfile.mkdtemp(suffix="_ipa_extract"))
    try:
        with zipfile.ZipFile(ipa_path, "r") as zf:
            zf.extractall(extract_dir)

        payload_dir = extract_dir / "Payload"
        if not payload_dir.exists():
            error("无效的 IPA: 未找到 Payload 目录")
            return False, None, None, None

        # 找到 .app
        app_dirs = list(payload_dir.glob("*.app"))
        if not app_dirs:
            error("无效的 IPA: Payload 中未找到 .app")
            return False, None, None, None
        app_dir = app_dirs[0]

        # ── 2. 定位主可执行文件 ──
        info(f"正在定位主可执行文件...")
        macho_path = find_main_executable(app_dir)
        if not macho_path:
            error("无法确定主可执行文件")
            return False, None, None, None
        info(f"主可执行文件: {macho_path.relative_to(extract_dir)}")

        # ── 3. 检测加密状态 ──
        info(f"正在检测加密状态...")
        enc_info = check_encryption(macho_path)

        if enc_info["encrypted"]:
            handle_encrypted_ipa(macho_path, app_dir, enc_info)
            return False, None, None, None

        success("IPA 已解密，继续处理")
        print()

        # ── 4. 移除签名 ──
        info("正在移除代码签名...")
        remove_code_signature(app_dir)

        # ── 5. 重新打包（除非 --no-repack）──
        if not no_repack:
            info("正在重新打包为无签名 IPA...")
            repack_ipa(extract_dir, unsigned_ipa)
        else:
            info("跳过重新打包 (--no-repack)")

        # ── 5. class-dump 导出头文件 ──
        info(f"正在导出 ObjC 头文件...")
        header_output.mkdir(parents=True, exist_ok=True)

        # 如果 Mach-O 在子目录中（比如 Watch 或 PlugIns），用主二进制
        # 这里用从 Plist 找到的主二进制
        dump_success = run_class_dump(macho_path, header_output)

        # 如果是 fat binary，尝试 thin 到 arm64 再 dump
        if not dump_success:
            warn("尝试 thin 到 arm64 后再次 dump...")
            thin_path = app_output / "thin_executable"
            try:
                subprocess.run(
                    ["lipo", str(macho_path), "-thin", "arm64", "-output", str(thin_path)],
                    capture_output=True,
                    timeout=30,
                    check=True,
                )
                run_class_dump(thin_path, header_output)
                thin_path.unlink(missing_ok=True)
            except subprocess.CalledProcessError:
                warn("lipo thin 失败")
            except subprocess.TimeoutExpired:
                warn("lipo 超时")

        print()
        success(f"处理完成!")
        info(f"脱壳 IPA: {unsigned_ipa}")
        info(f"头文件目录: {header_output}")
        if header_output.exists():
            h_count = len(list(header_output.glob("*.h")))
            info(f"头文件数量: {h_count}")
        print()

        return True, app_output, header_output, unsigned_ipa

    finally:
        # 清理临时解压目录
        shutil.rmtree(extract_dir, ignore_errors=True)


def generate_report(
    app_name: str,
    decrypted: bool,
    enc_info: dict,
    app_output: Path,
    header_output: Path,
    unsigned_ipa: Path,
    print_report: bool = False,
) -> AppReport:
    """Generate AppReport with header statistics."""
    report = AppReport(app_name=app_name, decrypted=decrypted, archs=enc_info.get("archs", {}))

    if header_output and header_output.exists():
        cls_count, proto_count, mth_count, cls_names, proto_names = count_header_stats(header_output)
        report.header_count = len(list(header_output.glob("*.h")))
        report.class_count = cls_count
        report.protocol_count = proto_count
        report.method_count = mth_count
        report.class_names = cls_names
        report.protocol_names = proto_names

    if unsigned_ipa and unsigned_ipa.exists():
        report.output_ipa = str(unsigned_ipa)
    if header_output:
        report.headers_dir = str(header_output)

    if print_report:
        print()
        info(f"类 (Classes):   {report.class_count}")
        info(f"协议 (Protocols): {report.protocol_count}")
        info(f"方法 (Methods):   {report.method_count}")

    return report


def process_xcarchive(archive_path: Path, output_dir: Path, force: bool = False, no_repack: bool = False) -> tuple:
    """处理 .xcarchive 文件。返回 (ok, app_output, headers_dir, unsigned_ipa_path)."""
    """处理 .xcarchive 文件。"""
    info(f"检测到 .xcarchive 格式, 正在适配...")
    # xcarchive 结构: Products/Applications/*.app
    products = archive_path / "Products" / "Applications"
    if not products.exists():
        error("无效的 .xcarchive: 未找到 Products/Applications")
        return False

    app_dirs = list(products.glob("*.app"))
    if not app_dirs:
        error(".xcarchive 中未找到 .app")
        return False, None, None, None

    # 伪装成 IPA 处理流程
    app_dir = app_dirs[0]
    archive_name = archive_path.stem

    app_output = output_dir / archive_name
    header_output = app_output / "Headers"

    if app_output.exists():
        if not force:
            error(f"输出目录已存在: {app_output}")
            return False, None, None, None
        shutil.rmtree(app_output)
    app_output.mkdir(parents=True)

    macho_path = find_main_executable(app_dir)
    if not macho_path:
        error("无法定位主可执行文件")
        return False, None, None, None

    info(f"主可执行文件: {macho_path.relative_to(archive_path)}")

    enc_info = check_encryption(macho_path)
    if enc_info["encrypted"]:
        handle_encrypted_ipa(macho_path, app_dir, enc_info)
        return False, None, None, None

    success("已解密")

    info("正在导出 ObjC 头文件...")
    header_output.mkdir(parents=True)
    run_class_dump(macho_path, header_output)

    # xcarchive 打包成 IPA
    if not no_repack:
        info("正在打包为 IPA...")
        unsigned_ipa = app_output / f"{archive_name}-unsigned.ipa"
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_payload = Path(tmpdir) / "Payload"
            shutil.copytree(app_dir, tmp_payload / app_dir.name)
            with zipfile.ZipFile(unsigned_ipa, "w", zipfile.ZIP_DEFLATED) as zf:
                for root, dirs, files in os.walk(tmp_payload):
                    for file in files:
                        fp = Path(root) / file
                        zf.write(fp, f"Payload/{file}")
    else:
        unsigned_ipa = None

    success(f"处理完成!")
    info(f"脱壳 IPA: {unsigned_ipa}")
    info(f"头文件目录: {header_output}")

    return True, app_output, header_output, unsigned_ipa


# ── CLI ───────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="peelipa — IPA 脱壳 & ObjC 头文件导出工具",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  peelipa path/to/app.ipa              # 基本用法
  peelipa path/to/app.xcarchive        # 支持 .xcarchive
  peelipa path/to/app.ipa -o ./headers # 指定输出目录
  peelipa path/to/app.ipa -f           # 覆盖已存在的输出
  peelipa path/to/app.ipa --no-dump    # 只脱壳不导出头文件
        """,
    )
    parser.add_argument("file", help=".ipa 或 .xcarchive 文件路径")
    parser.add_argument("-o", "--output", default=str(DEFAULT_OUTPUT),
                        help=f"输出目录 (默认: {DEFAULT_OUTPUT})")
    parser.add_argument("-f", "--force", action="store_true",
                        help="覆盖已存在的输出目录")
    parser.add_argument("--no-dump", action="store_true",
                        help="只重新打包，不执行 class-dump")
    parser.add_argument("--no-repack", action="store_true",
                        help="只导出头文件，不重新打包 IPA")
    parser.add_argument("--json", action="store_true",
                        help="输出 JSON 格式报告")
    parser.add_argument("--markdown", action="store_true",
                        help="导出 Markdown 格式头文件摘要")
    parser.add_argument("--stats", action="store_true",
                        help="显示类/协议/方法的统计信息")

    args = parser.parse_args()

    file_path = Path(args.file)
    output_dir = Path(args.output)

    # 检查输入文件
    if not file_path.exists():
        error(f"文件不存在: {file_path}")
        sys.exit(1)

    if file_path.suffix not in (".ipa", ".xcarchive"):
        error(f"不支持的文件格式: {file_path.suffix} (仅支持 .ipa / .xcarchive)")
        sys.exit(1)

    # 检查依赖
    info("正在检查依赖...")
    if not check_dependencies():
        error("依赖检查失败，请先运行 install.sh")
        sys.exit(1)
    success("依赖检查通过")
    print()

    # 处理
    if file_path.suffix == ".xcarchive":
        ok, app_output, headers_dir, unsigned = process_xcarchive(file_path, output_dir, args.force, args.no_repack)
    else:
        ok, app_output, headers_dir, unsigned = process_ipa(file_path, output_dir, args.force, args.no_repack)

    if not ok:
        sys.exit(1)

    # 生成报告（--stats / --json / --markdown）
    app_name = file_path.stem
    if args.json or args.markdown or args.stats:
        if headers_dir and headers_dir.exists():
            report = generate_report(app_name, True, {}, app_output, headers_dir, unsigned, print_report=args.stats)
        else:
            warn("无头文件目录可分析，跳过统计")
            report = AppReport(app_name=app_name, decrypted=True)

        if args.json:
            json_path = app_output / f"{app_name}-report.json"
            json_path.write_text(report.to_json(), encoding="utf-8")
            info(f"JSON 报告已保存: {json_path}")

        if args.markdown:
            md_path = app_output / f"{app_name}-summary.md"
            md_path.write_text(report.to_markdown(), encoding="utf-8")
            info(f"Markdown 摘要已保存: {md_path}")

    sys.exit(0)


if __name__ == "__main__":
    main()
