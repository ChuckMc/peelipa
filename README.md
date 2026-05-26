<!--
╔══════════════════════════════════════════════════════════════════════╗
║  DreamSeed 种梦计划 — AI创造者大赛  官方 README 模板                ║
║                                                                      ║
║  使用说明：                                                          ║
║  1. 将本模板放在参赛仓库根目录 README.md 的顶部                       ║
║  2. 头图使用 DreamField 官方公开活动图片地址                         ║
║  3. 请保留 DREAMFIELD_README_HEADER_START / END 标识                 ║
║  4. 分割线以下供创作者自由编写项目内容                               ║
╚══════════════════════════════════════════════════════════════════════╝
-->

<!-- DREAMFIELD_README_HEADER_START -->

<p align="center">
  <a href="https://www.dreamfield.top">
    <img src="https://www.dreamfield.top/dream-field/contest-readme/assets/dreamseed-readme-banner.png" alt="DreamSeed 种梦计划参赛作品" width="100%" />
  </a>
</p>

<!-- DREAMFIELD_README_HEADER_END -->

---

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://img.shields.io/badge/peelipa-v1.0-8A2BE2?style=flat-square&logo=python&logoColor=white&labelColor=1a1a2e">
    <img src="https://img.shields.io/badge/peelipa-v1.0-8A2BE2?style=flat-square&logo=python&logoColor=white&labelColor=white" alt="peelipa">
  </picture>
  <img src="https://img.shields.io/github/license/ChuckMc/peelipa?style=flat-square&color=blue" alt="License">
  <img src="https://img.shields.io/badge/platform-macOS-lightgrey?style=flat-square&logo=apple" alt="Platform">
  <img src="https://img.shields.io/badge/python-3.8%2B-blue?style=flat-square&logo=python" alt="Python">
  <img src="https://img.shields.io/badge/iOS-ObjC%20%7C%20Swift-critical?style=flat-square&logo=apple" alt="iOS">
  <img src="https://img.shields.io/badge/PRs-welcome-brightgreen?style=flat-square" alt="PRs Welcome">
</p>

<h1 align="center">🔍 peelipa</h1>
<p align="center"><strong>IPA Decryption & Header Export — Objective-C + Swift, one command.</strong></p>
<p align="center"><strong>IPA 脱壳 & 头文件导出工具 — 同时支持 ObjC 和 Swift，一行搞定。</strong></p>

<br>

<p align="center">
  <img src="docs/demo.svg" alt="peelipa demo" width="720">
</p>

<br>

---

## ✨ Features / 功能

| Feature | 功能 | Description |
|---------|------|-------------|
| 🔐 **Encryption Detection** | 加密检测 | Auto-detect Mach-O cryptid status via `otool` |
| 🏗️ **Header Export** | 头文件导出 | Dump all ObjC headers via `class-dump` |
| 📦 **Auto Repack** | 自动打包 | Repack decrypted IPA without signature |
| 💎 **Swift Interface** | Swift 接口导出 | Extract Swift symbols via `nm` + `swift-demangle` |
| 🗂️ **Multi-format** | 多格式支持 | Support `.ipa` and `.xcarchive` |
| 🖥️ **Fat Binary** | 胖二进制处理 | Auto thin to arm64 when needed |
| 📊 **Class Statistics** | 类统计 | Count exported classes, methods, protocols |
| 📝 **Markdown Summary** | 摘要导出 | Generate readable Markdown catalog of all headers |
| 📋 **JSON Output** | JSON 输出 | Machine-readable output for CI/toolchain integration |

---

## 🚀 Quick Start / 快速开始

### Install / 安装

```bash
git clone https://github.com/ChuckMc/peelipa.git
cd peelipa
chmod +x install.sh
./install.sh
```

### Usage / 使用

```bash
# Basic — decrypt / dump headers / repack
peelipa path/to/App.ipa

# Specify output directory
peelipa path/to/App.ipa -o ~/Desktop/dump_output

# Force overwrite
peelipa path/to/App.ipa -f

# Headers only, no repack
peelipa path/to/App.ipa --no-repack

# Markdown summary with class statistics
peelipa path/to/App.ipa --markdown

# Machine-readable JSON output
peelipa path/to/App.ipa --json

# Extract Swift interface stubs too
peelipa path/to/App.ipa --swift

# Process xcarchive
peelipa path/to/App.xcarchive
```

### Output Structure / 输出结构

```
output/
└── AppName/
    ├── AppName-unsigned.ipa         # Decrypted IPA (unsigned)
    ├── AppName-summary.md           # Markdown catalog (with --markdown)
    ├── AppName-report.json          # JSON report (with --json)
    ├── AppName.swiftinterface       # Swift interface stub (with --swift)
    └── Headers/                     # ObjC header files
        ├── AppDelegate.h
        ├── ViewController.h
        ├── SomeClass.h
        └── ...
```

---

## 🎯 What Makes This Different / 差异化亮点

| Capability | peelipa | Manual class-dump |
|------------|----------|-------------------|
| Encryption check | ✅ Auto-detect | ❌ Manual `otool` |
| Repack to IPA | ✅ Automatic | ❌ Manual zip |
| xcarchive support | ✅ Native | ❌ Extract manually |
| Fat binary handling | ✅ Auto thin | ❌ Manual `lipo` |
| **Swift interface** | ✅ `--swift` | ❌ N/A |
| Class/Protocol/Method stats | ✅ `--stats` / `--markdown` | ❌ N/A |
| JSON report | ✅ `--json` | ❌ N/A |

---

## 🔧 How It Works / 工作原理

```
Input .ipa
    │
    ▼
Unzip → Locate .app → Find Mach-O
    │
    ▼
otool -l → Check LC_ENCRYPTION_INFO cryptid
    │
    ├── cryptid=0 (decrypted)
    │       │
    │       ├── class-dump -H -o Headers/   ◄── ObjC headers
    │       ├── nm + swift-demangle         ◄── Swift interface (--swift)
    │       ├── Remove _CodeSignature
    │       └── zip → AppName-unsigned.ipa  ◄── Decrypted IPA
    │
    └── cryptid=1 (encrypted)
            │
            └── Show replacement guide
```

### Encryption Status / 加密状态说明

| Status | cryptid | Action |
|--------|---------|--------|
| ✅ **Decrypted** / 已解密 | `0` | Headers exported + IPA repacked |
| ❌ **Encrypted** / ��加密 | `1` | Guide shown for binary replacement |

### Swift Interface Export

```bash
peelipa App.ipa --swift
# Output: output/AppName/AppName.swiftinterface
```

Generates a `.swiftinterface` stub from binary symbols via `nm` + `swift-demangle` — showing class declarations, protocol declarations, and method signatures for the Swift portions of the app.

For encrypted IPAs (e.g., directly from App Store):

1. **Option A (Jailbroken device)**: Use `dumpdecrypted` or `frida-ios-dump` to get decrypted binary
2. **Option B (Already decrypted)**: Replace the encrypted binary in `.app` and re-run `peelipa`

---

## ⚙️ Advanced Usage / 高级用法

### Swift Interface Export

```bash
peelipa App.ipa --swift
# Output: output/AppName/AppName.swiftinterface
```

Generates a `.swiftinterface` stub from binary symbols via `nm` + `swift-demangle` — showing class declarations, protocol declarations, and method signatures for the Swift portions of the app.

### JSON Report

```bash
peelipa App.ipa --json
# Output: output/AppName/AppName-report.json
```

```json
{
  "app_name": "AppName",
  "decrypted": true,
  "archs": {"arm64": 0},
  "header_count": 142,
  "class_count": 38,
  "protocol_count": 12,
  "method_count": 514,
  "output_ipa": "output/AppName/AppName-unsigned.ipa",
  "headers_dir": "output/AppName/Headers"
}
```

### Markdown Summary

```bash
peelipa App.ipa --markdown
# Output: output/AppName/AppName-summary.md
```

Generates a browsable catalog with class hierarchy, method lists, and protocol references — perfect for sharing or documentation.

### Headers Only

```bash
peelipa App.ipa --no-repack
```

Skips the unsigned IPA repack step when you only need the headers.

### Process xcarchive

```bash
peelipa App.xcarchive
```

---

## 📋 Dependencies / 依赖

| Tool | Purpose | Bundled? |
|------|---------|----------|
| Python 3 | Runtime | macOS built-in |
| Xcode CLT | `otool`, `lipo`, `nm`, `swift-demangle` | `install.sh` checks |
| class-dump | Header export | ✅ Auto-compiled by `install.sh` |

---

## 🧪 Development

```bash
# Tests
pytest tests/

# With coverage
pytest tests/ --cov=peelipa --cov-report=term-missing

# Lint
ruff check peelipa.py
```

---

## 📸 Screenshots

| Decrypted IPA | Encrypted IPA | Markdown Summary |
|:---:|:---:|:---:|
| ![decrypted](docs/screenshot-decrypted.png) | ![encrypted](docs/screenshot-encrypted.png) | ![summary](docs/screenshot-summary.png) |

---

## ⚠️ Notes / 注意事项

- Unsigned IPAs **cannot be installed** on non-jailbroken devices
- Only the **main binary** is analyzed; embedded frameworks are not class-dumped
- Pure Swift code **cannot** produce ObjC headers via class-dump (use `--swift` for Swift symbols)
- This tool is intended for **learning and research purposes only**

---

## 🤝 Contributing

PRs are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

**Ideas for contribution:**
- ~~Add Swift header stub generation~~ ✅ Done
- Support embedded framework dump
- Integration with Hopper/Ghidra
- Web UI for browsing headers

---

## 📄 License

MIT

---

<p align="center">
  <sub>Built with 🐍 for the iOS reverse engineering community.</sub>
  <br>
  <sub>DreamSeed 种梦计划 — AI创造者大赛参赛作品</sub>
</p>
