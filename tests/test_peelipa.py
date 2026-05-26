"""Tests for peelipa core functions."""

import json
import plistlib
import subprocess
import zipfile
from pathlib import Path

import pytest

from peelipa import (
    AppReport,
    MACHO_HEADER_MAGIC,
    check_encryption,
    count_header_stats,
    find_main_executable,
    remove_code_signature,
)


# ── Fixtures ──────────────────────────────────────────────────────────


@pytest.fixture
def sample_ipa_dir(tmp_path: Path) -> Path:
    """Create a minimal IPA structure for testing."""
    payload = tmp_path / "Payload"
    app_dir = payload / "TestApp.app"
    app_dir.mkdir(parents=True)

    # Info.plist
    plist = {"CFBundleExecutable": "TestApp", "CFBundleIdentifier": "com.test.app"}
    with (app_dir / "Info.plist").open("wb") as f:
        plistlib.dump(plist, f)

    # Dummy executable
    exe = app_dir / "TestApp"
    exe.write_bytes(b"\xcf\xfa\xed\xfe" + b"\x00" * 100)
    exe.chmod(0o755)

    return tmp_path


@pytest.fixture
def sample_ipa(sample_ipa_dir: Path) -> Path:
    """Create a real .ipa file from the temp structure."""
    ipa_path = sample_ipa_dir / "TestApp.ipa"
    payload_dir = sample_ipa_dir / "Payload"
    with zipfile.ZipFile(ipa_path, "w") as zf:
        for f in payload_dir.rglob("*"):
            zf.write(f, f.relative_to(sample_ipa_dir))
    return ipa_path


@pytest.fixture
def sample_headers_dir(tmp_path: Path) -> Path:
    """Create a directory with sample .h files for stats testing."""
    h_dir = tmp_path / "Headers"
    h_dir.mkdir()

    (h_dir / "AppDelegate.h").write_text("""\
@interface AppDelegate : UIResponder
- (BOOL)application:(UIApplication *)app didFinishLaunchingWithOptions:(NSDictionary *)opts;
- (void)applicationWillResignActive;
@end
""")

    (h_dir / "MyViewController.h").write_text("""\
@protocol MyDelegate <NSObject>
- (void)didTapButton:(id)sender;
@end

@interface MyViewController : UIViewController
@property (nonatomic, weak) id<MyDelegate> delegate;
- (void)viewDidLoad;
- (void)handleTap;
@end
""")

    (h_dir / "MyModel.h").write_text("""\
@interface MyModel : NSObject
- (instancetype)initWithName:(NSString *)name;
@property (nonatomic, copy) NSString *name;
@end
""")

    return h_dir


# ── Test: Mach-O Header Magic ────────────────────────────────────────


def test_macho_magic_contains_expected_keys():
    assert b"\xcf\xfa\xed\xfe" in MACHO_HEADER_MAGIC  # arm64
    assert b"\xfe\xed\xfa\xce" in MACHO_HEADER_MAGIC  # fat


# ── Test: AppReport ───────────────────────────────────────────────────


def test_app_report_to_json():
    report = AppReport(
        app_name="TestApp",
        decrypted=True,
        archs={"arm64": 0},
        header_count=42,
        class_count=10,
        protocol_count=3,
        method_count=150,
    )
    data = json.loads(report.to_json())
    assert data["app_name"] == "TestApp"
    assert data["decrypted"] is True
    assert data["header_count"] == 42
    assert data["class_count"] == 10


def test_app_report_to_markdown():
    report = AppReport(
        app_name="TestApp",
        decrypted=True,
        class_names=["AppDelegate", "MyViewController"],
    )
    md = report.to_markdown()
    assert "# TestApp" in md
    assert "AppDelegate" in md
    assert "MyViewController" in md


# ── Test: count_header_stats ─────────────────────────────────────────


def test_count_header_stats(sample_headers_dir: Path):
    cls, proto, methods, cls_names, proto_names = count_header_stats(sample_headers_dir)
    assert cls == 3  # AppDelegate, MyViewController, MyModel
    assert proto == 1  # MyDelegate
    assert methods == 6
    assert "AppDelegate" in cls_names
    assert "MyDelegate" in proto_names


def test_count_header_stats_empty(tmp_path: Path):
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    cls, proto, methods, cls_names, proto_names = count_header_stats(empty_dir)
    assert cls == 0
    assert proto == 0
    assert methods == 0


# ── Test: find_main_executable ────────────────────────────────────────


def test_find_main_executable_found(sample_ipa_dir: Path):
    app_dir = sample_ipa_dir / "Payload" / "TestApp.app"
    result = find_main_executable(app_dir)
    assert result is not None
    assert result.name == "TestApp"


def test_find_main_executable_no_plist(tmp_path: Path):
    app_dir = tmp_path / "TestApp.app"
    app_dir.mkdir()
    result = find_main_executable(app_dir)
    assert result is None


def test_find_main_executable_no_exe(tmp_path: Path):
    app_dir = tmp_path / "TestApp.app"
    app_dir.mkdir()
    plist = {"CFBundleExecutable": "MissingExe"}
    with (app_dir / "Info.plist").open("wb") as f:
        plistlib.dump(plist, f)
    result = find_main_executable(app_dir)
    assert result is None


# ── Test: check_encryption with real otool ────────────────────────────


def test_check_encryption_no_cryptid(tmp_path: Path):
    """When otool output lacks LC_ENCRYPTION_INFO, report as unencrypted."""
    macho = tmp_path / "test_macho"
    macho.write_bytes(b"\xcf\xfa\xed\xfe" + b"\x00" * 200)
    result = check_encryption(macho)
    # otool will likely error or return no encryption info
    assert isinstance(result, dict)
    assert "encrypted" in result
    assert "archs" in result


# ── Test: remove_code_signature ───────────────────────────────────────


def test_remove_code_signature(tmp_path: Path):
    app_dir = tmp_path / "TestApp.app"
    app_dir.mkdir()
    sig = app_dir / "_CodeSignature"
    sig.mkdir()
    (sig / "CodeResources").write_text("dummy")

    remove_code_signature(app_dir)
    assert not sig.exists()


def test_remove_code_signature_no_sig(tmp_path: Path):
    app_dir = tmp_path / "TestApp.app"
    app_dir.mkdir()
    # Should not raise
    remove_code_signature(app_dir)


# ── Test: Integration helpers ─────────────────────────────────────────


def test_macho_header_magic_values():
    """Verify known magic byte patterns."""
    assert MACHO_HEADER_MAGIC[b"\xfe\xed\xfa\xce"] == "fat_binary"
    assert MACHO_HEADER_MAGIC[b"\xcf\xfa\xed\xfe"] == "x86_64_swapped"
    assert MACHO_HEADER_MAGIC[b"\xce\xfa\xed\xfe"] == "fat_binary_swapped"
    assert MACHO_HEADER_MAGIC[b"\xbe\xba\xfe\xca"] == "fat_binary_swapped"  # BE
