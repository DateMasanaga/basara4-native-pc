"""Tests for PS4 .pkg / patch manager (basara4_pkg_patch.py + tools/ps4_patch_tool.cpp)."""
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

from paths import ROOT

sys.path.insert(0, str(ROOT / "launcher"))
import basara4_cheats  # noqa: E402
import basara4_dlc  # noqa: E402
import basara4_pkg_patch  # noqa: E402


def make_sfo(entries):
    """Build a valid binary PS4 param.sfo from dict of key -> str | int."""
    items = sorted(entries.items())
    key_table = bytearray()
    data_table = bytearray()
    index = bytearray()
    for key, val in items:
        key_off = len(key_table)
        key_table += key.encode("utf-8") + b"\0"
        while len(data_table) % 4:
            data_table.append(0)
        data_off = len(data_table)
        if isinstance(val, int):
            fmt = 0x0404
            raw = struct.pack("<I", val)
            max_len = 4
        else:
            fmt = 0x0204
            raw = val.encode("utf-8") + b"\0"
            max_len = max(8, (len(raw) + 3) & ~3)
        data_table += raw + b"\0" * (max_len - len(raw))
        index += struct.pack("<HHIII", key_off, fmt, len(raw), max_len, data_off)
    while len(key_table) % 4:
        key_table.append(0)
    keys_off = 20 + len(index)
    vals_off = keys_off + len(key_table)
    header = struct.pack("<4sIIII", b"\0PSF", 0x00000101, keys_off, vals_off, len(items))
    return bytes(header + index + key_table + data_table)


def compile_patch_tool(build_dir):
    """Compile tools/ps4_patch_tool.cpp using MSYS2 CLANG64 on Windows or system clang++/g++."""
    env = os.environ.copy()
    cxx = None
    if os.name == "nt":
        msys_clang_bin = Path(r"C:\msys64\clang64\bin")
        cand = msys_clang_bin / "clang++.exe"
        if cand.is_file():
            cxx = str(cand)
            env["PATH"] = str(msys_clang_bin) + os.pathsep + env.get("PATH", "")
            os.environ["PATH"] = env["PATH"]
    if not cxx:
        cxx = shutil.which("clang++") or shutil.which("g++")
    if not cxx:
        return None
    out = Path(build_dir) / basara4_pkg_patch.tool_filename()
    cmd = [
        cxx,
        "-std=c++17",
        "-O2",
        str(ROOT / "tools" / "ps4_patch_tool.cpp"),
        str(ROOT / "tools" / "ps4_pkg_patch.cpp"),
        "-o",
        str(out),
    ]
    if os.name == "nt":
        cmd.append("-lshell32")
    res = subprocess.run(cmd, capture_output=True, text=True, env=env)
    if res.returncode != 0:
        raise RuntimeError(f"Failed compiling patch tool:\n{res.stdout}\n{res.stderr}")
    return out


class PkgPatchUnitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tool_tmp = tempfile.TemporaryDirectory()
        cls.tool = compile_patch_tool(cls._tool_tmp.name)

    @classmethod
    def tearDownClass(cls):
        cls._tool_tmp.cleanup()

    def test_sanitize_and_dlc_label(self):
        self.assertEqual(basara4_pkg_patch.sanitize_folder_name("  ..Basara 4 v1.02!@#  "), "Basara_4_v1.02")
        self.assertEqual(basara4_pkg_patch.sanitize_folder_name("..."), "patch")
        self.assertEqual(
            basara4_pkg_patch.dlc_label_from_content_id("JP0102-CUSA01159_00-BASARA4SUMERAGI1"),
            "BASARA4SUMERAGI1",
        )
        self.assertEqual(basara4_pkg_patch.dlc_label_from_content_id("short"), "")

    def test_scan_patches_categories_and_loose_mods(self):
        with tempfile.TemporaryDirectory() as tmp:
            pdir = Path(tmp) / "patches"
            pdir.mkdir()

            # 1. Valid CUSA01159 v01.02 official update patch
            valid = pdir / "update_0102"
            (valid / "sce_sys").mkdir(parents=True)
            (valid / "dvdroot_ps4" / "arc").mkdir(parents=True)
            (valid / "sce_sys" / "param.sfo").write_bytes(make_sfo({
                "TITLE": "Sengoku Basara 4 Sumeragi",
                "TITLE_ID": "CUSA01159",
                "APP_VER": "01.02",
                "CATEGORY": "gp",
            }))
            (valid / "eboot.bin").write_bytes(b"patched-eboot-102")
            (valid / "dvdroot_ps4" / "arc" / "roulette.arc").write_bytes(b"updated-roulette-data")

            # 2. Loose dvdroot_ps4 mod without param.sfo
            loose = pdir / "loose_mod"
            (loose / "dvdroot_ps4" / "ui").mkdir(parents=True)
            (loose / "dvdroot_ps4" / "ui" / "font.tex").write_bytes(b"mod-font")

            # 3. Wrong Title ID patch
            wrong_tid = pdir / "wrong_game"
            (wrong_tid / "sce_sys").mkdir(parents=True)
            (wrong_tid / "sce_sys" / "param.sfo").write_bytes(make_sfo({
                "TITLE": "Other Game",
                "TITLE_ID": "CUSA04243",
                "APP_VER": "01.01",
                "CATEGORY": "gp",
            }))
            (wrong_tid / "eboot.bin").write_bytes(b"other")

            # 4. DLC package placed in patches dir -> rejected with helpful error
            dlc = pdir / "some_dlc"
            (dlc / "sce_sys").mkdir(parents=True)
            (dlc / "sce_sys" / "param.sfo").write_bytes(make_sfo({
                "TITLE": "Costume DLC",
                "TITLE_ID": "CUSA01159",
                "CATEGORY": "ac",
                "CONTENT_ID": "JP0102-CUSA01159_00-COSTUMEDLC000001",
            }))

            for tool in ([None, self.tool] if self.tool else [None]):
                entries = {e["folder_name"]: e for e in basara4_pkg_patch.scan_patches(pdir, "CUSA01159", tool=tool)}
                self.assertTrue(entries["update_0102"]["valid"])
                self.assertEqual(entries["update_0102"]["app_ver"], "01.02")
                self.assertTrue(entries["update_0102"]["has_eboot"])
                self.assertEqual(entries["update_0102"]["file_count"], 2)

                self.assertTrue(entries["loose_mod"]["valid"])
                self.assertTrue(entries["loose_mod"]["is_loose_mod"])
                self.assertFalse(entries["loose_mod"]["has_eboot"])

                self.assertFalse(entries["wrong_game"]["valid"])
                self.assertIn("CUSA04243", entries["wrong_game"]["error"])

                self.assertFalse(entries["some_dlc"]["valid"])
                self.assertIn("DLC", entries["some_dlc"]["error"])

    def test_overlay_merges_files_eboot_and_param_sfo_non_destructively(self):
        if not self.tool:
            self.skipTest("No C++ compiler available to build basara4-patch-tool")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base = root / "base_CUSA01159"
            (base / "sce_sys").mkdir(parents=True)
            (base / "dvdroot_ps4" / "arc").mkdir(parents=True)
            (base / "dvdroot_ps4" / "untouched").mkdir(parents=True)
            (base / "sce_module").mkdir(parents=True)

            (base / "eboot.bin").write_bytes(b"BASE-EBOOT-100")
            (base / "sce_module" / "libc.prx").write_bytes(b"BASE-LIBC")
            (base / "dvdroot_ps4" / "arc" / "roulette.arc").write_bytes(b"BASE-ROULETTE")
            (base / "dvdroot_ps4" / "arc" / "stage.arc").write_bytes(b"BASE-STAGE")
            (base / "dvdroot_ps4" / "untouched" / "movie.pam").write_bytes(b"BIG-UNTOUCHED-VIDEO")
            (base / "sce_sys" / "param.sfo").write_bytes(make_sfo({
                "TITLE": "Sengoku Basara 4 Sumeragi",
                "TITLE_ID": "CUSA01159",
                "APP_VER": "01.00",
                "VERSION": "01.00",
                "CATEGORY": "gd",
                "USER_DEFINED_PARAM_1": 42,
                "USER_DEFINED_PARAM_2": 7,
            }))

            patch_dir = root / "patches" / "update_0102"
            (patch_dir / "sce_sys").mkdir(parents=True)
            (patch_dir / "dvdroot_ps4" / "arc").mkdir(parents=True)
            (patch_dir / "eboot.bin").write_bytes(b"PATCHED-EBOOT-102")
            (patch_dir / "dvdroot_ps4" / "arc" / "roulette.arc").write_bytes(b"PATCHED-ROULETTE-102")
            (patch_dir / "dvdroot_ps4" / "arc" / "new_patch_file.arc").write_bytes(b"NEW-IN-102")
            (patch_dir / "sce_sys" / "param.sfo").write_bytes(make_sfo({
                "TITLE": "Sengoku Basara 4 Sumeragi",
                "TITLE_ID": "CUSA01159",
                "APP_VER": "01.02",
                "VERSION": "01.02",
                "CATEGORY": "gp",
            }))

            entries = basara4_pkg_patch.enabled_patch_entries(root / "patches", [], "CUSA01159", tool=self.tool)
            self.assertEqual(len(entries), 1)
            self.assertEqual(basara4_pkg_patch.effective_app_ver(base, entries), "01.02")

            out_dir = root / "out"
            merged, stats = basara4_pkg_patch.prepare_effective_game_dir(base, entries, out_dir, self.tool)
            self.assertEqual(merged, out_dir / "merged_app0")
            self.assertTrue(stats["uses_patched_eboot"])
            self.assertEqual(stats["effective_app_ver"], "01.02")
            self.assertFalse(stats["reused_cache"])

            # Patched files override base; untouched files & new patch files are accessible
            self.assertEqual((merged / "eboot.bin").read_bytes(), b"PATCHED-EBOOT-102")
            self.assertEqual((merged / "dvdroot_ps4" / "arc" / "roulette.arc").read_bytes(), b"PATCHED-ROULETTE-102")
            self.assertEqual((merged / "dvdroot_ps4" / "arc" / "stage.arc").read_bytes(), b"BASE-STAGE")
            self.assertEqual((merged / "dvdroot_ps4" / "arc" / "new_patch_file.arc").read_bytes(), b"NEW-IN-102")
            self.assertEqual((merged / "dvdroot_ps4" / "untouched" / "movie.pam").read_bytes(), b"BIG-UNTOUCHED-VIDEO")

            # Merged param.sfo preserves CATEGORY=gd + USER_DEFINED_PARAM_* AND updates APP_VER to 01.02
            merged_sfo = basara4_dlc._parse_sfo((merged / "sce_sys" / "param.sfo").read_bytes())
            self.assertEqual(merged_sfo["TITLE_ID"], "CUSA01159")
            self.assertEqual(merged_sfo["CATEGORY"], "gd")
            self.assertEqual(merged_sfo["APP_VER"], "01.02")
            self.assertEqual(basara4_cheats.game_version(merged), "01.02")

            # Base game directory was NEVER modified
            self.assertEqual((base / "eboot.bin").read_bytes(), b"BASE-EBOOT-100")
            self.assertEqual((base / "dvdroot_ps4" / "arc" / "roulette.arc").read_bytes(), b"BASE-ROULETTE")
            self.assertEqual(basara4_cheats.game_version(base), "01.00")

            # Second call reuses cache
            _merged2, stats2 = basara4_pkg_patch.prepare_effective_game_dir(base, entries, out_dir, self.tool)
            self.assertTrue(stats2["reused_cache"])

            # Safe removal does not delete base game files through symlinks/junctions
            basara4_pkg_patch.remove_patch_dir(merged, tool=self.tool)
            self.assertFalse(merged.exists())
            self.assertEqual((base / "dvdroot_ps4" / "untouched" / "movie.pam").read_bytes(), b"BIG-UNTOUCHED-VIDEO")

    def test_inspect_rejects_non_pkg(self):
        if not self.tool:
            self.skipTest("No C++ compiler available to build basara4-patch-tool")
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "fake.pkg"
            bad.write_bytes(b"NOT_A_PKG_FILE")
            with self.assertRaises(ValueError):
                basara4_pkg_patch.inspect_pkg(bad, self.tool)


if __name__ == "__main__":
    unittest.main()
