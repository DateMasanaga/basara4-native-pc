"""PS4 FPKG (.pkg) update/patch manager and non-destructive overlay helper for Basara 4 PC."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

from basara4_dlc import _parse_sfo

EXPECTED_TITLE_ID = "CUSA01159"
OVERLAY_DIRNAME = "merged_app0"
NO_WINDOW = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0

_SKIP_OVERLAY_FILES = frozenset({
    "sce_sys/param.sfo",
    "param.sfo",
    "sce_sys/digests",
    "sce_sys/entry_keys",
    "sce_sys/image_key",
    "sce_sys/general_digests",
    "sce_sys/metas",
    "sce_sys/entry_names",
    "sce_sys/selfinfo.dat",
    "sce_sys/imageinfo.dat",
    "sce_sys/target-deltainfo.dat",
    "sce_sys/origin-deltainfo.dat",
    "sce_sys/psreserved.dat",
    ".ds_store",
    "thumbs.db",
})


def tool_filename():
    return "basara4-patch-tool.exe" if os.name == "nt" else "basara4-patch-tool"


def find_patch_tool(bin_dir):
    """Return the path to basara4-patch-tool if present, else None."""
    if bin_dir is None:
        return None
    candidate = Path(bin_dir) / tool_filename()
    if candidate.is_file():
        return candidate
    return None


def sanitize_folder_name(raw):
    out = []
    for ch in str(raw or ""):
        if ch.isascii() and (ch.isalnum() or ch in "_-."):
            out.append(ch)
        elif ch == " ":
            out.append("_")
    cleaned = "".join(out).strip("._")
    if not cleaned:
        cleaned = "patch"
    return cleaned[:64]


def dlc_label_from_content_id(content_id):
    cid = str(content_id or "")
    if len(cid) <= 20:
        return ""
    label = cid[20:]
    if len(label) != 16:
        return ""
    if not all(ch.isascii() and (ch.isalnum() or ch == "_") for ch in label):
        return ""
    return label


def _should_skip_overlay_rel(rel_posix):
    lo = rel_posix.lower()
    if lo in _SKIP_OVERLAY_FILES:
        return True
    if lo.startswith("._"):
        return True
    return False


def _run_tool_json(tool, args):
    tool_path = Path(tool) if tool else None
    if not tool_path or not tool_path.is_file():
        raise FileNotFoundError(
            f"Patch tool not found ({tool_filename()}). Reinstall or rebuild the launcher package."
        )
    proc = subprocess.run(
        [str(tool_path)] + [str(a) for a in args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        creationflags=NO_WINDOW,
    )
    stdout = (proc.stdout or "").strip()
    data = None
    for line in reversed(stdout.splitlines()):
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                data = json.loads(line)
                break
            except json.JSONDecodeError:
                pass
    if data is None:
        err = (proc.stderr or stdout or f"exit code {proc.returncode}").strip()
        raise ValueError(f"Patch tool failed: {err}")
    if not data.get("ok"):
        raise ValueError(data.get("error") or f"Patch tool failed (exit {proc.returncode})")
    return data


def inspect_pkg(pkg_path, tool):
    """Inspect a PS4 .pkg file without extracting it. Returns metadata dict."""
    return _run_tool_json(tool, ["inspect", str(pkg_path)])


def extract_pkg(pkg_path, dest_dir, tool, progress_cb=None):
    """Extract a PS4 FPKG (.pkg) into dest_dir, streaming progress to progress_cb(pct, item)."""
    tool_path = Path(tool) if tool else None
    if not tool_path or not tool_path.is_file():
        raise FileNotFoundError(
            f"Patch tool not found ({tool_filename()}). Reinstall or rebuild the launcher package."
        )
    proc = subprocess.Popen(
        [str(tool_path), "extract", str(pkg_path), str(dest_dir)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
        creationflags=NO_WINDOW,
    )
    result = None
    assert proc.stdout is not None
    for raw_line in proc.stdout:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        kind = msg.get("type")
        if kind == "progress" and progress_cb is not None:
            progress_cb(int(msg.get("pct", 0)), str(msg.get("item", "")))
        elif kind == "result":
            result = msg
    stderr = proc.stderr.read().strip() if proc.stderr else ""
    code = proc.wait()
    if result is None:
        raise ValueError(stderr or f"PKG extraction failed (exit {code})")
    if not result.get("ok"):
        raise ValueError(result.get("error") or stderr or f"PKG extraction failed (exit {code})")
    return True


def _scan_patches_python(patches_dir, expected_title_id=EXPECTED_TITLE_ID):
    root = Path(patches_dir)
    if not root.is_dir():
        return []
    entries = []
    for child in sorted(root.iterdir(), key=lambda p: p.name):
        if not child.is_dir():
            continue
        has_eboot = (child / "eboot.bin").is_file()
        file_count = 0
        for item in child.rglob("*"):
            if item.is_file():
                rel = item.relative_to(child).as_posix()
                if not _should_skip_overlay_rel(rel):
                    file_count += 1
        entry = {
            "folder_name": child.name,
            "folder_path": str(child),
            "title": child.name,
            "title_id": "",
            "app_ver": "",
            "content_id": "",
            "category": "",
            "file_count": file_count,
            "has_eboot": has_eboot,
            "is_loose_mod": False,
            "valid": False,
            "error": "",
        }
        sfo_path = child / "sce_sys" / "param.sfo"
        if sfo_path.is_file():
            try:
                values = _parse_sfo(sfo_path.read_bytes())
            except Exception as exc:
                entry["error"] = f"param.sfo: {exc}"
                entries.append(entry)
                continue
            entry["title"] = values.get("TITLE") or child.name
            entry["title_id"] = values.get("TITLE_ID", "")
            entry["app_ver"] = values.get("APP_VER") or values.get("VERSION", "")
            entry["content_id"] = values.get("CONTENT_ID", "")
            entry["category"] = values.get("CATEGORY", "")
            if entry["category"] == "ac":
                entry["error"] = "DLC package (CATEGORY=ac); use Manage DLC instead"
            elif expected_title_id and entry["title_id"] and entry["title_id"] != expected_title_id:
                entry["error"] = f"TITLE_ID {entry['title_id']} != {expected_title_id}"
            elif file_count == 0:
                entry["error"] = "Empty patch folder"
            else:
                entry["valid"] = True
        elif (
            (child / "dvdroot_ps4").is_dir()
            or (child / "nativePS4").is_dir()
            or (child / "sce_module").is_dir()
            or has_eboot
        ):
            entry["title_id"] = expected_title_id
            entry["app_ver"] = "mod"
            entry["category"] = "mod"
            entry["is_loose_mod"] = True
            entry["valid"] = file_count > 0
            if not entry["valid"]:
                entry["error"] = "Empty mod folder"
        else:
            entry["error"] = "Missing sce_sys/param.sfo or dvdroot_ps4/"
        entries.append(entry)
    return entries


def scan_patches(patches_dir, expected_title_id=EXPECTED_TITLE_ID, tool=None):
    """Scan extracted patch subdirectories under patches_dir."""
    if not patches_dir or not str(patches_dir).strip():
        return []
    root = Path(patches_dir)
    if not root.is_dir():
        return []
    if tool and Path(tool).is_file():
        args = ["scan", str(root)]
        if expected_title_id:
            args += ["--title-id", str(expected_title_id)]
        data = _run_tool_json(tool, args)
        return list(data.get("entries", []))
    return _scan_patches_python(root, expected_title_id=expected_title_id)


def is_valid_patch_folder(folder):
    p = Path(folder)
    return p.is_dir() and (
        (p / "sce_sys" / "param.sfo").is_file()
        or (p / "dvdroot_ps4").is_dir()
        or (p / "nativePS4").is_dir()
        or (p / "sce_module").is_dir()
        or (p / "eboot.bin").is_file()
    )


def import_patch_folder(src_dir, dest_dir, tool=None):
    src = Path(src_dir)
    dst = Path(dest_dir)
    if not src.is_dir():
        raise ValueError("Source patch folder does not exist")
    if dst.exists():
        try:
            if src.resolve() == dst.resolve():
                return True
        except OSError:
            pass
    if tool and Path(tool).is_file():
        _run_tool_json(tool, ["import-folder", str(src), str(dst)])
        return True
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(src, dst, dirs_exist_ok=True)
    return True


def remove_patch_dir(target_dir, tool=None):
    target = Path(target_dir)
    if not target.exists() and not target.is_symlink():
        return True
    if tool and Path(tool).is_file():
        _run_tool_json(tool, ["remove-overlay", str(target)])
        return True
    if target.is_symlink() or target.is_file():
        target.unlink()
    else:
        shutil.rmtree(target)
    return True


def enabled_patch_entries(patches_dir, disabled_names, expected_title_id=EXPECTED_TITLE_ID, tool=None):
    disabled = set(disabled_names or ())
    return [
        entry
        for entry in scan_patches(patches_dir, expected_title_id=expected_title_id, tool=tool)
        if entry.get("valid") and entry.get("folder_name") not in disabled
    ]


def effective_eboot_path(base_game, enabled_entries):
    """Return the eboot.bin path that will be executed when enabled_entries are overlaid."""
    base = Path(base_game)
    effective = base / "eboot.bin"
    for entry in enabled_entries or ():
        if entry.get("has_eboot"):
            candidate = Path(entry["folder_path"]) / "eboot.bin"
            if candidate.is_file():
                effective = candidate
    return effective


def effective_app_ver(base_game, enabled_entries):
    """Return the effective APP_VER combining base game param.sfo and enabled patches."""
    ver = ""
    base_sfo = Path(base_game) / "sce_sys" / "param.sfo"
    if base_sfo.is_file():
        try:
            vals = _parse_sfo(base_sfo.read_bytes())
            ver = vals.get("APP_VER") or vals.get("VERSION", "")
        except Exception:
            pass
    for entry in enabled_entries or ():
        pver = str(entry.get("app_ver") or "")
        if pver and pver.lower() != "mod":
            ver = pver
    return ver


def build_merged_overlay(base_game, enabled_entries, merged_dir, tool):
    """Build a non-destructive merged app0 overlay via basara4-patch-tool."""
    args = ["build-overlay", "--base", str(base_game), "--out", str(merged_dir)]
    for entry in enabled_entries:
        args += ["--patch", str(entry["folder_path"])]
    return _run_tool_json(tool, args)


def prepare_effective_game_dir(base_game, enabled_entries, out_dir, tool):
    """Return (effective_game_path, overlay_stats_or_None).

    When no patches are enabled, returns (Path(base_game), None) directly.
    When patches are enabled, builds/reuses out_dir/merged_app0 non-destructively.
    """
    base = Path(base_game)
    entries = list(enabled_entries or ())
    if not entries:
        return base, None
    merged_dir = Path(out_dir) / OVERLAY_DIRNAME
    stats = build_merged_overlay(base, entries, merged_dir, tool)
    return merged_dir, stats
