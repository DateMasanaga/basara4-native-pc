// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

#include <cstdint>
#include <filesystem>
#include <functional>
#include <string>
#include <vector>

namespace ps4patch {

struct SfoMeta {
    std::string title;
    std::string title_id;
    std::string app_ver;
    std::string version;
    std::string content_id;
    std::string category;
};

struct PkgSummary {
    bool valid = false;
    bool is_patch = false;
    bool is_dlc = false;
    uint64_t pkg_size = 0;
    uint32_t content_type = 0;
    uint32_t content_flags = 0;
    std::string content_id;
    std::string title_id;
    std::string title;
    std::string app_ver;
    std::string category;
    std::string error;
};

struct PatchEntry {
    std::string folder_name;
    std::filesystem::path folder_path;
    std::string title;
    std::string title_id;
    std::string app_ver;
    std::string content_id;
    std::string category;
    size_t file_count = 0;
    bool has_eboot = false;
    bool is_loose_mod = false;
    bool valid = false;
    std::string error;
};

struct OverlayStats {
    size_t patched_files = 0;
    size_t linked_dirs = 0;
    size_t linked_files = 0;
    size_t copied_files = 0;
    bool reused_cache = false;
    bool uses_patched_eboot = false;
    std::filesystem::path effective_eboot;
    std::filesystem::path effective_libc_prx;
    std::filesystem::path effective_fios2_prx;
    std::string effective_app_ver;
};

// Parse param.sfo from memory or file
bool parse_sfo_bytes(const uint8_t* data, size_t size, SfoMeta& out, std::string& err);
bool read_sfo_file(const std::filesystem::path& sfo_path, SfoMeta& out, std::string& err);

// Fast SHA-256 hex of a file (for comparing base vs patched eboot.bin)
bool file_sha256_hex(const std::filesystem::path& path, std::string& out_hex, std::string& err);

// Inspect a PS4 .pkg file header and embedded param.sfo without extracting
bool inspect_pkg(const std::filesystem::path& pkg_path, PkgSummary& out, std::string& err);

// Extract a PS4 FPKG (.pkg) file into dest_dir (decrypts fake PKG keys, AES-XTS PFS, and PFSC zlib blocks).
// progress_cb receives (status_utf8, progress_0_to_1).
bool extract_pkg(const std::filesystem::path& pkg_path,
                 const std::filesystem::path& dest_dir,
                 const std::function<void(const std::string&, double)>& progress_cb,
                 std::string& err);

// Scan extracted patch subdirectories under patches_tid_dir for expected_title_id (e.g. "CUSA01159").
// Accepts PS4 update patches (CATEGORY != "ac") as well as loose asset patch folders containing
// dvdroot_ps4/, nativePS4/, sce_module/, or eboot.bin.
std::vector<PatchEntry> scan_patches_dir(const std::filesystem::path& patches_tid_dir,
                                         const std::string& expected_title_id);

// Copy an already-unpacked patch folder into dest_dir safely.
bool import_patch_folder(const std::filesystem::path& src_dir,
                         const std::filesystem::path& dest_dir,
                         std::string& err);

// Safely remove an overlay directory WITHOUT following NTFS directory junctions or POSIX symlinks.
bool safe_remove_overlay_dir(const std::filesystem::path& dir, std::string& err);

// Build a non-destructive merged app0 overlay directory combining base_dir with enabled_patch_dirs
// (later entries in enabled_patch_dirs override earlier ones).
// Uses 0-byte NTFS directory junctions / hardlinks on Windows (with safe copy fallback)
// and 0-byte symlinks on macOS/POSIX. Never modifies base_dir.
// Preserves base game's CATEGORY=gd & USER_DEFINED_PARAM_* in sce_sys/param.sfo while updating
// APP_VER/VERSION from enabled patches so cheats and metadata reflect the active patch version.
bool build_merged_overlay(const std::filesystem::path& base_dir,
                          const std::vector<std::filesystem::path>& enabled_patch_dirs,
                          const std::filesystem::path& merged_dir,
                          OverlayStats& stats,
                          std::string& err);

// Sanitize a patch folder name from a filename / title / content_id
std::string sanitize_folder_name(const std::string& raw);

} // namespace ps4patch
