// SPDX-License-Identifier: GPL-2.0-or-later
// Cross-platform CLI helper for PS4 FPKG (.pkg) inspection/extraction and non-destructive patch overlays.
// Used by both the Windows Python launcher and the macOS SwiftUI launcher.

#include "ps4_pkg_patch.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <shellapi.h>
#endif

namespace fs = std::filesystem;

namespace {

#ifdef _WIN32
std::string wide_to_utf8(const std::wstring& w) {
    if (w.empty()) return {};
    int needed = WideCharToMultiByte(CP_UTF8, 0, w.data(), int(w.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(size_t(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), int(w.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

std::wstring utf8_to_wide(const std::string& s) {
    if (s.empty()) return {};
    int needed = MultiByteToWideChar(CP_UTF8, 0, s.data(), int(s.size()), nullptr, 0);
    if (needed <= 0) return {};
    std::wstring out(size_t(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), int(s.size()), out.data(), needed);
    return out;
}

fs::path path_from_utf8(const std::string& s) {
    return fs::path(utf8_to_wide(s));
}

std::string path_to_utf8(const fs::path& p) {
    return wide_to_utf8(p.wstring());
}
#else
fs::path path_from_utf8(const std::string& s) {
    return fs::path(s);
}

std::string path_to_utf8(const fs::path& p) {
    return p.string();
}
#endif

std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    out.push_back('"');
    for (unsigned char c : s) {
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\b': out += "\\b"; break;
        case '\f': out += "\\f"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20) {
                char buf[8];
                std::snprintf(buf, sizeof(buf), "\\u%04x", unsigned(c));
                out += buf;
            } else {
                out.push_back(char(c));
            }
            break;
        }
    }
    out.push_back('"');
    return out;
}

std::string dlc_label_from_content_id(const std::string& content_id) {
    if (content_id.size() <= 20) return {};
    std::string label = content_id.substr(20);
    if (label.size() != 16) return {};
    for (unsigned char c : label) {
        bool ok = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
                  (c >= 'a' && c <= 'z') || c == '_';
        if (!ok) return {};
    }
    return label;
}

void print_error(const std::string& msg) {
    std::cout << "{\"ok\":false,\"error\":" << json_escape(msg) << "}\n";
    std::cout.flush();
}

void print_usage() {
    std::cout
        << "basara4-patch-tool - PS4 FPKG (.pkg) extractor & non-destructive patch overlay engine\n"
        << "Usage:\n"
        << "  basara4-patch-tool inspect <pkg_path>\n"
        << "  basara4-patch-tool extract <pkg_path> <dest_dir>\n"
        << "  basara4-patch-tool scan <patches_dir> [--title-id <TITLE_ID>]\n"
        << "  basara4-patch-tool import-folder <src_dir> <dest_dir>\n"
        << "  basara4-patch-tool build-overlay --base <base_dir> --out <merged_dir> [--patch <dir>]...\n"
        << "  basara4-patch-tool remove-overlay <dir>\n"
        << "  basara4-patch-tool sanitize <name>\n";
}

int run_cli(const std::vector<std::string>& args) {
    if (args.size() < 2 || args[1] == "--help" || args[1] == "-h" || args[1] == "help") {
        print_usage();
        return 0;
    }

    const std::string& cmd = args[1];

    if (cmd == "inspect") {
        if (args.size() < 3) {
            print_error("Usage: inspect <pkg_path>");
            return 2;
        }
        ps4patch::PkgSummary sum;
        std::string err;
        if (!ps4patch::inspect_pkg(path_from_utf8(args[2]), sum, err)) {
            print_error(err.empty() ? "Invalid PS4 .pkg file" : err);
            return 1;
        }
        std::string label = sum.is_dlc ? dlc_label_from_content_id(sum.content_id) : "";
        std::cout << "{"
                  << "\"ok\":true,"
                  << "\"valid\":" << (sum.valid ? "true" : "false") << ","
                  << "\"is_patch\":" << (sum.is_patch ? "true" : "false") << ","
                  << "\"is_dlc\":" << (sum.is_dlc ? "true" : "false") << ","
                  << "\"pkg_size\":" << sum.pkg_size << ","
                  << "\"content_type\":" << sum.content_type << ","
                  << "\"content_flags\":" << sum.content_flags << ","
                  << "\"content_id\":" << json_escape(sum.content_id) << ","
                  << "\"title_id\":" << json_escape(sum.title_id) << ","
                  << "\"title\":" << json_escape(sum.title) << ","
                  << "\"app_ver\":" << json_escape(sum.app_ver) << ","
                  << "\"category\":" << json_escape(sum.category) << ","
                  << "\"dlc_label\":" << json_escape(label)
                  << "}\n";
        return 0;
    }

    if (cmd == "extract") {
        if (args.size() < 4) {
            std::cout << "{\"type\":\"result\",\"ok\":false,\"error\":\"Usage: extract <pkg_path> <dest_dir>\"}\n";
            return 2;
        }
        fs::path pkg_path = path_from_utf8(args[2]);
        fs::path dest_dir = path_from_utf8(args[3]);
        std::string tmp_err;
        ps4patch::safe_remove_overlay_dir(dest_dir, tmp_err);

        int last_pct = -1;
        std::string err;
        bool ok = ps4patch::extract_pkg(
            pkg_path, dest_dir,
            [&](const std::string& item, double frac) {
                int pct = std::clamp(int(frac * 100.0), 0, 100);
                if (pct != last_pct || item == "Done") {
                    last_pct = pct;
                    std::cout << "{\"type\":\"progress\",\"pct\":" << pct
                              << ",\"item\":" << json_escape(item) << "}\n";
                    std::cout.flush();
                }
            },
            err);
        if (!ok) {
            std::string rm_err;
            ps4patch::safe_remove_overlay_dir(dest_dir, rm_err);
            std::cout << "{\"type\":\"result\",\"ok\":false,\"error\":" << json_escape(err) << "}\n";
            std::cout.flush();
            return 1;
        }
        std::cout << "{\"type\":\"result\",\"ok\":true}\n";
        std::cout.flush();
        return 0;
    }

    if (cmd == "scan") {
        if (args.size() < 3) {
            print_error("Usage: scan <patches_dir> [--title-id <TITLE_ID>]");
            return 2;
        }
        fs::path dir = path_from_utf8(args[2]);
        std::string expected_tid;
        for (size_t i = 3; i + 1 < args.size(); ++i) {
            if (args[i] == "--title-id") {
                expected_tid = args[++i];
            }
        }
        auto entries = ps4patch::scan_patches_dir(dir, expected_tid);
        std::cout << "{\"ok\":true,\"entries\":[";
        for (size_t i = 0; i < entries.size(); ++i) {
            const auto& e = entries[i];
            if (i > 0) std::cout << ",";
            std::cout << "{"
                      << "\"folder_name\":" << json_escape(e.folder_name) << ","
                      << "\"folder_path\":" << json_escape(path_to_utf8(e.folder_path)) << ","
                      << "\"title\":" << json_escape(e.title) << ","
                      << "\"title_id\":" << json_escape(e.title_id) << ","
                      << "\"app_ver\":" << json_escape(e.app_ver) << ","
                      << "\"content_id\":" << json_escape(e.content_id) << ","
                      << "\"category\":" << json_escape(e.category) << ","
                      << "\"file_count\":" << e.file_count << ","
                      << "\"has_eboot\":" << (e.has_eboot ? "true" : "false") << ","
                      << "\"is_loose_mod\":" << (e.is_loose_mod ? "true" : "false") << ","
                      << "\"valid\":" << (e.valid ? "true" : "false") << ","
                      << "\"error\":" << json_escape(e.error)
                      << "}";
        }
        std::cout << "]}\n";
        return 0;
    }

    if (cmd == "import-folder") {
        if (args.size() < 4) {
            print_error("Usage: import-folder <src_dir> <dest_dir>");
            return 2;
        }
        std::string err;
        if (!ps4patch::import_patch_folder(path_from_utf8(args[2]), path_from_utf8(args[3]), err)) {
            print_error(err);
            return 1;
        }
        std::cout << "{\"ok\":true}\n";
        return 0;
    }

    if (cmd == "build-overlay") {
        fs::path base_dir;
        fs::path merged_dir;
        std::vector<fs::path> patch_dirs;
        for (size_t i = 2; i < args.size(); ++i) {
            if (args[i] == "--base" && i + 1 < args.size()) {
                base_dir = path_from_utf8(args[++i]);
            } else if (args[i] == "--out" && i + 1 < args.size()) {
                merged_dir = path_from_utf8(args[++i]);
            } else if (args[i] == "--patch" && i + 1 < args.size()) {
                patch_dirs.push_back(path_from_utf8(args[++i]));
            }
        }
        if (base_dir.empty() || merged_dir.empty()) {
            print_error("Usage: build-overlay --base <base_dir> --out <merged_dir> [--patch <dir>]...");
            return 2;
        }
        ps4patch::OverlayStats stats;
        std::string err;
        if (!ps4patch::build_merged_overlay(base_dir, patch_dirs, merged_dir, stats, err)) {
            print_error(err);
            return 1;
        }
        std::cout << "{"
                  << "\"ok\":true,"
                  << "\"patched_files\":" << stats.patched_files << ","
                  << "\"linked_dirs\":" << stats.linked_dirs << ","
                  << "\"linked_files\":" << stats.linked_files << ","
                  << "\"copied_files\":" << stats.copied_files << ","
                  << "\"reused_cache\":" << (stats.reused_cache ? "true" : "false") << ","
                  << "\"uses_patched_eboot\":" << (stats.uses_patched_eboot ? "true" : "false") << ","
                  << "\"effective_eboot\":" << json_escape(path_to_utf8(stats.effective_eboot)) << ","
                  << "\"effective_app_ver\":" << json_escape(stats.effective_app_ver)
                  << "}\n";
        return 0;
    }

    if (cmd == "remove-overlay") {
        if (args.size() < 3) {
            print_error("Usage: remove-overlay <dir>");
            return 2;
        }
        std::string err;
        if (!ps4patch::safe_remove_overlay_dir(path_from_utf8(args[2]), err)) {
            print_error(err);
            return 1;
        }
        std::cout << "{\"ok\":true}\n";
        return 0;
    }

    if (cmd == "sanitize") {
        if (args.size() < 3) {
            print_error("Usage: sanitize <name>");
            return 2;
        }
        std::cout << "{\"ok\":true,\"name\":" << json_escape(ps4patch::sanitize_folder_name(args[2])) << "}\n";
        return 0;
    }

    print_error("Unknown command: " + cmd);
    return 2;
}

} // namespace

int main(int argc, char** argv) {
    std::vector<std::string> args;
#ifdef _WIN32
    (void)argc;
    (void)argv;
    int wargc = 0;
    LPWSTR* wargv = CommandLineToArgvW(GetCommandLineW(), &wargc);
    if (wargv) {
        args.reserve(size_t(wargc));
        for (int i = 0; i < wargc; ++i) {
            args.push_back(wide_to_utf8(wargv[i]));
        }
        LocalFree(wargv);
    }
#else
    args.reserve(size_t(argc));
    for (int i = 0; i < argc; ++i) {
        args.emplace_back(argv[i]);
    }
#endif
    return run_cli(args);
}
