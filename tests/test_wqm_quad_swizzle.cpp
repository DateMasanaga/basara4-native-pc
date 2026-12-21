// SPDX-License-Identifier: GPL-2.0-or-later
// Regression tests for fragment shader Whole Quad Mode (WQM) branch preservation,
// valid-mask export divergence-scope closing, and quad-safe DS_SWIZZLE_B32 emission.
// Also emits SPIR-V for spirv-val validation (no Vulkan device required).
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <setjmp.h>
#include <vector>
#include "shader_recompiler/backend/spirv/emit_spirv.h"
#include "shader_recompiler/frontend/control_flow_graph.h"
#include "shader_recompiler/frontend/decode.h"
#include "shader_recompiler/frontend/opcodes.h"
#include "shader_recompiler/profile.h"
#include "shader_recompiler/recompiler.h"
#include "shader_recompiler/runtime_info.h"

namespace {

using namespace Shader;
using namespace Shader::Gcn;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            std::fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, #cond);        \
            return 1;                                                                              \
        }                                                                                          \
    } while (false)

constexpr u32 kExecLo = 126;
constexpr u32 kConstZero = 128;

// GCN instruction encoders (SI / Sea Islands)
u32 EncodeSop1(OpcodeSOP1 op, u32 sdst, u32 ssrc0) {
    return static_cast<u32>(InstEncoding::SOP1) | (sdst << 16) |
           (static_cast<u32>(op) << 8) | (ssrc0 & 0xFFu);
}

u32 EncodeSopp(OpcodeSOPP op, s16 simm = 0) {
    return static_cast<u32>(InstEncoding::SOPP) | (static_cast<u32>(op) << 16) |
           static_cast<u16>(simm);
}

u32 EncodeVopc(OpcodeVOPC op, u32 src0, u32 vsrc1) {
    return static_cast<u32>(InstEncoding::VOPC) | (static_cast<u32>(op) << 17) |
           ((vsrc1 & 0xFFu) << 9) | (src0 & 0x1FFu);
}

u32 EncodeVop2(OpcodeVOP2 op, u32 vdst, u32 vsrc1, u32 src0) {
    return static_cast<u32>(InstEncoding::VOP2) | (static_cast<u32>(op) << 25) |
           ((vdst & 0xFFu) << 17) | ((vsrc1 & 0xFFu) << 9) | (src0 & 0x1FFu);
}

void PushDsSwizzle(std::vector<u32>& out, u32 vdst, u32 vsrc, u8 offset0, u8 offset1) {
    const u32 lo = static_cast<u32>(InstEncoding::DS) |
                   (static_cast<u32>(OpcodeDS::DS_SWIZZLE_B32) << 18) |
                   (static_cast<u32>(offset1) << 8) | offset0;
    const u32 hi = ((vdst & 0xFFu) << 24) | (vsrc & 0xFFu);
    out.push_back(lo);
    out.push_back(hi);
}

void PushExp(std::vector<u32>& out, u32 target, u32 en, bool done, bool vm, u32 v0 = 0, u32 v1 = 0,
             u32 v2 = 0, u32 v3 = 0) {
    const u32 lo = static_cast<u32>(InstEncoding::EXP) | (en & 0xFu) | ((target & 0x3Fu) << 4) |
                   (done ? (1u << 11) : 0u) | (vm ? (1u << 12) : 0u);
    const u32 hi =
        (v0 & 0xFFu) | ((v1 & 0xFFu) << 8) | ((v2 & 0xFFu) << 16) | ((v3 & 0xFFu) << 24);
    out.push_back(lo);
    out.push_back(hi);
}

std::vector<GcnInst> DecodeAll(const std::vector<u32>& words) {
    GcnCodeSlice slice(words.data(), words.data() + words.size());
    GcnDecodeContext ctx;
    std::vector<GcnInst> list;
    while (!slice.atEnd()) {
        list.push_back(ctx.decodeInstruction(slice));
    }
    return list;
}

bool HasCond(CFG& cfg, IR::Condition cond) {
    for (const auto& blk : cfg) {
        if (blk.cond == cond) {
            return true;
        }
    }
    return false;
}

bool CompileAndWrite(const std::vector<u32>& code, const std::filesystem::path& out_path,
                     Info& out_info) {
    out_info = Info{};
    out_info.hw_stage = HwStage::Fragment;
    out_info.sw_stage = SwStage::Fragment;

    RuntimeInfo runtime{};
    runtime.Initialize(out_info.hw_stage, out_info.sw_stage);
    runtime.hw.fs.addr_flags.pos_z_float_ena = 1;
    runtime.hw.fs.en_flags.pos_z_float_ena = 1;
    runtime.hw.fs.color_buffers[0].num_format = AmdGpu::NumberFormat::Float;
    runtime.hw.fs.color_buffers[0].export_format = AmdGpu::ShaderExportFormat::R_32;

    Profile profile{};
    profile.supported_spirv = 0x00010600;
    profile.support_int64 = true;

    Pools pools;
    IR::Program program = TranslateProgram(code, pools, out_info, runtime, profile);
    Backend::Bindings bindings{};
    const auto spv = Backend::SPIRV::EmitSPIRV(profile, runtime, program, bindings);
    if (spv.empty()) {
        return false;
    }
    std::ofstream out(out_path, std::ios::binary);
    out.write(reinterpret_cast<const char*>(spv.data()),
              static_cast<std::streamsize>(spv.size() * sizeof(u32)));
    return static_cast<bool>(out);
}

} // namespace

int main(int argc, char** argv) {
    const std::filesystem::path dir = argc > 1 ? argv[1] : ".";
    std::filesystem::create_directories(dir);

    // Case 1: Alpha-tested shadow caster with explicit early-out branch (`v_cmpx` + `s_cbranch_execz`
    // to `exp null vm; s_endpgm`), scalar `s_mov_b64` before `s_wqm_b64 exec, exec`, fine
    // derivatives (`ds_swizzle_b32` QDMode 0x80A0 / 0x80F5 / 0x8050 / 0x80FA and BitMode xor-1
    // 0x041F), and `exp mrt0 ... done vm`.
    std::vector<u32> shadow_alpha_branch;
    shadow_alpha_branch.push_back(
        EncodeVopc(OpcodeVOPC::V_CMPX_GT_F32, kConstZero, 0)); // v_cmpx_gt_f32 vcc, 0.0, v0
    // Skip ahead to `exp null` if exec==0. Body below is 3 SOP1 (3) + 5 DS (10) + 4 VOP2 (4) +
    // 1 EXP (2) + 1 SOPP (1) = 20 dwords.
    shadow_alpha_branch.push_back(EncodeSopp(OpcodeSOPP::S_CBRANCH_EXECZ, 20));
    shadow_alpha_branch.push_back(EncodeSop1(OpcodeSOP1::S_MOV_B64, 0, kExecLo)); // s[0:1] = exec
    shadow_alpha_branch.push_back(EncodeSop1(OpcodeSOP1::S_WQM_B64, kExecLo, kExecLo));
    PushDsSwizzle(shadow_alpha_branch, 1, 0, 0xA0, 0x80); // ddx_fine even [0,0,2,2]
    PushDsSwizzle(shadow_alpha_branch, 2, 0, 0xF5, 0x80); // ddx_fine odd  [1,1,3,3]
    shadow_alpha_branch.push_back(EncodeVop2(OpcodeVOP2::V_SUB_F32, 3, 1, 256 + 2));
    PushDsSwizzle(shadow_alpha_branch, 4, 0, 0x44, 0x80); // ddy_fine top  [0,1,0,1]
    PushDsSwizzle(shadow_alpha_branch, 5, 0, 0xEE, 0x80); // ddy_fine bot  [2,3,2,3]
    shadow_alpha_branch.push_back(EncodeVop2(OpcodeVOP2::V_SUB_F32, 6, 4, 256 + 5));
    PushDsSwizzle(shadow_alpha_branch, 7, 0, 0x1F, 0x04); // BitMode intra-quad xor 1
    shadow_alpha_branch.push_back(EncodeVop2(OpcodeVOP2::V_ADD_F32, 3, 6, 256 + 3));
    shadow_alpha_branch.push_back(EncodeVop2(OpcodeVOP2::V_ADD_F32, 0, 7, 256 + 3));
    shadow_alpha_branch.push_back(EncodeSop1(OpcodeSOP1::S_MOV_B64, kExecLo, 0)); // restore exec
    PushExp(shadow_alpha_branch, 0 /*mrt0*/, 0x1, true /*done*/, true /*vm*/, 0);
    shadow_alpha_branch.push_back(EncodeSopp(OpcodeSOPP::S_ENDPGM));
    // Early-out block:
    PushExp(shadow_alpha_branch, 9 /*null*/, 0x0, true /*done*/, true /*vm*/);
    shadow_alpha_branch.push_back(EncodeSopp(OpcodeSOPP::S_ENDPGM));

    {
        const auto insts = DecodeAll(shadow_alpha_branch);
        Common::ObjectPool<Block> pool{32};
        CFG frag_cfg{pool, insts, true};
        CHECK(HasCond(frag_cfg, IR::Condition::WqmExecz));

        Common::ObjectPool<Block> non_frag_pool{32};
        CFG vs_cfg{non_frag_pool, insts, false};
        CHECK(!HasCond(vs_cfg, IR::Condition::WqmExecz));

        Info info{};
        CHECK(CompileAndWrite(shadow_alpha_branch, dir / "wqm-alpha-branch.spv", info));
        CHECK(info.uses_group_quad);
        CHECK(!info.uses_group_shuffle);
        CHECK(info.has_discard);
    }

    // Case 2: Single-block alpha test (`v_cmpx` followed directly by `ds_swizzle_b32` and
    // `exp mrt0 ... done vm`, with no `s_cbranch_execz` or `s_wqm_b64`).
    // SplitDivergenceScopes must close before `exp ... vm` so killed lanes still reach Discard,
    // and ConvertWqmBranches must widen the synthesized Execnz scope to WqmExecnz.
    std::vector<u32> shadow_inline_cmpx;
    shadow_inline_cmpx.push_back(EncodeVopc(OpcodeVOPC::V_CMPX_GT_F32, kConstZero, 0));
    PushDsSwizzle(shadow_inline_cmpx, 1, 0, 0xB1, 0x80); // quad swap X [1,0,3,2]
    shadow_inline_cmpx.push_back(EncodeVop2(OpcodeVOP2::V_SUB_F32, 0, 0, 256 + 1));
    PushExp(shadow_inline_cmpx, 0 /*mrt0*/, 0x1, true /*done*/, true /*vm*/, 0);
    shadow_inline_cmpx.push_back(EncodeSopp(OpcodeSOPP::S_ENDPGM));

    {
        const auto insts = DecodeAll(shadow_inline_cmpx);
        Common::ObjectPool<Block> pool{32};
        CFG frag_cfg{pool, insts, true};
        CHECK(HasCond(frag_cfg, IR::Condition::WqmExecnz));

        Info info{};
        CHECK(CompileAndWrite(shadow_inline_cmpx, dir / "wqm-inline-cmpx.spv", info));
        CHECK(info.uses_group_quad);
        CHECK(!info.uses_group_shuffle);
        CHECK(info.has_discard);
    }

    // Case 3: Temp-SGPR WQM (`s_wqm_b64 s[2:3], exec` followed by `s_mov_b64 exec, s[2:3]`).
    std::vector<u32> temp_sgpr_wqm;
    temp_sgpr_wqm.push_back(EncodeVopc(OpcodeVOPC::V_CMPX_GT_F32, kConstZero, 0));
    // Jump over: s_wqm_b64(1) + s_mov_b64(1) + ds_swizzle(2) + exp(2) + s_endpgm(1) = 7 dwords.
    temp_sgpr_wqm.push_back(EncodeSopp(OpcodeSOPP::S_CBRANCH_EXECZ, 7));
    temp_sgpr_wqm.push_back(EncodeSop1(OpcodeSOP1::S_WQM_B64, 2, kExecLo));
    temp_sgpr_wqm.push_back(EncodeSop1(OpcodeSOP1::S_MOV_B64, kExecLo, 2));
    PushDsSwizzle(temp_sgpr_wqm, 1, 0, 0x4E, 0x80); // quad swap Y [2,3,0,1]
    PushExp(temp_sgpr_wqm, 0 /*mrt0*/, 0x1, true /*done*/, true /*vm*/, 1);
    temp_sgpr_wqm.push_back(EncodeSopp(OpcodeSOPP::S_ENDPGM));
    PushExp(temp_sgpr_wqm, 9 /*null*/, 0x0, true /*done*/, true /*vm*/);
    temp_sgpr_wqm.push_back(EncodeSopp(OpcodeSOPP::S_ENDPGM));

    {
        const auto insts = DecodeAll(temp_sgpr_wqm);
        Common::ObjectPool<Block> pool{32};
        CFG frag_cfg{pool, insts, true};
        CHECK(HasCond(frag_cfg, IR::Condition::WqmExecz));

        Info info{};
        CHECK(CompileAndWrite(temp_sgpr_wqm, dir / "wqm-temp-sgpr.spv", info));
        CHECK(info.uses_group_quad);
        CHECK(!info.uses_group_shuffle);
        CHECK(info.has_discard);
    }

    // Case 4: Normal non-WQM branch (no S_WQM_B64, no DS_SWIZZLE_B32) must NOT be widened,
    // while EXP (vm=1) still closes the divergence scope so killed lanes reach Discard.
    std::vector<u32> plain_alpha_test;
    plain_alpha_test.push_back(EncodeVopc(OpcodeVOPC::V_CMPX_GT_F32, kConstZero, 0));
    plain_alpha_test.push_back(EncodeVop2(OpcodeVOP2::V_ADD_F32, 0, 0, 256 + 0));
    PushExp(plain_alpha_test, 0 /*mrt0*/, 0x1, true /*done*/, true /*vm*/, 0);
    plain_alpha_test.push_back(EncodeSopp(OpcodeSOPP::S_ENDPGM));

    {
        const auto insts = DecodeAll(plain_alpha_test);
        Common::ObjectPool<Block> pool{32};
        CFG frag_cfg{pool, insts, true};
        CHECK(HasCond(frag_cfg, IR::Condition::Execnz));
        CHECK(!HasCond(frag_cfg, IR::Condition::WqmExecnz));

        Info info{};
        CHECK(CompileAndWrite(plain_alpha_test, dir / "wqm-plain-alpha.spv", info));
        CHECK(!info.uses_group_quad);
        CHECK(!info.uses_group_shuffle);
        CHECK(info.has_discard);
    }

    return 0;
}
