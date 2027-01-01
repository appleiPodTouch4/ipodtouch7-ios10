"""Port N102/N112 touch personality (and optional audio KEXT metadata) into D10 10.3.3 kernelcache."""
import argparse
import base64
import os
from pathlib import Path
import plistlib
import re
import shutil
import struct
import subprocess
import tempfile
import xml.etree.ElementTree as ET
import zipfile
import zlib

import lzss

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import firmware  # noqa: E402

ROOT = Path(__file__).resolve().parents[3]
SSHRD_BIN = ROOT / 'bin/macos'
D10_IPSW = ROOT / 'ipsw/iPhone_7_10.3.3_14G60_Restore.ipsw'
N102_IPSW = ROOT / 'ipsw/iPodtouch_10.3.3_14G60_Restore.ipsw'
N102_KCACHE_RAW = ROOT / '.work/boot-14G60/kcache.n102.raw'
TOUCH_PLIST = ROOT / 'port/N112AP/catalog/AppleMultitouchSPIN102.kext/Info.plist'


def find_text_exec_span(data: bytes) -> tuple[int, int, int]:
    """返回 ARM64 Mach-O 中 __TEXT_EXEC 的 (vmaddr, fileoff, filesize)。"""
    for cmd, cursor, size in firmware.commands(data):
        if cmd == 25 and data[cursor + 8:cursor + 24].rstrip(b'\0') == b'__TEXT_EXEC':
            vmaddr, _, fileoff, filesize = struct.unpack_from('<QQQQ', data, cursor + 24)
            return vmaddr, fileoff, filesize
    raise ValueError('missing __TEXT_EXEC')


def patch_trustcache_reservation(kernel_raw: bytearray) -> dict:
    """在 ml_static_mfree(gVirtBase, __PRELINK_TEXT - gVirtBase) 前预留顶部 1 MB 以保护 12.3.1 TrustCache。"""
    vm_base, fo_base, fo_size = find_text_exec_span(bytes(kernel_raw))
    hook_va = 0xfffffff007110560
    bl_va = 0xfffffff007110564
    cave_va = 0xfffffff007533fc0

    def to_off(va: int) -> int:
        off = fo_base + (va - vm_base)
        firmware.require(fo_base <= off < fo_base + fo_size, f'VA {va:#x} out of __TEXT_EXEC')
        return off

    hook_off = to_off(hook_va)
    bl_off = to_off(bl_va)
    cave_off = to_off(cave_va)

    hook_word = 0x14108e98  # b 0xfffffff007533fc0
    cave_words = (
        0xcb000101,  # sub  x1, x8, x0
        0xf144003f,  # cmp  x1, #0x100, lsl #12 (1 MB)
        0x54000048,  # b.hi +8 (若大于 1 MB 则继续扣减)
        0x17ef7167,  # b    0xfffffff007110568 (跳过释放)
        0xd1440021,  # sub  x1, x1, #0x100, lsl #12
        0x17ef7164,  # b    0xfffffff007110564 (执行 bl ml_static_mfree)
    )
    cave_bytes = b''.join(struct.pack('<I', w) for w in cave_words)

    cur_hook = struct.unpack_from('<I', kernel_raw, hook_off)[0]
    cur_bl = struct.unpack_from('<I', kernel_raw, bl_off)[0]
    firmware.require(cur_bl == 0x9403007a, f'unexpected bl ml_static_mfree word: {cur_bl:#010x}')

    if cur_hook == hook_word and bytes(kernel_raw[cave_off:cave_off + len(cave_bytes)]) == cave_bytes:
        return {'patched': True, 'already_applied': True, 'reserved_bytes': 0x100000, 'cave_va': hex(cave_va)}

    firmware.require(cur_hook == 0xcb000101, f'unexpected sub x1, x8, x0 word: {cur_hook:#010x}')
    firmware.require(
        bytes(kernel_raw[cave_off:cave_off + len(cave_bytes)]) == b'\x00' * len(cave_bytes),
        f'cave at {cave_va:#x} is not zero',
    )
    kernel_raw[cave_off:cave_off + len(cave_bytes)] = cave_bytes
    struct.pack_into('<I', kernel_raw, hook_off, hook_word)
    return {'patched': True, 'already_applied': False, 'reserved_bytes': 0x100000, 'cave_va': hex(cave_va)}


def patch_apfs_incompat_features(kernel_raw: bytearray) -> dict:
    """放行 12.3.1 Data 卷的 apfs_incompatible_features=0x8，并仅在寄存器内将 bit 3 映射为 bit 0，不修改磁盘 superblock。"""
    plk_vm = plk_fo = plk_size = None
    for cmd, cursor, size in firmware.commands(bytes(kernel_raw)):
        if cmd == 25 and kernel_raw[cursor + 8:cursor + 24].rstrip(b'\0') == b'__PLK_TEXT_EXEC':
            plk_vm, _, plk_fo, plk_size = struct.unpack_from('<QQQQ', kernel_raw, cursor + 24)
            break
    firmware.require(plk_vm is not None, 'missing __PLK_TEXT_EXEC segment')

    def b_insn(src: int, dst: int) -> int:
        delta = dst - src
        firmware.require(delta % 4 == 0, f'unaligned branch {src:#x} -> {dst:#x}')
        imm26 = delta >> 2
        firmware.require(-(1 << 25) <= imm26 < (1 << 25), f'branch out of range {src:#x} -> {dst:#x}')
        return 0x14000000 | (imm26 & 0x3ffffff)

    # 1) 在 apfs_mount 中放行 apfs_incompatible_features=0x8，保持 0x6b27f70 不变（不回写磁盘 0x38）
    cbz_va = 0xfffffff006b27f74
    cbz_off = plk_fo + (cbz_va - plk_vm)
    and_off = plk_fo + (0xfffffff006b27f70 - plk_vm)
    firmware.require(plk_fo <= and_off < plk_fo + plk_size - 8, f'VA {cbz_va:#x} out of __PLK_TEXT_EXEC')
    branch_word = 0x1400000a  # b 0xfffffff006b27f9c
    cur_and = struct.unpack_from('<I', kernel_raw, and_off)[0]
    cur_cbz = struct.unpack_from('<I', kernel_raw, cbz_off)[0]
    firmware.require(cur_and == 0x927ff94a, f'unexpected apfs incompat mask insn: {cur_and:#010x}')
    firmware.require(cur_cbz in (0xb400014a, branch_word), f'unexpected apfs incompat cbz insn: {cur_cbz:#010x}')
    struct.pack_into('<I', kernel_raw, cbz_off, branch_word)

    # 2) 为 apfs.kext 中全部 9 处读取 superblock+0x38 的位置插入只读 stub：
    #    若 bit 3 (0x8) 置位，则仅在寄存器 wR 中置位 bit 0 (0x1)，绝不修改内存/磁盘上的 superblock。
    cave_va = 0xfffffff006b53050
    sites = (
        (0xfffffff006b07620, 8),
        (0xfffffff006b08668, 8),
        (0xfffffff006b166fc, 8),
        (0xfffffff006b16abc, 8),
        (0xfffffff006b16d88, 8),
        (0xfffffff006b17124, 8),
        (0xfffffff006b17324, 8),
        (0xfffffff006b1e758, 8),
        (0xfffffff006b22710, 9),
    )
    stub_total = len(sites) * 20
    cave_off = plk_fo + (cave_va - plk_vm)
    firmware.require(plk_fo <= cave_off < plk_fo + plk_size - stub_total, f'VA {cave_va:#x} out of __PLK_TEXT_EXEC')

    already = True
    stub_blob = bytearray()
    for idx, (va, reg) in enumerate(sites):
        stub_va = cave_va + idx * 20
        ldrb_word = 0x3940e000 | (reg << 5) | reg          # ldrb wR, [xR, #0x38]
        hook_word = b_insn(va, stub_va)
        stub_words = (
            ldrb_word,
            0x37180040 | reg,                               # tbnz wR, #3, +8 (to orr)
            b_insn(stub_va + 8, va + 4),                    # b    va+4
            0x32000000 | (reg << 5) | reg,                  # orr  wR, wR, #1
            b_insn(stub_va + 16, va + 4),                   # b    va+4
        )
        cur_site = struct.unpack_from('<I', kernel_raw, plk_fo + (va - plk_vm))[0]
        if cur_site != hook_word:
            already = False
            firmware.require(cur_site == ldrb_word, f'unexpected ldrb at {va:#x}: {cur_site:#010x}')
        for w in stub_words:
            stub_blob.extend(struct.pack('<I', w))

    if already and bytes(kernel_raw[cave_off:cave_off + stub_total]) == bytes(stub_blob):
        extra_needed = False
    else:
        firmware.require(bytes(kernel_raw[cave_off:cave_off + stub_total]) == b'\x00' * stub_total, f'cave at {cave_va:#x} is not zero')
        kernel_raw[cave_off:cave_off + stub_total] = stub_blob
        for idx, (va, _reg) in enumerate(sites):
            stub_va = cave_va + idx * 20
            struct.pack_into('<I', kernel_raw, plk_fo + (va - plk_vm), b_insn(va, stub_va))
        extra_needed = True

    # 3) 补齐其余 4 处使用 ldr/ldr w/ldrb 读取 superblock+0x38 并测试 bit 0 的位点（含 insert_dir_rec @ 0x6b17930
    #    与 drec_name_hash @ 0x6b1b638），消除写入 Data2 (features: 8.0.2) 时因 unhashed/hashed 键不一致导致的 EINVAL (22)。
    #    存放在 0xfffffff006b531c0 起的空闲零区（避开 0x6b53120..0x6b531b4 的 AKS shim）。
    extra_cave_va = 0xfffffff006b531c0
    extra_sites = (
        (0xfffffff006b01658, 0xb9403908, 8, False),  # ldr  w8,  [x8, #0x38]  -> pathconf(_PC_CASE_SENSITIVE)
        (0xfffffff006b07088, 0xf9401d29, 9, True),   # ldr  x9,  [x9, #0x38]  -> key compare/encoding
        (0xfffffff006b111cc, 0xb9403929, 9, False),  # ldr  w9,  [x9, #0x38]  -> VOL_CAP_FMT_CASE_SENSITIVE
        (0xfffffff006b11258, 0xb940394b, 11, False), # ldr  w11, [x10, #0x38] -> cached case-insensitive flag
        (0xfffffff006b17930, 0x3940e108, 8, False),  # ldrb w8,  [x8, #0x38]  -> insert_dir_rec (hashed key path!)
        (0xfffffff006b1b638, 0xf9401d08, 8, True),   # ldr  x8,  [x8, #0x38]  -> store drec name hash
    )
    extra_total = len(extra_sites) * 20
    extra_cave_off = plk_fo + (extra_cave_va - plk_vm)
    firmware.require(plk_fo <= extra_cave_off < plk_fo + plk_size - extra_total, f'VA {extra_cave_va:#x} out of __PLK_TEXT_EXEC')
    extra_already = True
    extra_blob = bytearray()
    for idx, (va, orig_word, reg, is64) in enumerate(extra_sites):
        stub_va = extra_cave_va + idx * 20
        hook_word = b_insn(va, stub_va)
        orr_word = (0xb2400000 if is64 else 0x32000000) | (reg << 5) | reg
        stub_words = (
            orig_word,
            0x37180040 | reg,                               # tbnz wR, #3, +8 (to orr)
            b_insn(stub_va + 8, va + 4),                    # b    va+4
            orr_word,                                       # orr  xR/wR, xR/wR, #1
            b_insn(stub_va + 16, va + 4),                   # b    va+4
        )
        cur_site = struct.unpack_from('<I', kernel_raw, plk_fo + (va - plk_vm))[0]
        if cur_site != hook_word:
            extra_already = False
            firmware.require(cur_site == orig_word, f'unexpected extra sb+0x38 load at {va:#x}: {cur_site:#010x}')
        for w in stub_words:
            extra_blob.extend(struct.pack('<I', w))
    if not (extra_already and bytes(kernel_raw[extra_cave_off:extra_cave_off + extra_total]) == bytes(extra_blob)):
        firmware.require(bytes(kernel_raw[extra_cave_off:extra_cave_off + extra_total]) == b'\x00' * extra_total, f'extra cave at {extra_cave_va:#x} is not zero')
        kernel_raw[extra_cave_off:extra_cave_off + extra_total] = extra_blob
        for idx, (va, _orig, _reg, _is64) in enumerate(extra_sites):
            stub_va = extra_cave_va + idx * 20
            struct.pack_into('<I', kernel_raw, plk_fo + (va - plk_vm), b_insn(va, stub_va))
        extra_needed = True

    return {
        'patched': True,
        'already_applied': not extra_needed,
        'va': hex(cbz_va),
        'cave_va': hex(cave_va),
        'extra_cave_va': hex(extra_cave_va),
        'sites': len(sites) + len(extra_sites),
    }


def patch_sks_endpoint_id(kernel_raw: bytearray) -> dict:
    """将 10.3.3 AppleKeyStore 的 sks SEP 端点 ID 从 0x07 更新为 12.3.1 SEPFW 使用的 0x12。"""
    plk_vm = plk_fo = plk_size = None
    for cmd, cursor, size in firmware.commands(bytes(kernel_raw)):
        if cmd == 25 and kernel_raw[cursor + 8:cursor + 24].rstrip(b'\0') == b'__PLK_TEXT_EXEC':
            plk_vm, _, plk_fo, plk_size = struct.unpack_from('<QQQQ', kernel_raw, cursor + 24)
            break
    firmware.require(plk_vm is not None, 'missing __PLK_TEXT_EXEC segment')

    sites = (
        (0xfffffff0069ef7e0, 0x32000be8, 0x52800248),  # sep_msg.ep (send #1): orr w8, wzr, #7 -> mov w8, #0x12
        (0xfffffff0069efa60, 0x32000be3, 0x52800243),  # createEndpoint(..., ep=0x12): orr w3, wzr, #7 -> mov w3, #0x12
        (0xfffffff0069efd10, 0x32000be9, 0x52800249),  # sep_msg.ep (send #2): orr w9, wzr, #7 -> mov w9, #0x12
    )
    patched = []
    for va, orig_word, new_word in sites:
        off = plk_fo + (va - plk_vm)
        firmware.require(plk_fo <= off < plk_fo + plk_size - 4, f'VA {va:#x} out of __PLK_TEXT_EXEC')
        cur = struct.unpack_from('<I', kernel_raw, off)[0]
        if cur == new_word:
            patched.append(hex(va))
            continue
        firmware.require(cur == orig_word, f'unexpected sks ep insn at {va:#x}: {cur:#010x}')
        struct.pack_into('<I', kernel_raw, off, new_word)
        patched.append(hex(va))
    return {'patched': True, 'endpoint_id': 0x12, 'sites': patched}


def patch_sks_unwrap_dkey_flag(kernel_raw: bytearray) -> dict:
    """将 10.3.3 AppleKeyStore 调用 sks unwrap_dkey / unwrap_media_key 的标志参数从 0 更新为 12.3.1 的 1。"""
    plk_vm = plk_fo = plk_size = None
    for cmd, cursor, size in firmware.commands(bytes(kernel_raw)):
        if cmd == 25 and kernel_raw[cursor + 8:cursor + 24].rstrip(b'\0') == b'__PLK_TEXT_EXEC':
            plk_vm, _, plk_fo, plk_size = struct.unpack_from('<QQQQ', kernel_raw, cursor + 24)
            break
    firmware.require(plk_vm is not None, 'missing __PLK_TEXT_EXEC segment')

    sites = (
        0xfffffff0069ed180,  # bl 0xfffffff0069f7e7c
        0xfffffff0069ed890,  # unwrap_file_key (AKS export +0x08 -> bl 0xfffffff0069eec68)
        0xfffffff0069ed970,  # wrap_file_key (AKS export +0x10 -> bl 0xfffffff0069eed58)
        0xfffffff0069edfc0,  # bl 0xfffffff0069f69c0
        0xfffffff0069ee6b4,  # bl 0xfffffff0069f5fc8
        0xfffffff0069f00fc,  # wrap media key (bl 0xfffffff0069f7fd8)
        0xfffffff0069f01ac,  # unwrap media key (bl 0xfffffff0069f8178)
        0xfffffff0069f03d8,  # sks system state (bl 0xfffffff0069f7b5c)
        0xfffffff0069f0548,  # init d_key (bl 0xfffffff0069f6038)
        0xfffffff0069f05f8,  # unwrap d_key (bl 0xfffffff0069f610c)
        0xfffffff0069f0730,  # set/unwrap s_key (bl 0xfffffff0069f89a4)
        0xfffffff0069f0770,  # init s_key (bl 0xfffffff0069f88d0)
    )
    new_word = 0x320003e1  # orr w1, wzr, #0x1
    patched = []
    for va in sites:
        off = plk_fo + (va - plk_vm)
        firmware.require(plk_fo <= off < plk_fo + plk_size - 4, f'VA {va:#x} out of __PLK_TEXT_EXEC')
        cur = struct.unpack_from('<I', kernel_raw, off)[0]
        if cur == new_word:
            patched.append(hex(va))
            continue
        firmware.require(cur == 0xd2800001, f'unexpected unwrap flag insn at {va:#x}: {cur:#010x}')
        struct.pack_into('<I', kernel_raw, off, new_word)
        patched.append(hex(va))
    return {'patched': True, 'va': hex(sites[0]), 'sites': patched}


def patch_n112_hardware_compat(kernel_raw: bytearray) -> dict:
    """应用 N112AP 运行 10.3.3 D10 内核所需的通用硬件兼容补丁（turdus 与 ibec 模式共用）。"""
    plk_vm = plk_fo = plk_size = None
    for cmd, cursor, size in firmware.commands(bytes(kernel_raw)):
        if cmd == 25 and kernel_raw[cursor + 8:cursor + 24].rstrip(b'\0') == b'__PLK_TEXT_EXEC':
            plk_vm, _, plk_fo, plk_size = struct.unpack_from('<QQQQ', kernel_raw, cursor + 24)
            break
    firmware.require(plk_vm is not None, 'missing __PLK_TEXT_EXEC segment')

    def patch_word(va: int, orig: int, new: int, label: str) -> None:
        off = plk_fo + (va - plk_vm)
        firmware.require(plk_fo <= off < plk_fo + plk_size - 4, f'[{label}] VA {va:#x} out of __PLK_TEXT_EXEC')
        cur = struct.unpack_from('<I', kernel_raw, off)[0]
        if cur == new:
            return
        firmware.require(cur == orig, f'[{label}] @ {va:#x}: expected {orig:#010x}, found {cur:#010x}')
        struct.pack_into('<I', kernel_raw, off, new)

    def enc_b(src: int, dst: int) -> int:
        delta = dst - src
        firmware.require(delta % 4 == 0, f'unaligned branch {src:#x} -> {dst:#x}')
        imm26 = delta >> 2
        firmware.require(-(1 << 25) <= imm26 < (1 << 25), f'branch out of range {src:#x} -> {dst:#x}')
        return 0x14000000 | (imm26 & 0x3ffffff)

    # 1) AppleFirmwareUpdateKext 跳过跨版本 12.3.1 IM4M 摘要比对（保留 IM4P 解析与载荷提取）
    patch_word(0xfffffff0064cd758, 0x9107c3e8, enc_b(0xfffffff0064cd758, 0xfffffff0064cdaa0), 'afuk_img4_payload_fastpath')
    # 2) RTBuddy(AOP)::_getManagedStateGated 跳过 30s 无响应 panic
    patch_word(0xfffffff0069a3900, 0x940043d5, 0xd503201f, 'rtbuddy_aop_timeout_nopanic')
    # 3) AppleH9CamIn: 为 10.3.3 注入 N112AP (sensor-type = 0x2b) 的 PlatformInfo 表项与光学参数表，
    #    启用前后摄像头与 function-torch_enable 闪光灯（替换闲置的 PlatformInfo[1] 0x91 槽位）
    pt_vm = pt_fo = pt_size = None
    dc_vm = dc_fo = dc_size = None
    for cmd, cursor, _size in firmware.commands(bytes(kernel_raw)):
        if cmd == 25:
            sn = kernel_raw[cursor + 8:cursor + 24].rstrip(b'\0')
            if sn == b'__PRELINK_TEXT':
                pt_vm, _, pt_fo, pt_size = struct.unpack_from('<QQQQ', kernel_raw, cursor + 24)
            elif sn == b'__PLK_DATA_CONST':
                dc_vm, _, dc_fo, dc_size = struct.unpack_from('<QQQQ', kernel_raw, cursor + 24)
    firmware.require(pt_vm is not None and dc_vm is not None, 'missing __PRELINK_TEXT or __PLK_DATA_CONST')
    rear_tbl_va = 0xfffffff006271d80
    frnt_tbl_va = 0xfffffff006271dc0
    struct.pack_into('<8d', kernel_raw, pt_fo + (rear_tbl_va - pt_vm), 68.0, 2.4, 3.3, 0.79, 3.9, 1.12, 0.0, 0.0)
    struct.pack_into('<8d', kernel_raw, pt_fo + (frnt_tbl_va - pt_vm), 68.0, 2.2, 2.65, 0.8, 3.3, 2.24, 0.0, 0.0)
    # 3b) AppleH9CamIn::ISP_LoadFirmware_gated SHA256 白名单 (0xfffffff006271c80=10.3.3 dionysus, 0xca0=thaos):
    #     将闲置的 adc-thaos 槽位替换为 12.3.1 N112 adc-dionysus.bin 的 SHA256，使双版本 ISP 固件均可通过校验
    h9_sha_slot_va = 0xfffffff006271ca0
    h9_sha_slot_fo = pt_fo + (h9_sha_slot_va - pt_vm)
    h9_sha_12_dionysus = bytes.fromhex('30b252af9a071c31641b5172ab1552451076cc9fb1fcb4d17d1b6995c33289d6')
    h9_sha_10_thaos = bytes.fromhex('f85a20b16f55d60cfe3ddc2d20739e8e702cd1e0552b9422706caebe45c944e1')
    cur_h9_sha = bytes(kernel_raw[h9_sha_slot_fo:h9_sha_slot_fo + 32])
    firmware.require(cur_h9_sha in (h9_sha_10_thaos, h9_sha_12_dionysus), 'unexpected H9Cam ISP SHA256 slot')
    kernel_raw[h9_sha_slot_fo:h9_sha_slot_fo + 32] = h9_sha_12_dionysus
    h9_entry1_va = 0xfffffff006fb9708 + 0x1a0
    h9_entry1_fo = dc_fo + (h9_entry1_va - dc_vm)
    cur_pid = struct.unpack_from('<I', kernel_raw, h9_entry1_fo)[0]
    firmware.require(cur_pid in (0x91, 0x2b), f'unexpected H9Cam PlatformInfo[1] pid: {cur_pid:#x}')
    # 3c) AppleH9CamIn::start (0xfffffff006be451c): ldr w8, [x0] -> mov w8, #0x2b
    #     DeviceTree /arm-io/isp sensor-type 为用户态 H9ISP.mediacapture 设为 0xb0 (chan0=rear, chan1=frnt)，
    #     内核侧强制 fISPVersion=0x2b 以匹配 N112AP PlatformInfo 与 12.3.1 adc-dionysus.bin 固件。
    patch_word(0xfffffff006be451c, 0xb9400008, 0x52800568, 'h9cam_force_kernel_platform_0x2b')
    entry_2b = bytearray(0x1a0)
    # 严格对齐 12.3.1 原生 N112AP (0x2b) 的 PlatformInfo 布局:
    #   槽位 0 (+0x008): 'rear' (硬件 chan 0, 0x0229)
    #   槽位 1 (+0x058): 'frnt' (硬件 chan 1, 0x0190)
    #   槽位 2 (+0x0a8): 全 0 (需从 KASLR 表移除 +0xb8)
    for rel, val in (
        (0x00, 0x000000000000002b),
        (0x08, 0x0000000100000001),
        (0x10, 0x0000000072656172),  # 'rear'
        (0x18, rear_tbl_va),
        (0x28, 0x0000000000000028),
        (0x40, 0x0000000100000000),
        (0x58, 0x0000000100000001),
        (0x60, 0x0000000066726e74),  # 'frnt'
        (0x68, frnt_tbl_va),
        (0x78, 0x0000000000000028),
        (0x80, 0x0000000000000001),
        (0x88, 0x0000000100000000),
        (0x90, 0x0000000000000001),
        (0x198, 0x0000000000000001),
    ):
        struct.pack_into('<Q', entry_2b, rel, val)
    kernel_raw[h9_entry1_fo:h9_entry1_fo + 0x1a0] = entry_2b
    # 4) ApplePinotLCD::_lcdEnable: 保留 MIPI-DSI enableInterface / enableHighSpeedMode / enableVideo 与 cb_fn 同步流程，
    #    跳过切断 lcd_ldo、脉冲 reset 与 MIPI DCS Display-Off/Sleep-In/Sleep-Out/Display-On（避免七代 4 寸面板
    #    进入 10.3.3 无法唤醒的休眠态，同时保留 MIPI 视频流同步防止唤醒后画面错位/反色；息屏时背光仍正常关闭）
    patch_word(0xfffffff006dbb608, 0xb9001fff, enc_b(0xfffffff006dbb608, 0xfffffff006dbb628), 'pinot_wake_skip_reset')
    patch_word(0xfffffff006dbb854, 0xb9001ff5, enc_b(0xfffffff006dbb854, 0xfffffff006dbb898), 'pinot_sleep_skip_pwr_reset')
    patch_word(0xfffffff006dbb674, 0xd63f0100, 0xd503201f, 'pinot_wake_skip_sleepout_dcs')
    patch_word(0xfffffff006dbb988, 0xd63f0100, 0xd503201f, 'pinot_wake_skip_dispon_dcs')
    patch_word(0xfffffff006dbb7f4, 0xd63f0100, 0xd503201f, 'pinot_sleep_skip_dispoff_dcs')
    patch_word(0xfffffff006dbb80c, 0xd63f0100, 0xd503201f, 'pinot_sleep_skip_sleepin_dcs')
    # 息屏时将原本的 enableHighSpeedMode(0) (+0x548) 改为 enableVideo(0) (+0x550)，
    # 保持 HS 时钟不断开同时干净暂停视频帧，唤醒后由 enableVideo(1) 重新对齐帧头消除水平错位
    patch_word(0xfffffff006dbb834, 0xf942a508, 0xf942a908, 'pinot_sleep_call_enablevideo_off')
    patch_word(0xfffffff006dbb8e8, 0xd63f0100, 0xd503201f, 'pinot_wake_skip_hsmode_on')

    # 4b) AppleSynopsysMIPIDSIController::enableInterfaceGated (0xfffffff00697ef04):
    #     10.3.3 缺失 12.3.1 N112 mipi-dsim 的部分寄存器备份/恢复（如 -0x2c、0x108），
    #     息屏触发 device_reset + 掉电后无法恢复显示。直接返回 0 保持 iBoot 初始配置的
    #     MIPI-DSI 与 PLL 状态（[x19,#0x88] 保持 1），同时仍允许 enableHighSpeedMode/enableVideo 同步。
    patch_word(0xfffffff00697ef04, 0xd10183ff, 0x52800000, 'mipidsi_enable_if_ok_0')
    patch_word(0xfffffff00697ef08, 0xa9025ff8, 0xd65f03c0, 'mipidsi_enable_if_ok_1')

    # 5) AppleBCMWLANBusInterfacePCIe::loadImage (0xfffffff006d1f128): 12.3.1 的 baccus-2.trx (BCM43452)
    #    依赖 NVRAM 前 0x108 字节处的随机种子块 ([0..0xff]=随机熵, [0x100]=0x100, [0x104]=0xfeedc0de)，
    #    10.3.3 缺失该步骤会导致芯片初始化卡死 ("last 4 bytes in WiFi chip RAM does not change after init!")。
    #    在 zero_mem 完成之后、写 NVRAM 之前跳入 0xfffffff006b53460 cave（避开 0x6b53260..0x6b53460 的 AKS shim）。
    def enc_bl(src: int, dst: int) -> int:
        delta = dst - src
        firmware.require(delta % 4 == 0, f'unaligned branch {src:#x} -> {dst:#x}')
        imm26 = delta >> 2
        firmware.require(-(1 << 25) <= imm26 < (1 << 25), f'branch out of range {src:#x} -> {dst:#x}')
        return 0x94000000 | (imm26 & 0x3ffffff)

    wifi_hook_va = 0xfffffff006d1f128
    wifi_ret_va = 0xfffffff006d1f12c
    wifi_cave_va = 0xfffffff006b53460
    wifi_write_u32_va = 0xfffffff006d119a4
    wifi_cave_words = (
        0xa9bd73fb,  #  0: stp  x27, x28, [sp, #-0x30]!
        0xa9017bfd,  #  1: stp  x29, x30, [sp, #0x10]
        0xa9025ff6,  #  2: stp  x22, x23, [sp, #0x20]
        0x6b1a033f,  #  3: cmp  w25, w26
        0x540003c9,  #  4: b.ls skip (idx 34)
        0x4b1a0328,  #  5: sub  w8, w25, w26
        0x7104211f,  #  6: cmp  w8, #0x108
        0x54000369,  #  7: b.ls skip (idx 34)
        0x51042336,  #  8: sub  w22, w25, #0x108
        0x52800017,  #  9: mov  w23, #0
        0xd53be03b,  # 10: mrs  x27, cntpct_el0
        0x3200037b,  # 11: orr  w27, w27, #1
        0x4a1b377b,  # 12: eor  w27, w27, w27, lsl #13
        0x4a5b477b,  # 13: eor  w27, w27, w27, lsr #17
        0x4a1b177b,  # 14: eor  w27, w27, w27, lsl #5
        0xf941c260,  # 15: ldr  x0, [x19, #0x380]
        0x52800081,  # 16: mov  w1, #4
        0x0b1702c2,  # 17: add  w2, w22, w23
        0x2a1b03e3,  # 18: mov  w3, w27
        enc_bl(wifi_cave_va + 19 * 4, wifi_write_u32_va),  # 19: bl write_u32
        0x110012f7,  # 20: add  w23, w23, #4
        0x710402ff,  # 21: cmp  w23, #0x100
        0x54fffec3,  # 22: b.lo loop (idx 12)
        0xf941c260,  # 23: ldr  x0, [x19, #0x380]
        0x52800081,  # 24: mov  w1, #4
        0x110402c2,  # 25: add  w2, w22, #0x100
        0x52802003,  # 26: mov  w3, #0x100
        enc_bl(wifi_cave_va + 27 * 4, wifi_write_u32_va),  # 27: bl write_u32
        0xf941c260,  # 28: ldr  x0, [x19, #0x380]
        0x52800081,  # 29: mov  w1, #4
        0x110412c2,  # 30: add  w2, w22, #0x104
        0x52981bc3,  # 31: mov  w3, #0xc0de
        0x72bfdda3,  # 32: movk w3, #0xfeed, lsl #16
        enc_bl(wifi_cave_va + 33 * 4, wifi_write_u32_va),  # 33: bl write_u32
        0xa9425ff6,  # 34: ldp  x22, x23, [sp, #0x20]
        0xa9417bfd,  # 35: ldp  x29, x30, [sp, #0x10]
        0xa8c373fb,  # 36: ldp  x27, x28, [sp], #0x30
        0xf941c260,  # 37: ldr  x0, [x19, #0x380]
        enc_b(wifi_cave_va + 38 * 4, wifi_ret_va),         # 38: b 0xfffffff006d1f12c
    )
    wifi_cave_blob = b''.join(struct.pack('<I', w) for w in wifi_cave_words)
    wifi_cave_off = plk_fo + (wifi_cave_va - plk_vm)
    wifi_hook_off = plk_fo + (wifi_hook_va - plk_vm)
    wifi_hook_word = enc_b(wifi_hook_va, wifi_cave_va)
    firmware.require(plk_fo <= wifi_cave_off < plk_fo + plk_size - len(wifi_cave_blob), f'VA {wifi_cave_va:#x} out of __PLK_TEXT_EXEC')
    cur_wifi_hook = struct.unpack_from('<I', kernel_raw, wifi_hook_off)[0]
    if not (cur_wifi_hook == wifi_hook_word and bytes(kernel_raw[wifi_cave_off:wifi_cave_off + len(wifi_cave_blob)]) == wifi_cave_blob):
        firmware.require(cur_wifi_hook == 0xf941c260, f'[wifi_feedc0de_seed] @ {wifi_hook_va:#x}: expected 0xf941c260, found {cur_wifi_hook:#010x}')
        firmware.require(bytes(kernel_raw[wifi_cave_off:wifi_cave_off + len(wifi_cave_blob)]) == b'\x00' * len(wifi_cave_blob), f'cave at {wifi_cave_va:#x} is not zero')
        kernel_raw[wifi_cave_off:wifi_cave_off + len(wifi_cave_blob)] = wifi_cave_blob
        struct.pack_into('<I', kernel_raw, wifi_hook_off, wifi_hook_word)

    # 6) AppleBCMWLANCore::setTxCapConfig (0xfffffff006c92ee4): 10.3.3 发送 6 字节旧版 txcapconfig，
    #    12.3.1 baccus-2.trx 固件会返回 BCOM Bad Argument 并触发 watchdog 重置；直接 ret 跳过该可选配置。
    patch_word(0xfffffff006c92ee4, 0xd101c3ff, 0xd65f03c0, 'wifi_skip_legacy_txcapconfig')

    return {
        'patched': True,
        'afuk_img4_payload_va': '0xfffffff0064cd758',
        'rtbuddy_aop_timeout_va': '0xfffffff0069a3900',
        'h9cam_n112_platform_va': '0xfffffff006fb98a8',
        'h9cam_n112_platform_id': '0x2b',
        'pinot_wake_skip_reset_va': '0xfffffff006dbb608',
        'pinot_sleep_skip_pwr_reset_va': '0xfffffff006dbb854',
        'wifi_feedc0de_hook_va': hex(wifi_hook_va),
        'wifi_feedc0de_cave_va': hex(wifi_cave_va),
        'wifi_skip_txcapconfig_va': '0xfffffff006c92ee4',
    }


def patch_sepless_and_ibec_runtime(kernel_raw: bytearray) -> dict:
    """为 12.3.1 iBSS+iBEC 直连引导 (无 turdusra1n kpf / 无 SEP) 应用 10.3.3 静态内核补丁。"""
    tx_vm, tx_fo, tx_size = find_text_exec_span(bytes(kernel_raw))
    plk_vm = plk_fo = plk_size = None
    for cmd, cursor, size in firmware.commands(bytes(kernel_raw)):
        if cmd == 25 and kernel_raw[cursor + 8:cursor + 24].rstrip(b'\0') == b'__PLK_TEXT_EXEC':
            plk_vm, _, plk_fo, plk_size = struct.unpack_from('<QQQQ', kernel_raw, cursor + 24)
            break
    firmware.require(plk_vm is not None, 'missing __PLK_TEXT_EXEC segment')

    def patch_word(vm_base: int, fo_base: int, fo_size: int, va: int, orig: int, new: int, label: str) -> None:
        off = fo_base + (va - vm_base)
        firmware.require(fo_base <= off < fo_base + fo_size - 4, f'[{label}] VA {va:#x} out of segment')
        cur = struct.unpack_from('<I', kernel_raw, off)[0]
        if cur == new:
            return
        firmware.require(cur == orig, f'[{label}] @ {va:#x}: expected {orig:#010x}, found {cur:#010x}')
        struct.pack_into('<I', kernel_raw, off, new)

    def enc_b(src: int, dst: int) -> int:
        delta = dst - src
        firmware.require(delta % 4 == 0, f'unaligned branch {src:#x} -> {dst:#x}')
        imm26 = delta >> 2
        firmware.require(-(1 << 25) <= imm26 < (1 << 25), f'branch out of range {src:#x} -> {dst:#x}')
        return 0x14000000 | (imm26 & 0x3ffffff)

    # 1) AMFI trustcache 校验直通 (与 KPlooshFinder 相同位点): bl memcmp -> mov x0, #0
    patch_word(plk_vm, plk_fo, plk_size, 0xfffffff00635b38c, 0x94001050, 0xd2800000, 'amfi_trustcache')
    # 2) mount_common 允许根文件系统挂载更新: ldrb w8, [x8, #0x71] -> mov w8, #0
    patch_word(tx_vm, tx_fo, tx_size, 0xfffffff007201664, 0x3941c508, 0x52800008, 'mount_common')
    # 2b) vfs_mountroot 跳过对 disk0s1 的 bdevvp+ioctl(0xc01064c2) 根卷冻结，避免 "bdevvp failed: open" panic
    #     0xfffffff0073a3b04: cbnz w0, 0xfffffff0073a3d8c (0x35001440) -> b 0xfffffff0073a3d8c (0x140000a2)
    patch_word(tx_vm, tx_fo, tx_size, 0xfffffff0073a3b04, 0x35001440, enc_b(0xfffffff0073a3b04, 0xfffffff0073a3d8c), 'skip_root_bdevvp_freeze')
    # 2c) fcntl_nocancel F_SETPROTECTIONCLASS (0xfffffff0073b3034): 非加密 APFS 卷 disk0s1s3 上
    #     vnode_setattr(VA_DATAPROTECT_CLASS) 会返回 ENOTSUP(45)，导致 lockdownd 的
    #     store_escrow_record ("Couldn't set escrow dir to class C") 失败并返回 Pair -30。
    patch_word(tx_vm, tx_fo, tx_size, 0xfffffff0073b3034, 0x97f998a8, 0x52800000, 'fcntl_setprotclass_ok')
    # 2d) apfs.kext setup_prot_class (0xfffffff006b08958): 在非加密卷 disk0s1s3 上，若父目录的
    #     default_protection_class 为 0 (PROTECTION_CLASS_DIR_NONE) 或无效，10.3.3 apfs_vnop_mkdir /
    #     apfs_vnop_create 会返回 EINVAL(22)，导致 lockdownd 建 pair_records 或写入 <HostID>.plist
    #     失败并报 SavePairRecordFailed。直接跳至 0xfffffff006b08960 回落到卷默认保护类并返回 0。
    patch_word(plk_vm, plk_fo, plk_size, 0xfffffff006b08958, 0x528002c0, enc_b(0xfffffff006b08958, 0xfffffff006b08960), 'apfs_setup_prot_class_fallback')

    # 3) AppleSEPManager::start 直接返回 false (0)，避免无 SEPFW 时 panic
    patch_word(plk_vm, plk_fo, plk_size, 0xfffffff00650d3d4, 0xd10203ff, 0x52800000, 'sep_start_0')
    patch_word(plk_vm, plk_fo, plk_size, 0xfffffff00650d3d8, 0xa9026ffc, 0xd65f03c0, 'sep_start_1')

    # 4) 所有 waitForMatchingService("AppleSEPManager", -1) 改为超时 0，避免永久阻塞
    patch_word(plk_vm, plk_fo, plk_size, 0xfffffff006897b70, 0x92800001, 0xd2800001, 'applesse_wait')
    patch_word(plk_vm, plk_fo, plk_size, 0xfffffff006b737ac, 0x92800001, 0xd2800001, 'acm_wait')
    patch_word(plk_vm, plk_fo, plk_size, 0xfffffff0069efa14, 0x92800001, 0xd2800001, 'aks_sep_wait')

    # 5) AppleSEPKeyStore init_d_key / init_s_key 直接返回 true (1)，避免 Cannot unwrap d_key panic
    patch_word(plk_vm, plk_fo, plk_size, 0xfffffff0069f0480, 0xd10243ff, 0x52800020, 'aks_init_dkey_0')
    patch_word(plk_vm, plk_fo, plk_size, 0xfffffff0069f0484, 0xa9074ff4, 0xd65f03c0, 'aks_init_dkey_1')
    patch_word(plk_vm, plk_fo, plk_size, 0xfffffff0069f0664, 0xd10183ff, 0x52800020, 'aks_init_skey_0')
    patch_word(plk_vm, plk_fo, plk_size, 0xfffffff0069f0668, 0xa90357f6, 0xd65f03c0, 'aks_init_skey_1')

    # 5b) AppleSEPKeyStore SEPless 兜底，彻底杜绝 "Failed to initialize SEP" panic:
    #     - init_sep_keystore (0xfffffff0069ee560): 标记 [x0, #176] = 1 后直接返回
    #     - sep_endpoint_or_panic (0xfffffff0069efcdc): 直接 ret，不触发 panic
    #     - sep_endpoint (0xfffffff0069ef9d4): 直接返回 NULL，由调用方平滑返回错误而不刷屏/分配对象
    patch_word(plk_vm, plk_fo, plk_size, 0xfffffff0069ee560, 0xa9bd57f6, 0x52800028, 'aks_init_sep_0')
    patch_word(plk_vm, plk_fo, plk_size, 0xfffffff0069ee564, 0xa9014ff4, 0x3902c008, 'aks_init_sep_1')
    patch_word(plk_vm, plk_fo, plk_size, 0xfffffff0069ee568, 0xa9027bfd, 0xd65f03c0, 'aks_init_sep_2')
    patch_word(plk_vm, plk_fo, plk_size, 0xfffffff0069efcdc, 0xa9bf7bfd, 0xd65f03c0, 'aks_sep_or_panic')
    patch_word(plk_vm, plk_fo, plk_size, 0xfffffff0069ef9d4, 0xd10103ff, 0xd2800000, 'aks_sep_ep_0')
    patch_word(plk_vm, plk_fo, plk_size, 0xfffffff0069ef9d8, 0xa90157f6, 0xd65f03c0, 'aks_sep_ep_1')

    # 5c) AppleFirmwareUpdateKext 跳过跨版本 12.3.1 IM4M 摘要比对（仍保留 IM4P 解析、tag 校验与载荷提取），
    #     解决 fud 加载 N112 AOP.img4 时因 12.3.1 manifest 格式触发 "AppleSPUFirmwareService: firmware validation failed: 2" panic
    patch_word(plk_vm, plk_fo, plk_size, 0xfffffff0064cd758, 0x9107c3e8, enc_b(0xfffffff0064cd758, 0xfffffff0064cdaa0), 'afuk_img4_payload_fastpath')

    # 5d) RTBuddy(AOP)::_getManagedStateGated 跳过 30s 无响应 panic，平滑返回错误码继续引导用户态
    #     (12.3.1 AOP.img4 与 10.3.3 RTBuddy(AOP) 尚未完全对齐，先跳过 panic 验证进入 SpringBoard)
    patch_word(plk_vm, plk_fo, plk_size, 0xfffffff0069a3900, 0x940043d5, 0xd503201f, 'rtbuddy_aop_timeout_nopanic')

    # 6) AppleKeyStoreUserClient::externalMethod (0xfffffff0069f4da4) SEPless shim:
    #    sel 0/1/4/22/66 -> 0 (KERN_SUCCESS)
    #    sel 2/6         -> scalar 1 (aks_create_bag / aks_load_bag: 返回有效 escrow bag 句柄 1，修复 lockdownd Pair -30)
    #    sel 3/23        -> 16B non-empty dummy data/UUID (aks_save_bag / aks_get_bag_uuid)
    #    sel 7           -> scalar 6 (aks_get_lock_state: been_unlocked | no_pin，未锁定且无密码)
    #    sel 10/11       -> passthrough wrap/unwrap (恢复 securityd/lockdownd/wifid 的 Keychain 读写)
    #    sel 14          -> scalar 0 (aks_get_system: system keybag handle = 0)
    #    sel 17/35       -> 21B DER SET { "ss": 6 (been_unlocked|no_pin), "sls": 3 (kMobileLockStateDisabled) }
    #    other           -> 0xe00002c2 (kIOReturnBadArgument)
    cave_va = 0xfffffff006b53260
    hook_va = 0xfffffff0069f4da4
    # 122 instructions + 24B DER payload (512 bytes total), labels:
    #   ret_bad   = idx 29 (+0x74)
    #   ret_sc6   = idx 32 (+0x80)
    #   ret_sc1   = idx 34 (+0x88)
    #   ret_sc0   = idx 36 (+0x90)
    #   write_sc  = idx 37 (+0x94)
    #   ret_uuid  = idx 43 (+0xac)
    #   ret_der   = idx 54 (+0xd8)
    #   ret_crypt = idx 69 (+0x114)
    #   ret_ok    = idx 91 (+0x16c)
    #   ret_ool   = idx 93 (+0x174)  (IOMemoryDescriptor OOL writer for sel 3 >4KB buffers)
    #   der_blob  = idx 122 (+0x1e8)
    def enc_b_eq(src_idx: int, dst_idx: int) -> int:
        imm19 = (dst_idx - src_idx) & 0x7ffff
        return 0x54000000 | (imm19 << 5) | 0x0

    def enc_b_ne(src_idx: int, dst_idx: int) -> int:
        imm19 = (dst_idx - src_idx) & 0x7ffff
        return 0x54000000 | (imm19 << 5) | 0x1

    def enc_b_lo(src_idx: int, dst_idx: int) -> int:
        imm19 = (dst_idx - src_idx) & 0x7ffff
        return 0x54000000 | (imm19 << 5) | 0x3

    def enc_cbz(reg: int, src_idx: int, dst_idx: int, is64: bool = False) -> int:
        imm19 = (dst_idx - src_idx) & 0x7ffff
        base = 0xb4000000 if is64 else 0x34000000
        return base | (imm19 << 5) | reg

    def enc_b_rel(src_idx: int, dst_idx: int) -> int:
        imm26 = (dst_idx - src_idx) & 0x3ffffff
        return 0x14000000 | imm26

    def enc_adr(reg: int, byte_off: int) -> int:
        immlo = byte_off & 0x3
        immhi = (byte_off >> 2) & 0x7ffff
        return 0x10000000 | (immlo << 29) | (immhi << 5) | reg

    # DER SET(0x31, 19B) { SEQ("ss"=6), SEQ("sls"=3) } -> 21 bytes
    der_state = bytes.fromhex('311330070c02737302010630080c03736c73020103')
    der_words = struct.unpack('<6I', der_state + b'\x00\x00\x00')

    shim_words = (
        enc_cbz(1, 0, 91, False),            #  0: cbz  w1, ret_ok (sel 0)
        0x7100043f,                          #  1: cmp  w1, #1
        enc_b_eq(2, 91),                     #  2: b.eq ret_ok (sel 1)
        0x7100083f,                          #  3: cmp  w1, #2
        enc_b_eq(4, 34),                     #  4: b.eq ret_sc1 (sel 2: aks_create_bag/escrow -> handle 1)
        0x71000c3f,                          #  5: cmp  w1, #3
        enc_b_eq(6, 43),                     #  6: b.eq ret_uuid (sel 3: aks_save_bag -> 16B non-empty)
        0x7100103f,                          #  7: cmp  w1, #4
        enc_b_eq(8, 91),                     #  8: b.eq ret_ok (sel 4: aks_unload_bag)
        0x7100183f,                          #  9: cmp  w1, #6
        enc_b_eq(10, 34),                    # 10: b.eq ret_sc1 (sel 6: aks_load_bag -> handle 1)
        0x71001c3f,                          # 11: cmp  w1, #7
        enc_b_eq(12, 32),                    # 12: b.eq ret_sc6 (sel 7: aks_get_lock_state -> 6)
        0x7100283f,                          # 13: cmp  w1, #10
        enc_b_eq(14, 69),                    # 14: b.eq ret_crypt (sel 10: wrap)
        0x71002c3f,                          # 15: cmp  w1, #11
        enc_b_eq(16, 69),                    # 16: b.eq ret_crypt (sel 11: unwrap)
        0x7100383f,                          # 17: cmp  w1, #14
        enc_b_eq(18, 36),                    # 18: b.eq ret_sc0 (sel 14: aks_get_system -> 0)
        0x7100443f,                          # 19: cmp  w1, #17
        enc_b_eq(20, 54),                    # 20: b.eq ret_der (sel 17)
        0x7100583f,                          # 21: cmp  w1, #22
        enc_b_eq(22, 91),                    # 22: b.eq ret_ok (sel 22)
        0x71005c3f,                          # 23: cmp  w1, #23
        enc_b_eq(24, 43),                    # 24: b.eq ret_uuid (sel 23)
        0x71008c3f,                          # 25: cmp  w1, #35
        enc_b_eq(26, 54),                    # 26: b.eq ret_der (sel 35)
        0x7101083f,                          # 27: cmp  w1, #66
        enc_b_eq(28, 91),                    # 28: b.eq ret_ok (sel 66)
        0x52805840,                          # 29: mov  w0, #0x2c2  (ret_bad)
        0x72bc0000,                          # 30: movk w0, #0xe000, lsl #16
        0xd65f03c0,                          # 31: ret
        0xd28000c9,                          # 32: mov  x9, #6      (ret_sc6: been_unlocked | no_pin)
        enc_b_rel(33, 37),                   # 33: b    write_sc
        0xd2800029,                          # 34: mov  x9, #1      (ret_sc1: escrow bag handle = 1)
        enc_b_rel(35, 37),                   # 35: b    write_sc
        0xd2800009,                          # 36: mov  x9, #0      (ret_sc0: system keybag handle = 0)
        0xb9405048,                          # 37: ldr  w8, [x2, #0x50] (write_sc: scalarOutputCount)
        enc_cbz(8, 38, 91, False),           # 38: cbz  w8, ret_ok
        0xf9402448,                          # 39: ldr  x8, [x2, #0x48] (scalarOutput)
        enc_cbz(8, 40, 91, True),            # 40: cbz  x8, ret_ok
        0xf9000109,                          # 41: str  x9, [x8]
        enc_b_rel(42, 91),                   # 42: b    ret_ok
        0xf9402c48,                          # 43: ldr  x8, [x2, #0x58] (ret_uuid: structureOutput)
        enc_cbz(8, 44, 93, True),            # 44: cbz  x8, ret_ool     (OOL IOMemoryDescriptor path for sel 3)
        0xb9406049,                          # 45: ldr  w9, [x2, #0x60] (structureOutputSize)
        0x7100413f,                          # 46: cmp  w9, #16
        enc_b_lo(47, 29),                    # 47: b.lo ret_bad
        0xd28a68a9,                          # 48: mov  x9, #0x5345
        0xf2ac20c9,                          # 49: movk x9, #0x6106, lsl #16
        0xa9002509,                          # 50: stp  x9, x9, [x8]
        0x52800209,                          # 51: mov  w9, #16
        0xb9006049,                          # 52: str  w9, [x2, #0x60]
        enc_b_rel(53, 91),                   # 53: b    ret_ok
        0xb9406048,                          # 54: ldr  w8, [x2, #0x60] (ret_der: structureOutputSize)
        0x7100551f,                          # 55: cmp  w8, #21
        enc_b_lo(56, 29),                    # 56: b.lo ret_bad
        0xf9402c48,                          # 57: ldr  x8, [x2, #0x58] (structureOutput)
        enc_cbz(8, 58, 29, True),            # 58: cbz  x8, ret_bad
        enc_adr(9, (122 - 59) * 4),          # 59: adr  x9, der_blob
        0xa9402d2a,                          # 60: ldp  x10, x11, [x9]
        0xa9002d0a,                          # 61: stp  x10, x11, [x8]
        0xb940112a,                          # 62: ldr  w10, [x9, #16]
        0xb900110a,                          # 63: str  w10, [x8, #16]
        0x3940512a,                          # 64: ldrb w10, [x9, #20]
        0x3900510a,                          # 65: strb w10, [x8, #20]
        0x528002a9,                          # 66: mov  w9, #21
        0xb9006049,                          # 67: str  w9, [x2, #0x60]
        enc_b_rel(68, 91),                   # 68: b    ret_ok
        0xb940384a,                          # 69: ldr  w10, [x2, #0x38] (ret_crypt: structureInputSize)
        0xb940604b,                          # 70: ldr  w11, [x2, #0x60] (structureOutputSize)
        0x6b0a017f,                          # 71: cmp  w11, w10
        enc_b_lo(72, 29),                    # 72: b.lo ret_bad
        0xf9401849,                          # 73: ldr  x9, [x2, #0x30]  (structureInput)
        enc_cbz(9, 74, 29, True),            # 74: cbz  x9, ret_bad
        0xf9402c48,                          # 75: ldr  x8, [x2, #0x58]  (structureOutput)
        enc_cbz(8, 76, 29, True),            # 76: cbz  x8, ret_bad
        0xb900604a,                          # 77: str  w10, [x2, #0x60] (structureOutputSize = in_sz)
        enc_cbz(10, 78, 83, False),          # 78: cbz  w10, done_copy
        0x7100054a,                          # 79: subs w10, w10, #1     (loop)
        0x386a692c,                          # 80: ldrb w12, [x9, x10]
        0x382a690c,                          # 81: strb w12, [x8, x10]
        enc_b_ne(82, 79),                    # 82: b.ne loop
        0xb9405048,                          # 83: ldr  w8, [x2, #0x50]  (done_copy: scalarOutputCount)
        enc_cbz(8, 84, 91, False),           # 84: cbz  w8, ret_ok
        0xf9402448,                          # 85: ldr  x8, [x2, #0x48]  (scalarOutput)
        enc_cbz(8, 86, 91, True),            # 86: cbz  x8, ret_ok
        0xf9401049,                          # 87: ldr  x9, [x2, #0x20]  (scalarInput)
        enc_cbz(9, 88, 91, True),            # 88: cbz  x9, ret_ok
        0xf9400529,                          # 89: ldr  x9, [x9, #8]     (scalarInput[1] = keyclass)
        0xf9000109,                          # 90: str  x9, [x8]         (scalarOutput[0] = keyclass)
        0x52800000,                          # 91: mov  w0, #0           (ret_ok)
        0xd65f03c0,                          # 92: ret
        0xf9403448,                          # 93: ldr  x8, [x2, #0x68]  (ret_ool: structureOutputDescriptor)
        enc_cbz(8, 94, 29, True),            # 94: cbz  x8, ret_bad
        0xa9be7bfd,                          # 95: stp  x29, x30, [sp, #-32]!
        0xa90153f3,                          # 96: stp  x19, x20, [sp, #16]
        0xaa0203f3,                          # 97: mov  x19, x2
        0xaa0803f4,                          # 98: mov  x20, x8
        0xf9400288,                          # 99: ldr  x8, [x20]
        0xf9406908,                          # 100: ldr x8, [x8, #208]   (desc->prepare(0))
        0xaa1403e0,                          # 101: mov x0, x20
        0x52800001,                          # 102: mov w1, #0
        0xd63f0100,                          # 103: blr x8
        0xf9400288,                          # 104: ldr x8, [x20]
        0xf9406508,                          # 105: ldr x8, [x8, #200]   (desc->writeBytes(0, der_blob, 16))
        0xaa1403e0,                          # 106: mov x0, x20
        0xd2800001,                          # 107: mov x1, #0
        enc_adr(2, (122 - 108) * 4),         # 108: adr x2, der_blob
        0xd2800203,                          # 109: mov x3, #16
        0xd63f0100,                          # 110: blr x8
        0xf9400288,                          # 111: ldr x8, [x20]
        0xf9406d08,                          # 112: ldr x8, [x8, #216]   (desc->complete(0))
        0xaa1403e0,                          # 113: mov x0, x20
        0x52800001,                          # 114: mov w1, #0
        0xd63f0100,                          # 115: blr x8
        0x52800209,                          # 116: mov w9, #16
        0xb9007269,                          # 117: str w9, [x19, #0x70] (structureOutputDescriptorSize = 16)
        0xa94153f3,                          # 118: ldp x19, x20, [sp, #16]
        0xa8c27bfd,                          # 119: ldp x29, x30, [sp], #32
        0x52800000,                          # 120: mov w0, #0
        0xd65f03c0,                          # 121: ret
        *der_words,                          # 122..127: 21B DER blob + 3B pad
    )
    shim_blob = b''.join(struct.pack('<I', w) for w in shim_words)
    cave_off = plk_fo + (cave_va - plk_vm)
    hook_off = plk_fo + (hook_va - plk_vm)
    hook_word = enc_b(hook_va, cave_va)
    firmware.require(plk_fo <= cave_off < plk_fo + plk_size - len(shim_blob), f'VA {cave_va:#x} out of __PLK_TEXT_EXEC')

    cur_hook = struct.unpack_from('<I', kernel_raw, hook_off)[0]
    if not (cur_hook == hook_word and bytes(kernel_raw[cave_off:cave_off + len(shim_blob)]) == shim_blob):
        firmware.require(cur_hook == 0xd10103ff, f'[aks_ext_method] @ {hook_va:#x}: expected 0xd10103ff, found {cur_hook:#010x}')
        firmware.require(bytes(kernel_raw[cave_off:cave_off + len(shim_blob)]) == b'\x00' * len(shim_blob), f'cave at {cave_va:#x} is not zero')
        kernel_raw[cave_off:cave_off + len(shim_blob)] = shim_blob
        struct.pack_into('<I', kernel_raw, hook_off, hook_word)

    return {
        'patched': True,
        'amfi_trustcache_va': '0xfffffff00635b38c',
        'mount_common_va': '0xfffffff007201664',
        'skip_root_bdevvp_va': '0xfffffff0073a3b04',
        'sep_start_va': '0xfffffff00650d3d4',
        'sep_wait_sites': ['0xfffffff006897b70', '0xfffffff006b737ac', '0xfffffff0069efa14'],
        'aks_init_sites': ['0xfffffff0069f0480', '0xfffffff0069f0664'],
        'aks_no_sep_panic_sites': ['0xfffffff0069ee560', '0xfffffff0069efcdc', '0xfffffff0069ef9d4'],
        'afuk_img4_payload_va': '0xfffffff0064cd758',
        'rtbuddy_aop_timeout_va': '0xfffffff0069a3900',
        'aks_external_method_hook': hex(hook_va),
        'aks_external_method_cave': hex(cave_va),
    }


def find_prelink_info_span(data: bytes) -> tuple[int, int]:
    """Return (fileoff, length) of __PRELINK_INFO,__info in an ARM64 Mach-O."""
    for cmd, cursor, size in firmware.commands(data):
        if cmd == 25 and data[cursor + 8:cursor + 24].rstrip(b'\0') == b'__PRELINK_INFO':
            nsect = struct.unpack_from('<I', data, cursor + 64)[0]
            firmware.require(72 + 80 * nsect <= size, 'bad section count')
            for i in range(nsect):
                name, _, _, length, off = struct.unpack_from('<16s16sQQI', data, cursor + 72 + 80 * i)
                if name.rstrip(b'\0') == b'__info':
                    return off, length
    raise ValueError('missing __PRELINK_INFO,__info')


def dict_to_compact_xml(obj) -> str:
    """Serialize a Python plist object into compact OSUnserializeXML without ID/IDREF."""
    if isinstance(obj, dict):
        items = ''.join(f'<key>{_esc(str(k))}</key>{dict_to_compact_xml(v)}' for k, v in obj.items())
        return f'<dict>{items}</dict>'
    if isinstance(obj, list):
        items = ''.join(dict_to_compact_xml(v) for v in obj)
        return f'<array>{items}</array>'
    if isinstance(obj, bool):
        return '<true/>' if obj else '<false/>'
    if isinstance(obj, int):
        if obj > 0x7fffffff or obj < -0x80000000:
            return f'<integer size="64">{hex(obj)}</integer>'
        return f'<integer size="64">{obj}</integer>'
    if isinstance(obj, bytes):
        return f'<data>{base64.b64encode(obj).decode("ascii")}</data>'
    if isinstance(obj, str):
        return f'<string>{_esc(obj)}</string>'
    raise TypeError(f'Unsupported plist value type: {type(obj)}')


def _esc(s: str) -> str:
    return s.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')


def inject_touch_personality(kernel_raw: bytearray) -> None:
    """Inject AppleMultitouchSPIN102 codeless personality into __PRELINK_INFO,__info padding."""
    off, length = find_prelink_info_span(bytes(kernel_raw))
    section = bytes(kernel_raw[off:off + length])
    used_xml = section.rstrip(b'\0')

    # Verify it's not already present
    existing = firmware.osxml(used_xml)
    entries = existing['_PrelinkInfoDictionary']
    if any(e.get('CFBundleIdentifier') == 'com.apple.driver.AppleMultitouchSPIN102' for e in entries):
        return

    if TOUCH_PLIST.is_file():
        touch_dict = plistlib.loads(TOUCH_PLIST.read_bytes())
    else:
        n102_raw = _load_n102_raw_kernel()
        n102_entries = firmware.osxml(firmware.prelink_section(n102_raw))['_PrelinkInfoDictionary']
        touch_dict = next(
            (e for e in n102_entries if e.get('CFBundleIdentifier') == 'com.apple.driver.AppleMultitouchSPIN102'),
            None,
        )
        firmware.require(touch_dict is not None, 'AppleMultitouchSPIN102 not found in N102 14G60 kernelcache')
    touch_dict['_PrelinkBundlePath'] = '/System/Library/Extensions/AppleMultitouchSPI.kext/PlugIns/AppleMultitouchSPIN102.kext'
    entry_xml = dict_to_compact_xml(touch_dict).encode('utf-8')

    # Locate the end of the _PrelinkInfoDictionary <array> (followed by _PrelinkLinkKASLROffsets or _PrelinkKCID)
    idx = used_xml.rfind(b'</array><key>_Prelink')
    if idx == -1:
        idx = used_xml.rfind(b'</array></dict>')
    firmware.require(idx != -1, 'unexpected __PRELINK_INFO XML structure')

    new_xml = used_xml[:idx] + entry_xml + used_xml[idx:]
    firmware.require(len(new_xml) < length, f'__PRELINK_INFO padding exhausted ({len(new_xml)} >= {length})')

    # Validate XML roundtrip before writing
    parsed = firmware.osxml(new_xml)
    firmware.require(
        any(e.get('CFBundleIdentifier') == 'com.apple.driver.AppleMultitouchSPIN102' for e in parsed['_PrelinkInfoDictionary']),
        'injected touch personality missing after roundtrip'
    )

    kernel_raw[off:off + length] = new_xml + b'\0' * (length - len(new_xml))


def _load_n102_raw_kernel() -> bytes:
    """加载同版本 14G60 的 N102 原始内核缓存（优先复用 .work 缓存）。"""
    if N102_KCACHE_RAW.is_file():
        return N102_KCACHE_RAW.read_bytes()
    firmware.require(N102_IPSW.is_file(), f'missing {N102_IPSW}')
    with zipfile.ZipFile(N102_IPSW) as z, tempfile.TemporaryDirectory() as td:
        im4p = Path(td) / 'n102.im4p'
        raw = Path(td) / 'n102.raw'
        im4p.write_bytes(z.read('kernelcache.release.n102'))
        subprocess.run([str(SSHRD_BIN / 'img4'), '-i', str(im4p), '-o', str(raw)], check=True)
        return raw.read_bytes()


def transplant_n102_audio_kexts(kernel_raw: bytearray) -> dict:
    """将 N102 14G60 的 AppleCS35L19Amp 与 AppleCS42L81Audio 原地移植到 D10 14G60 闲置音频 kext 槽位。"""
    n_raw = _load_n102_raw_kernel()
    d_raw = bytes(kernel_raw)

    def parse_top_segs(raw: bytes) -> dict[str, tuple[int, int, int, int]]:
        segs: dict[str, tuple[int, int, int, int]] = {}
        for cmd, cursor, _size in firmware.commands(raw):
            if cmd == 25:
                name = raw[cursor + 8:cursor + 24].rstrip(b'\0').decode()
                segs[name] = struct.unpack_from('<QQQQ', raw, cursor + 24)
        return segs

    def make_va2fo(segs: dict[str, tuple[int, int, int, int]]):
        def va2fo(va: int) -> int | None:
            for svm, svmsz, sfo, _sfsz in segs.values():
                if svm <= va < svm + svmsz:
                    return sfo + (va - svm)
            return None
        return va2fo

    def parse_all_kext_segs(raw: bytes, segs: dict, items: dict) -> dict[str, dict[str, tuple[int, int, int, int]]]:
        va2fo = make_va2fo(segs)
        out: dict[str, dict[str, tuple[int, int, int, int]]] = {}
        for bid, it in items.items():
            la = it.get('_PrelinkExecutableLoadAddr', 0)
            if not la:
                continue
            fo = va2fo(la)
            if fo is None:
                continue
            kncmds = struct.unpack_from('<I', raw, fo + 16)[0]
            koff = fo + 32
            ks: dict[str, tuple[int, int, int, int]] = {}
            for _ in range(kncmds):
                kcmd, ksz = struct.unpack_from('<II', raw, koff)
                if kcmd == 25:
                    kn = raw[koff + 8:koff + 24].rstrip(b'\0').decode()
                    ks[kn] = struct.unpack_from('<QQQQ', raw, koff + 24)
                koff += ksz
            out[bid] = ks
        return out

    n_segs = parse_top_segs(n_raw)
    d_segs = parse_top_segs(d_raw)
    n_v2f = make_va2fo(n_segs)
    d_v2f = make_va2fo(d_segs)

    n_pl = firmware.osxml(firmware.prelink_section(n_raw))
    d_pl = firmware.osxml(firmware.prelink_section(d_raw))
    n_items = {it['CFBundleIdentifier']: it for it in n_pl['_PrelinkInfoDictionary'] if 'CFBundleIdentifier' in it}
    d_items = {it['CFBundleIdentifier']: it for it in d_pl['_PrelinkInfoDictionary'] if 'CFBundleIdentifier' in it}

    if 'com.apple.driver.AppleCS35L19Amp' in d_items and 'com.apple.driver.AppleCS42L81Audio' in d_items:
        return {'transplanted': True, 'already_applied': True}

    n_ks = parse_all_kext_segs(n_raw, n_segs, n_items)
    d_ks = parse_all_kext_segs(d_raw, d_segs, d_items)

    # 1) 利用 N102 与 D10 间所有 14G60 完全一致的共有 kext 构建精确 VA 映射表
    shared_seg_map: list[tuple[int, int, int]] = []
    xnu_map: dict[int, int] = {}
    for bid, ns in n_ks.items():
        ds = d_ks.get(bid)
        if not ds or '__DATA_CONST' not in ns or '__DATA_CONST' not in ds:
            continue
        if ns['__DATA_CONST'][1] != ds['__DATA_CONST'][1]:
            continue
        if '__TEXT_EXEC' in ns and '__TEXT_EXEC' in ds and ns['__TEXT_EXEC'][1] != ds['__TEXT_EXEC'][1]:
            continue
        for sn in ('__TEXT', '__TEXT_EXEC', '__DATA_CONST', '__DATA'):
            if sn in ns and sn in ds and ns[sn][1] == ds[sn][1] and ns[sn][1] > 0:
                shared_seg_map.append((ns[sn][0], ns[sn][0] + ns[sn][1], ds[sn][0] - ns[sn][0]))
        nvm, nsz, _, _ = ns['__DATA_CONST']
        dvm, _, _, _ = ds['__DATA_CONST']
        nfo, dfo = n_v2f(nvm), d_v2f(dvm)
        firmware.require(nfo is not None and dfo is not None, f'bad __DATA_CONST offset for {bid}')
        for off in range(0, nsz, 8):
            nv = struct.unpack_from('<Q', n_raw, nfo + off)[0]
            dv = struct.unpack_from('<Q', d_raw, dfo + off)[0]
            if (nv >> 40) == 0xffffff and (dv >> 40) == 0xffffff:
                if nv in xnu_map:
                    firmware.require(xnu_map[nv] == dv, f'XNU map conflict for {nv:#x}: {xnu_map[nv]:#x} vs {dv:#x}')
                else:
                    xnu_map[nv] = dv

    def map_external(va: int) -> int | None:
        for lo, hi, delta in shared_seg_map:
            if lo <= va < hi:
                return va + delta
        return xnu_map.get(va)

    n_prelink_base = n_segs['__PRELINK_TEXT'][0]
    d_prelink_base = d_segs['__PRELINK_TEXT'][0]
    n_kaslr_bytes = bytes.fromhex(n_pl['_PrelinkLinkKASLROffsets']['bytes_hex'])
    d_kaslr_bytes = bytes.fromhex(d_pl['_PrelinkLinkKASLROffsets']['bytes_hex'])
    n_kaslr_vals = struct.unpack(f'<{len(n_kaslr_bytes) // 4}I', n_kaslr_bytes)
    d_kaslr_vals = struct.unpack(f'<{len(d_kaslr_bytes) // 4}I', d_kaslr_bytes)
    firmware.require(n_kaslr_vals[0] == len(n_kaslr_vals) - 1, 'bad N102 KASLR offset count')
    firmware.require(d_kaslr_vals[0] == len(d_kaslr_vals) - 1, 'bad D10 KASLR offset count')
    n_kaslr_offs = n_kaslr_vals[1:]

    pairs = (
        ('com.apple.driver.AppleCS35L19Amp', 'com.apple.driver.AppleCS35L26Amp'),
        ('com.apple.driver.AppleCS42L81Audio', 'com.apple.driver.AppleCS42L71Audio'),
    )
    remove_d_ranges: list[tuple[int, int]] = []
    added_kaslr_offs: list[int] = []
    xml_replacements: dict[str, dict] = {}
    stats: dict[str, dict] = {}

    for src_bid, dst_bid in pairs:
        ns = n_ks[src_bid]
        ds = d_ks[dst_bid]
        seg_map: dict[str, tuple[int, int, int, int]] = {}
        for sn in ('__TEXT', '__TEXT_EXEC', '__DATA_CONST', '__DATA'):
            svm, svmsz, _sfo, sfsz = ns[sn]
            dvm, dvmsz, _dfo, dfsz = ds[sn]
            firmware.require(svmsz <= dvmsz and sfsz <= dfsz, f'{src_bid}:{sn} ({svmsz:#x}) exceeds {dst_bid} ({dvmsz:#x})')
            src_fo = n_v2f(svm)
            dst_fo = d_v2f(dvm)
            firmware.require(src_fo is not None and dst_fo is not None, f'unmapped segment {src_bid}:{sn}')
            # 拷贝段数据并将槽位剩余尾部清零
            kernel_raw[dst_fo:dst_fo + sfsz] = n_raw[src_fo:src_fo + sfsz]
            if dfsz > sfsz:
                kernel_raw[dst_fo + sfsz:dst_fo + dfsz] = b'\0' * (dfsz - sfsz)
            seg_map[sn] = (svm, svmsz, dvm, dst_fo)
            if sn in ('__DATA_CONST', '__DATA'):
                remove_d_ranges.append((dvm, dvm + dvmsz))

        def map_va(va: int) -> int | None:
            for svm, svmsz, dvm, _dfo in seg_map.values():
                if svm <= va < svm + svmsz:
                    return dvm + (va - svm)
            return map_external(va)

        # 2) 更新移植 kext 的 Mach-O header 中各段与节的 vmaddr/fileoff
        hdr_fo = seg_map['__TEXT'][3]
        kncmds = struct.unpack_from('<I', kernel_raw, hdr_fo + 16)[0]
        koff = hdr_fo + 32
        for _ in range(kncmds):
            kcmd, ksz = struct.unpack_from('<II', kernel_raw, koff)
            if kcmd == 25:
                kn = kernel_raw[koff + 8:koff + 24].rstrip(b'\0').decode()
                if kn in seg_map:
                    old_vm, _old_vmsz, old_fo, _old_fsz = struct.unpack_from('<QQQQ', kernel_raw, koff + 24)
                    new_vm = seg_map[kn][2]
                    new_fo = seg_map[kn][3]
                    d_vm = new_vm - old_vm
                    d_fo = new_fo - old_fo
                    struct.pack_into('<Q', kernel_raw, koff + 24, new_vm)
                    struct.pack_into('<Q', kernel_raw, koff + 40, new_fo)
                    nsects = struct.unpack_from('<I', kernel_raw, koff + 64)[0]
                    soff = koff + 72
                    for _ in range(nsects):
                        saddr = struct.unpack_from('<Q', kernel_raw, soff + 32)[0]
                        sect_off = struct.unpack_from('<I', kernel_raw, soff + 48)[0]
                        struct.pack_into('<Q', kernel_raw, soff + 32, saddr + d_vm)
                        if sect_off:
                            struct.pack_into('<I', kernel_raw, soff + 48, sect_off + d_fo)
                        soff += 80
                elif kn == '__LINKEDIT' and '__LINKEDIT' in ds:
                    struct.pack_into('<Q', kernel_raw, koff + 24, ds['__LINKEDIT'][0])
                    struct.pack_into('<Q', kernel_raw, koff + 40, ds['__LINKEDIT'][2])
            koff += ksz

        # 3) 按 N102 原生 KASLR 偏移表精确重定位 __DATA_CONST 与 __DATA 中的所有 64 位指针
        reloc_ptrs = 0
        for sn in ('__DATA_CONST', '__DATA'):
            svm, svmsz, dvm, dst_fo = seg_map[sn]
            for ko in n_kaslr_offs:
                ptr_n_va = n_prelink_base + ko
                if svm <= ptr_n_va < svm + svmsz:
                    rel = ptr_n_va - svm
                    old_val = struct.unpack_from('<Q', kernel_raw, dst_fo + rel)[0]
                    new_val = map_va(old_val)
                    firmware.require(new_val is not None, f'unmapped ptr in {src_bid}:{sn}+{rel:#x}: {old_val:#x}')
                    struct.pack_into('<Q', kernel_raw, dst_fo + rel, new_val)
                    added_kaslr_offs.append((dvm + rel) - d_prelink_base)
                    reloc_ptrs += 1

        # 4) 重定位 __TEXT_EXEC 中全部 ADRP + (ADD/LDR/STR) 指令对，并验证无外部 b/bl/ADR/LDR literal
        tx_svm, tx_sz, tx_dvm, tx_dfo = seg_map['__TEXT_EXEC']
        adrp_relocs = 0
        for i in range(0, tx_sz, 4):
            w = struct.unpack_from('<I', kernel_raw, tx_dfo + i)[0]
            if (w & 0x7c000000) == 0x14000000:
                imm = w & 0x3ffffff
                if imm & 0x2000000:
                    imm -= 0x4000000
                dst = (tx_svm + i) + (imm << 2)
                firmware.require(tx_svm <= dst < tx_svm + tx_sz, f'unexpected external branch in {src_bid} at {tx_svm + i:#x} -> {dst:#x}')
                continue
            firmware.require((w & 0x9f000000) != 0x10000000, f'unexpected ADR in {src_bid} at {tx_svm + i:#x}')
            firmware.require((w & 0x3b000000) != 0x18000000, f'unexpected LDR literal in {src_bid} at {tx_svm + i:#x}')
            if (w & 0x9f000000) != 0x90000000:
                continue
            rd = w & 0x1f
            immlo = (w >> 29) & 3
            immhi = (w >> 5) & 0x7ffff
            imm = (immhi << 2) | immlo
            if imm & 0x100000:
                imm -= 0x200000
            old_page = ((tx_svm + i) & ~0xfff) + (imm << 12)
            consumers: list[tuple[int, int, str, int]] = []
            for k in range(1, 24):
                if i + k * 4 >= tx_sz:
                    break
                nw = struct.unpack_from('<I', kernel_raw, tx_dfo + i + k * 4)[0]
                if nw == 0xd65f03c0 or (nw & 0xfe1f0000) == 0xd61f0000 or (nw & 0xfc000000) == 0x14000000:
                    break
                if (nw & 0xfc000000) == 0x94000000 and rd < 19:
                    break
                rn = (nw >> 5) & 0x1f
                nrd = nw & 0x1f
                if rn == rd and (nw & 0xffc00000) == 0x91000000:
                    consumers.append((k, nw, 'add', 0))
                elif rn == rd and (nw & 0x3b000000) == 0x39000000:
                    scale = (nw >> 30) & 3
                    if (nw & 0x04800000) == 0x04800000:
                        scale = 4
                    consumers.append((k, nw, 'ls', scale))
                if nrd == rd and not ((nw & 0x3b400000) == 0x39000000):
                    break
            firmware.require(len(consumers) >= 1, f'no ADRP consumer in {src_bid} at {tx_svm + i:#x} x{rd}')
            new_page = None
            for k, nw, kind, scale in consumers:
                old_off = ((nw >> 10) & 0xfff) << scale
                old_tgt = old_page + old_off
                new_tgt = map_va(old_tgt)
                firmware.require(new_tgt is not None, f'unmapped ADRP target in {src_bid} at {tx_svm + i:#x} -> {old_tgt:#x}')
                tp = new_tgt & ~0xfff
                if new_page is None:
                    new_page = tp
                else:
                    firmware.require(new_page == tp, f'ADRP consumers span pages in {src_bid} at {tx_svm + i:#x}')
                new_imm12 = (new_tgt & 0xfff) >> scale
                firmware.require((new_imm12 << scale) == (new_tgt & 0xfff), f'misaligned ADRP consumer {new_tgt:#x} scale={scale}')
                patched_nw = (nw & ~(0xfff << 10)) | (new_imm12 << 10)
                struct.pack_into('<I', kernel_raw, tx_dfo + i + k * 4, patched_nw)
            page_delta = (new_page - ((tx_dvm + i) & ~0xfff)) >> 12
            firmware.require(-(1 << 20) <= page_delta < (1 << 20), f'ADRP out of range in {src_bid} at {tx_dvm + i:#x}')
            patched_adrp = 0x90000000 | ((page_delta & 3) << 29) | (((page_delta >> 2) & 0x7ffff) << 5) | rd
            struct.pack_into('<I', kernel_raw, tx_dfo + i, patched_adrp)
            adrp_relocs += 1

        # 5) 更新 kmod_info.address (+0x9c -> 新 __TEXT 加载地址) 并准备新的 __PRELINK_INFO 条目
        new_kmod_va = map_va(n_items[src_bid]['_PrelinkKmodInfo'])
        firmware.require(new_kmod_va is not None, f'missing kmod_info for {src_bid}')
        kmod_fo = d_v2f(new_kmod_va)
        firmware.require(kmod_fo is not None, f'unmapped kmod_info {new_kmod_va:#x}')
        cur_kmod_addr = struct.unpack_from('<Q', kernel_raw, kmod_fo + 0x9c)[0]
        firmware.require(cur_kmod_addr == seg_map['__TEXT'][0], f'unexpected kmod_info.address for {src_bid}: {cur_kmod_addr:#x}')
        struct.pack_into('<Q', kernel_raw, kmod_fo + 0x9c, seg_map['__TEXT'][2])

        new_entry = dict(n_items[src_bid])
        new_entry['_PrelinkExecutableLoadAddr'] = seg_map['__TEXT'][2]
        new_entry['_PrelinkExecutableSourceAddr'] = seg_map['__TEXT'][2]
        new_entry['_PrelinkExecutableSize'] = seg_map['__TEXT'][1]
        new_entry['_PrelinkKmodInfo'] = new_kmod_va
        xml_replacements[dst_bid] = new_entry
        stats[src_bid] = {
            'replaced': dst_bid,
            'load_addr': hex(seg_map['__TEXT'][2]),
            'text_exec': hex(seg_map['__TEXT_EXEC'][2]),
            'kmod_info': hex(new_entry['_PrelinkKmodInfo']),
            'reloc_ptrs': reloc_ptrs,
            'adrp_relocs': adrp_relocs,
        }

    # 6) 更新 __PRELINK_INFO XML：替换两个 kext 的 <dict> 并更新 _PrelinkLinkKASLROffsets
    pi_off, pi_len = find_prelink_info_span(bytes(kernel_raw))
    used_xml = bytes(kernel_raw[pi_off:pi_off + pi_len]).rstrip(b'\0')

    arr_marker = b'<key>_PrelinkInfoDictionary</key><array>'
    arr_start = used_xml.find(arr_marker)
    firmware.require(arr_start != -1, 'missing _PrelinkInfoDictionary array')
    pos = arr_start + len(arr_marker)
    repl_spans: list[tuple[int, int, bytes]] = []
    while pos < len(used_xml):
        if used_xml[pos:pos + 8] == b'</array>':
            break
        firmware.require(used_xml[pos:pos + 6] == b'<dict>', 'unexpected XML inside _PrelinkInfoDictionary')
        depth = 0
        s0 = pos
        for m in re.finditer(rb'</?dict\b[^>]*>', used_xml[pos:]):
            if m.group(0).startswith(b'</'):
                depth -= 1
                if depth == 0:
                    pos = s0 + m.end()
                    break
            else:
                depth += 1
        chunk = used_xml[s0:pos]
        m_id = re.search(rb'<key>CFBundleIdentifier</key><string[^>]*>([^<]+)</string>', chunk)
        if m_id:
            bid = m_id.group(1).decode()
            if bid in xml_replacements:
                repl_spans.append((s0, pos, dict_to_compact_xml(xml_replacements[bid]).encode('utf-8')))
    firmware.require(len(repl_spans) == len(pairs), f'expected {len(pairs)} audio kext XML entries, found {len(repl_spans)}')

    new_xml = used_xml
    for s0, s1, repl in sorted(repl_spans, reverse=True):
        new_xml = new_xml[:s0] + repl + new_xml[s1:]

    # 重建 _PrelinkLinkKASLROffsets（移除旧音频槽位与 H9Cam PlatformInfo[1]+0xb8 的已清零指针，追加新移植 kext 偏移）
    remove_d_ranges.append((0xfffffff006fb9708 + 0x1a0 + 0xb8, 0xfffffff006fb9708 + 0x1a0 + 0xc0))
    kept_kaslr = [
        ko for ko in d_kaslr_vals[1:]
        if not any(lo <= d_prelink_base + ko < hi for lo, hi in remove_d_ranges)
    ]
    final_kaslr = kept_kaslr + added_kaslr_offs
    kaslr_blob = struct.pack(f'<{len(final_kaslr) + 1}I', len(final_kaslr), *final_kaslr)
    kaslr_b64 = base64.b64encode(kaslr_blob)
    k_marker = b'<key>_PrelinkLinkKASLROffsets</key><data>'
    k0 = new_xml.find(k_marker)
    firmware.require(k0 != -1, 'missing _PrelinkLinkKASLROffsets in XML')
    k1 = new_xml.find(b'</data>', k0 + len(k_marker))
    firmware.require(k1 != -1, 'unterminated _PrelinkLinkKASLROffsets data')
    new_xml = new_xml[:k0 + len(k_marker)] + kaslr_b64 + new_xml[k1:]
    firmware.require(len(new_xml) < pi_len, f'__PRELINK_INFO overflow ({len(new_xml)} >= {pi_len})')

    # 验证 XML 往返解析
    parsed = firmware.osxml(new_xml)
    pbids = {e.get('CFBundleIdentifier') for e in parsed['_PrelinkInfoDictionary']}
    firmware.require('com.apple.driver.AppleCS35L19Amp' in pbids and 'com.apple.driver.AppleCS42L81Audio' in pbids, 'transplanted audio kexts missing after XML roundtrip')
    kernel_raw[pi_off:pi_off + pi_len] = new_xml + b'\0' * (pi_len - len(new_xml))

    return {
        'transplanted': True,
        'already_applied': False,
        'kaslr_removed': len(d_kaslr_vals) - 1 - len(kept_kaslr),
        'kaslr_added': len(added_kaslr_offs),
        'kexts': stats,
    }


def check_audio_kexts_in_n102() -> list[dict]:
    """Inspect N102 10.3.3 audio KEXTs for cross-SoC porting diagnostics."""
    with zipfile.ZipFile(N102_IPSW) as z, tempfile.TemporaryDirectory() as td:
        im4p = Path(td) / 'n102.im4p'
        raw = Path(td) / 'n102.raw'
        im4p.write_bytes(z.read('kernelcache.release.n102'))
        subprocess.run([str(SSHRD_BIN / 'img4'), '-i', str(im4p), '-o', str(raw)], check=True)
        n102_entries = firmware.osxml(firmware.prelink_section(raw.read_bytes()))['_PrelinkInfoDictionary']
        targets = {'com.apple.driver.AppleCS42L81Audio', 'com.apple.driver.AppleCS35L19Amp'}
        return [e for e in n102_entries if e.get('CFBundleIdentifier') in targets]


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([0x80 | len(b)]) + b


def _der_tlv(tag: int, val: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(val)) + val


def pack_complzss_im4p(
    raw_data: bytes,
    fourcc: bytes = b'krnl',
    desc: bytes = b'KernelCacheBuilder-1162.50.51',
) -> bytes:
    """Compress raw Mach-O kernel with complzss and wrap in a DER IM4P container."""
    comp = lzss.compress(raw_data)
    hdr = b'complzss' + struct.pack(
        '>IIII',
        zlib.adler32(raw_data) & 0xFFFFFFFF,
        len(raw_data),
        len(comp),
        1,
    )
    hdr = hdr.ljust(384, b'\0')
    body = (
        _der_tlv(0x16, b'IM4P')
        + _der_tlv(0x16, fourcc)
        + _der_tlv(0x16, desc)
        + _der_tlv(0x04, hdr + comp)
    )
    return _der_tlv(0x30, body)


def build_kernelcache(out_im4p: Path, with_audio_diag: bool = False, prepatch: bool = False, mode: str = 'turdus') -> dict:
    """Build patched N112 14G60 kernelcache IM4P from D10 10.3.3 kernelcache.

    mode:
      - 'turdus': 用于 turdus_merula / pongoOS 实时 SEP 引导（保留原版代码供 kpf_tethered 运行时补丁）
      - 'ibec':   用于 12.3.1 iBSS + iBEC (bootx) 直连 SEPless 引导（静态 AMFI/mount/SEPless 补丁）
    """
    firmware.require(mode in ('turdus', 'ibec'), f'unsupported kernelcache mode: {mode}')
    firmware.require(D10_IPSW.is_file(), f'missing {D10_IPSW}')
    firmware.require(TOUCH_PLIST.is_file() or N102_KCACHE_RAW.is_file() or N102_IPSW.is_file(), f'missing {TOUCH_PLIST} and {N102_IPSW}')
    required_tools = ['img4']
    if prepatch:
        required_tools.extend(['Kernel64Patcher', 'KPlooshFinder'])
    for tool in required_tools:
        firmware.require((SSHRD_BIN / tool).is_file(), f'missing tool {SSHRD_BIN / tool}')

    out_im4p.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        orig_im4p = tdir / 'kcache.d10.im4p'
        orig_raw = tdir / 'kcache.d10.raw'
        k_touch = tdir / 'kcache.touch.raw'
        k_k64 = tdir / 'kcache.k64.raw'
        k_kpf = tdir / 'kcache.kpf.raw'

        with zipfile.ZipFile(D10_IPSW) as z:
            orig_im4p.write_bytes(z.read('kernelcache.release.iphone9'))

        subprocess.run([str(SSHRD_BIN / 'img4'), '-i', str(orig_im4p), '-o', str(orig_raw)], check=True)

        buf = bytearray(orig_raw.read_bytes())
        inject_touch_personality(buf)
        audio_transplant = transplant_n102_audio_kexts(buf)
        tc_patch = patch_trustcache_reservation(buf)
        apfs_patch = patch_apfs_incompat_features(buf)
        hw_patch = patch_n112_hardware_compat(buf)
        sks_patch = None
        dkey_patch = None
        sepless_patch = None
        if mode == 'ibec':
            sepless_patch = patch_sepless_and_ibec_runtime(buf)
        else:
            sks_patch = patch_sks_endpoint_id(buf)
            dkey_patch = patch_sks_unwrap_dkey_flag(buf)
        k_touch.write_bytes(buf)

        if prepatch:
            # Optional legacy external patchers (avoid -h which collides with AppleSEPKeyStore)
            subprocess.run([
                str(SSHRD_BIN / 'Kernel64Patcher'),
                str(k_touch), str(k_k64),
                '-m', '10', '-e', '10', '-l', '10', '-f', '10',
                '-a', '-t', '-q'
            ], check=True)
            subprocess.run([str(SSHRD_BIN / 'KPlooshFinder'), str(k_k64), str(k_kpf)], check=True)
            final_raw = k_kpf.read_bytes()
        else:
            final_raw = bytes(buf)

        # Pack modified raw kernel into a complzss-compressed krnl IM4P (iBoot requires compressed IM4P)
        im4p_bytes = pack_complzss_im4p(final_raw)
        firmware.require(len(im4p_bytes) < len(final_raw), 'complzss compression did not shrink kernelcache')
        firmware.require(firmware.payload(im4p_bytes, b'krnl') == final_raw, 'firmware.payload roundtrip mismatch')

        tmp_out = tdir / 'kernelcache.release.n112'
        tmp_out.write_bytes(im4p_bytes)
        shutil.copy2(tmp_out, out_im4p)

        # Verify output decompresses cleanly via img4 and contains injected personality
        verify_raw = tdir / 'verify.raw'
        subprocess.run([str(SSHRD_BIN / 'img4'), '-i', str(out_im4p), '-o', str(verify_raw)], check=True)
        verified_raw_bytes = verify_raw.read_bytes()
        firmware.require(verified_raw_bytes == final_raw, 'img4 roundtrip mismatch')
        verified_entries = firmware.osxml(firmware.prelink_section(verified_raw_bytes))['_PrelinkInfoDictionary']
        has_touch = any(e.get('CFBundleIdentifier') == 'com.apple.driver.AppleMultitouchSPIN102' for e in verified_entries)
        firmware.require(has_touch, 'verified kernelcache missing AppleMultitouchSPIN102')

        info = {
            'output': str(out_im4p),
            'mode': mode,
            'bytes': out_im4p.stat().st_size,
            'raw_bytes': len(final_raw),
            'compression': 'complzss',
            'prepatched': prepatch,
            'sha256': firmware.sha(im4p_bytes),
            'prelink_entries': len(verified_entries),
            'touch_personality_injected': has_touch,
            'audio_kexts_transplanted': audio_transplant,
            'trustcache_reserve_patched': tc_patch['patched'],
            'trustcache_reserve_bytes': tc_patch['reserved_bytes'],
            'trustcache_cave_va': tc_patch['cave_va'],
            'apfs_incompat_bypass_patched': apfs_patch['patched'],
            'apfs_incompat_va': apfs_patch['va'],
            'n112_hw_compat': hw_patch,
        }
        if sks_patch is not None:
            info['sks_endpoint_patched'] = sks_patch['patched']
            info['sks_endpoint_id'] = sks_patch['endpoint_id']
            info['sks_endpoint_sites'] = sks_patch['sites']
        if dkey_patch is not None:
            info['sks_dkey_flag_patched'] = dkey_patch['patched']
            info['sks_dkey_flag_va'] = dkey_patch['va']
        if sepless_patch is not None:
            info['sepless_ibec_patched'] = sepless_patch['patched']
            info['sepless_ibec'] = sepless_patch
        if with_audio_diag:
            audio = check_audio_kexts_in_n102()
            info['n102_audio_kexts_found'] = [a.get('CFBundleIdentifier') for a in audio]
        return info


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', type=Path, default=ROOT / '.work/turdus-14G60/kernelcache.release.n112')
    ap.add_argument('--audio-diag', action='store_true')
    ap.add_argument('--mode', choices=('turdus', 'ibec'), default='turdus', help='Kernel patch profile')
    ap.add_argument('--prepatch', action='store_true', help='Apply optional legacy Kernel64Patcher + KPlooshFinder')
    args = ap.parse_args()
    res = build_kernelcache(args.out, with_audio_diag=args.audio_diag, prepatch=args.prepatch, mode=args.mode)
    print('Kernelcache built:', res)


if __name__ == '__main__':
    main()
