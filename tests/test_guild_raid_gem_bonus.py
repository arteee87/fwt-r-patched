"""Tests for the Guild Raid self-mercenary gem getter entry hook."""

from __future__ import annotations

import contextlib
import struct

import pytest

from core.guild_raid_gem_bonus import (
    ANDROID_LOG_PRINT,
    ARRAY_ITEMS_OFFSET,
    CAPTURE_SITE_RVA,
    EQUIPMENT_MANAGER_GET_INSTANCE_RVA,
    EQUIPMENT_MANAGER_USED_ITEMS_OFFSET,
    GEM_BONUS_CALLER_X23_RETURN_RVAS,
    GEM_BONUS_CALLER_X24_RETURN_RVAS,
    GEM_BONUS_CAVE_MAX_SIZE,
    GEM_BONUS_CAVE_VADDR,
    GEM_BONUS_INSTALL_CONTINUATION,
    GEM_ORIGIN_CAVE_VADDR,
    GEM_ORIGIN_TABLE_VADDR,
    GET_BONUS_ATTRIBUTES_ORIGINAL,
    GET_BONUS_ATTRIBUTES_RVA,
    IL2CPP_BASE_CACHE,
    LIST_ITEMS_OFFSET,
    LIST_SIZE_OFFSET,
    PATCH_IL2CPP_HELPER,
    build_guild_raid_gem_bonus_cave,
    build_guild_raid_gem_origin_cave,
)

pytest.importorskip("capstone")
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs  # noqa: E402


def _disassemble(cave: bytes, address: int = GEM_BONUS_CAVE_VADDR):
    return list(Cs(CS_ARCH_ARM64, CS_MODE_ARM).disasm(cave, address))


def _build_cave(*, debug_log: bool = False) -> bytes:
    if not debug_log:
        return build_guild_raid_gem_bonus_cave()
    from core import guild_raid_gem_bonus as module

    previous = module.GEM_BONUS_DEBUG_LOG
    module.GEM_BONUS_DEBUG_LOG = True
    module.build_guild_raid_gem_bonus_cave.cache_clear()
    try:
        return module.build_guild_raid_gem_bonus_cave()
    finally:
        module.GEM_BONUS_DEBUG_LOG = previous
        module.build_guild_raid_gem_bonus_cave.cache_clear()


def _wrapper_entry(cave: bytes) -> int:
    for instruction in _disassemble(cave):
        if instruction.mnemonic == "sub" and instruction.op_str in {
            "sp, sp, #0x90",
            "sp, sp, #0xa0",
        }:
            return int(instruction.address)
    raise AssertionError("function-entry wrapper not found")


def _trampoline_entry(cave: bytes) -> int:
    offset = cave.find(GET_BONUS_ATTRIBUTES_ORIGINAL)
    if offset < 0:
        raise AssertionError("trampoline prologue not present")
    return int(GEM_BONUS_CAVE_VADDR + offset)


def _map(uc, address: int, size: int = 0x1000) -> None:
    page = address & ~0xFFF
    end = (address + size + 0xFFF) & ~0xFFF
    for current in range(page, end, 0x1000):
        with contextlib.suppress(Exception):
            uc.mem_map(current, 0x1000)


def _write_u64(uc, address: int, value: int) -> None:
    uc.mem_write(address, struct.pack("<Q", value & 0xFFFFFFFFFFFFFFFF))


def _write_i32(uc, address: int, value: int) -> None:
    uc.mem_write(address, struct.pack("<i", value))


def test_cave_installs_entry_branch_and_has_trampoline() -> None:
    cave = build_guild_raid_gem_bonus_cave()
    assert len(cave) <= GEM_BONUS_CAVE_MAX_SIZE
    assert GET_BONUS_ATTRIBUTES_ORIGINAL in cave
    instructions = _disassemble(cave)
    helper_calls = [
        ins
        for ins in instructions
        if ins.mnemonic == "bl"
        and int(ins.op_str.removeprefix("#"), 16) == PATCH_IL2CPP_HELPER
    ]
    assert len(helper_calls) == 2
    assert any(ins.mnemonic == "blr" for ins in instructions)
    assert any(ins.mnemonic == "br" and ins.op_str == "x17" for ins in instructions)


def test_installer_targets_getter_entry_with_unlinked_branch() -> None:
    pytest.importorskip("unicorn")
    from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
    from unicorn.arm64_const import (
        UC_ARM64_REG_SP,
        UC_ARM64_REG_W0,
        UC_ARM64_REG_W1,
        UC_ARM64_REG_W4,
        UC_ARM64_REG_X0,
        UC_ARM64_REG_X2,
        UC_ARM64_REG_X3,
        UC_ARM64_REG_X5,
    )

    cave = build_guild_raid_gem_bonus_cave()
    server_base = 0x40000000
    client_base = server_base + 0x01A00000
    stack = 0x80000000
    cave_address = server_base + GEM_BONUS_CAVE_VADDR
    helper = server_base + PATCH_IL2CPP_HELPER
    continuation = server_base + GEM_BONUS_INSTALL_CONTINUATION

    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for address, size in (
        (server_base + (GEM_BONUS_INSTALL_CONTINUATION & ~0xFFF), 0x3000),
        (server_base + (GEM_BONUS_CAVE_VADDR & ~0xFFF), 0x2000),
        (server_base + (GEM_ORIGIN_CAVE_VADDR & ~0xFFF), 0x1000),
        (server_base + (IL2CPP_BASE_CACHE & ~0xFFF), 0x2000),
        (server_base + (GEM_ORIGIN_TABLE_VADDR & ~0xFFF), 0x1000),
        (stack, 0x10000),
    ):
        _map(uc, address, size)
    uc.mem_write(cave_address, cave)
    uc.mem_write(server_base + GEM_ORIGIN_CAVE_VADDR, build_guild_raid_gem_origin_cave())
    _write_u64(uc, server_base + IL2CPP_BASE_CACHE, client_base)
    uc.mem_write(helper, struct.pack("<I", 0xD65F03C0))
    uc.mem_write(continuation, struct.pack("<I", 0xD65F03C0))
    seen: dict[str, int] = {}

    def observe(engine, address: int, _size: int, _user: object) -> None:
        if address == helper:
            assert engine.reg_read(UC_ARM64_REG_X0) == client_base
            rva = engine.reg_read(UC_ARM64_REG_W1)
            if rva == GET_BONUS_ATTRIBUTES_RVA:
                expected_ptr = engine.reg_read(UC_ARM64_REG_X2)
                replacement_ptr = engine.reg_read(UC_ARM64_REG_X3)
                assert engine.reg_read(UC_ARM64_REG_W4) == 1
                assert bytes(engine.mem_read(expected_ptr, 4)) == GET_BONUS_ATTRIBUTES_ORIGINAL
                instruction = struct.unpack("<I", engine.mem_read(replacement_ptr, 4))[0]
                assert instruction & 0xFC000000 == 0x14000000  # B, not BL
                immediate = instruction & 0x03FFFFFF
                if immediate & (1 << 25):
                    immediate -= 1 << 26
                assert client_base + GET_BONUS_ATTRIBUTES_RVA + (immediate << 2) == (
                    server_base + _wrapper_entry(cave)
                )
                tag = engine.reg_read(UC_ARM64_REG_X5)
                assert bytes(engine.mem_read(tag, 32)).split(b"\0", 1)[0] == (
                    b"guild-raid-gem-bonus-entry"
                )
                seen["branch"] = instruction
            elif rva == CAPTURE_SITE_RVA:
                pass
            else:
                raise AssertionError(f"unexpected installer RVA {rva:#x}")
            engine.reg_write(UC_ARM64_REG_W0, 1)
        elif address == continuation:
            engine.emu_stop()

    uc.hook_add(UC_HOOK_CODE, observe)
    uc.reg_write(UC_ARM64_REG_SP, stack + 0x8000)
    uc.emu_start(cave_address, continuation, count=1000)
    assert seen
    assert uc.reg_read(UC_ARM64_REG_SP) == stack + 0x8000


def _run_wrapper(
    *,
    clone_id: int = -9223372036854772613,
    context_clone_id: int | None = None,
    caller_return_rva: int = GEM_BONUS_CALLER_X23_RETURN_RVAS[0],
    source_ids: tuple[int, ...] = (6081,),
    source_attributes: tuple[tuple[int, ...], ...] = (
        (256000, 180, 96000, 120, 5, 10, 15, 20, 25),
    ),
    source_table_matches: tuple[bool, ...] | None = None,
    debug_log: bool = False,
    log_lines: list[tuple[str, str, int, int]] | None = None,
) -> tuple[int, list[int], tuple[int, ...], tuple[int, ...]]:
    from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
    from unicorn.arm64_const import (
        UC_ARM64_REG_LR,
        UC_ARM64_REG_SP,
        UC_ARM64_REG_X0,
        UC_ARM64_REG_X1,
        UC_ARM64_REG_X2,
        UC_ARM64_REG_X3,
        UC_ARM64_REG_X4,
        UC_ARM64_REG_X5,
        UC_ARM64_REG_X23,
        UC_ARM64_REG_X24,
    )

    cave = _build_cave(debug_log=debug_log)
    wrapper = _wrapper_entry(cave)
    assert _trampoline_entry(cave) > wrapper
    server_base = 0x40000000
    client_base = server_base + 0x01A00000
    stack = 0x80000000
    gem_manager = 0x50000100
    equipment_manager = 0x50000200
    equipment_list = 0x50000300
    equipment_array = 0x50000400
    clone = 0x50000500
    source_items = [0x50001000 + i * 0x300 for i in range(len(source_ids))]
    table_ptr = 0x50003000
    empty_attributes = 0x50003300
    source_attrs = [0x50003500 + i * 0x100 for i in range(len(source_ids))]
    entry = client_base + GET_BONUS_ATTRIBUTES_RVA
    equipment_getter = client_base + EQUIPMENT_MANAGER_GET_INSTANCE_RVA
    caller_return = client_base + caller_return_rva

    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for address, size in (
        (server_base + GEM_BONUS_CAVE_VADDR, 0x1000),
        (server_base + GEM_ORIGIN_CAVE_VADDR, 0x1000),
        (server_base + (ANDROID_LOG_PRINT & ~0xFFF), 0x1000),
        (server_base + (IL2CPP_BASE_CACHE & ~0xFFF), 0x2000),
        (server_base + (GEM_ORIGIN_TABLE_VADDR & ~0xFFF), 0x1000),
        (stack, 0x10000),
        (0x50000000, 0x10000),
        (entry & ~0xFFF, 0x2000),
        (caller_return & ~0xFFF, 0x1000),
        (equipment_getter & ~0xFFF, 0x1000),
    ):
        _map(uc, address, size)
    uc.mem_write(server_base + GEM_BONUS_CAVE_VADDR, cave)
    uc.mem_write(server_base + GEM_ORIGIN_CAVE_VADDR, build_guild_raid_gem_origin_cave())
    uc.mem_write(server_base + ANDROID_LOG_PRINT, struct.pack("<I", 0xD65F03C0))
    _write_u64(uc, server_base + IL2CPP_BASE_CACHE, client_base)

    # The entry trampoline replays the displaced prologue and resumes at +4.
    # This synthetic continuation returns controlled attributes for each ID.
    uc.mem_write(
        entry + 4,
        struct.pack("<III", 0xF94003F5, 0x9100C3FF, 0xD65F03C0),
    )  # ldr x21,[sp]; add sp,sp,#0x30; ret
    uc.mem_write(equipment_getter, struct.pack("<I", 0xD65F03C0))
    uc.mem_write(empty_attributes + 0x48, bytes(9 * 4))
    _write_u64(uc, gem_manager + 0x38, 0x50003200)
    uc.mem_write(gem_manager + 0x30, b"\x01")
    _write_u64(uc, equipment_manager + EQUIPMENT_MANAGER_USED_ITEMS_OFFSET, equipment_list)
    _write_u64(uc, equipment_list + LIST_ITEMS_OFFSET, equipment_array)
    _write_i32(uc, equipment_list + LIST_SIZE_OFFSET, len(source_ids))
    _write_u64(
        uc,
        clone + 0x10,
        clone_id if context_clone_id is None else context_clone_id,
    )
    _write_u64(uc, clone + 0x28, table_ptr)
    fixed_fields = ((0x108, 26), (0x10C, 26), (0x110, 0), (0x114, 1), (0x118, -1))
    for offset, value in fixed_fields:
        _write_i32(uc, clone + offset, value)
    if source_table_matches is None:
        source_table_matches = (True,) * len(source_ids)
    for i, (source_id, values) in enumerate(zip(source_ids, source_attributes, strict=True)):
        item = source_items[i]
        _write_u64(uc, equipment_array + ARRAY_ITEMS_OFFSET + i * 8, item)
        _write_u64(uc, item + 0x10, source_id)
        _write_u64(
            uc,
            item + 0x28,
            table_ptr if source_table_matches[i] else table_ptr + 0x100 + i * 8,
        )
        for offset, value in fixed_fields:
            _write_i32(uc, item + offset, value)
        for offset, value in zip(range(0x48, 0x6C, 4), values, strict=True):
            _write_i32(uc, source_attrs[i] + offset, value)

    returned_ids: list[int] = []
    attrs_by_id = {clone_id: empty_attributes, **dict(zip(source_ids, source_attrs, strict=True))}

    def read_c_string(engine, pointer: int) -> str:
        data = bytearray()
        while True:
            byte = bytes(engine.mem_read(pointer + len(data), 1))
            if byte == b"\0":
                return data.decode("utf-8")
            data += byte

    def emulate_calls(engine, address: int, _size: int, _user: object) -> None:
        if address == entry + 4:
            key = engine.reg_read(UC_ARM64_REG_X1)
            if key & (1 << 63):
                key -= 1 << 64
            returned_ids.append(key)
            engine.reg_write(UC_ARM64_REG_X0, attrs_by_id.get(key, empty_attributes))
        elif address == equipment_getter:
            engine.reg_write(UC_ARM64_REG_X0, equipment_manager)
        elif address == server_base + ANDROID_LOG_PRINT and log_lines is not None:
            tag = read_c_string(engine, engine.reg_read(UC_ARM64_REG_X1))
            if tag == "MISS":
                detail = str(engine.reg_read(UC_ARM64_REG_X4) & 0xFFFFFFFF)
            elif tag == "C":
                detail = "entry"
            else:
                detail = read_c_string(engine, engine.reg_read(UC_ARM64_REG_X5))
            log_lines.append(
                (
                    tag,
                    detail,
                    engine.reg_read(UC_ARM64_REG_X3),
                    engine.reg_read(UC_ARM64_REG_X4),
                )
            )
    uc.hook_add(UC_HOOK_CODE, emulate_calls)
    uc.reg_write(UC_ARM64_REG_SP, stack + 0x8000)
    uc.reg_write(UC_ARM64_REG_LR, caller_return)
    uc.reg_write(UC_ARM64_REG_X0, gem_manager)
    uc.reg_write(UC_ARM64_REG_X1, clone_id)
    uc.reg_write(UC_ARM64_REG_X2, 0)
    if caller_return_rva in GEM_BONUS_CALLER_X24_RETURN_RVAS:
        uc.reg_write(UC_ARM64_REG_X23, 0x7572)
        uc.reg_write(UC_ARM64_REG_X24, clone)
    else:
        uc.reg_write(UC_ARM64_REG_X23, clone)
        uc.reg_write(UC_ARM64_REG_X24, 0x7572)
    uc.emu_start(server_base + wrapper, caller_return, count=100_000)
    copied = struct.unpack(
        "<9i", bytes(uc.mem_read(empty_attributes + 0x48, 9 * 4))
    )
    source_after = struct.unpack(
        "<9i", bytes(uc.mem_read(source_attrs[0] + 0x48, 9 * 4))
    )
    return uc.reg_read(UC_ARM64_REG_X0), returned_ids, copied, source_after


def test_function_entry_bridge_copies_all_source_gem_fields() -> None:
    pytest.importorskip("unicorn")
    values = (256000, 180, 96000, 120, 5, 10, 15, 20, 25)
    result, calls, copied, source_after = _run_wrapper(source_attributes=(values,))
    assert result == 0x50003300
    assert calls == [-9223372036854772613, 6081, 6081]
    assert copied == values
    assert source_after == values


@pytest.mark.parametrize("caller_return_rva", GEM_BONUS_CALLER_X24_RETURN_RVAS)
def test_function_entry_bridge_uses_x24_at_x24_callers(
    caller_return_rva: int,
) -> None:
    pytest.importorskip("unicorn")
    values = (256000, 180, 96000, 120, 5, 10, 15, 20, 25)
    result, calls, copied, source_after = _run_wrapper(
        caller_return_rva=caller_return_rva
    )
    assert result == 0x50003300
    assert calls == [-9223372036854772613, 6081, 6081]
    assert copied == values
    assert source_after == values


def test_function_entry_bridge_fails_closed_for_unknown_callsite() -> None:
    pytest.importorskip("unicorn")
    result, calls, copied, source_after = _run_wrapper(caller_return_rva=0x16E3000)
    assert result == 0x50003300
    assert calls == [-9223372036854772613]
    assert copied == (0,) * 9
    assert source_after == (256000, 180, 96000, 120, 5, 10, 15, 20, 25)


def test_function_entry_bridge_preserves_stock_for_positive_ids() -> None:
    pytest.importorskip("unicorn")
    result, calls, copied, source_after = _run_wrapper(clone_id=6081)
    assert result == 0x50003500
    assert calls == [6081]
    assert copied == (0,) * 9
    assert source_after == (256000, 180, 96000, 120, 5, 10, 15, 20, 25)


def test_function_entry_bridge_fails_closed_for_missing_or_ambiguous_match() -> None:
    pytest.importorskip("unicorn")
    result, calls, copied, source_after = _run_wrapper(context_clone_id=1234)
    assert result == 0x50003300
    assert calls == [-9223372036854772613]
    assert copied == (0,) * 9
    assert source_after == (256000, 180, 96000, 120, 5, 10, 15, 20, 25)

    result, calls, copied, source_after = _run_wrapper(source_table_matches=(False,))
    assert result == 0x50003300
    assert calls == [-9223372036854772613]
    assert copied == (0,) * 9
    assert source_after == (256000, 180, 96000, 120, 5, 10, 15, 20, 25)

    result, calls, copied, source_after = _run_wrapper(
        source_ids=(6081, 6082),
        source_attributes=(
            (256000, 180, 96000, 120, 5, 10, 15, 20, 25),
            (128000, 90, 48000, 60, 2, 5, 7, 10, 12),
        ),
    )
    assert result == 0x50003300
    assert calls == [-9223372036854772613, 6081, 6082]
    assert copied == (0,) * 9
    assert source_after == (256000, 180, 96000, 120, 5, 10, 15, 20, 25)


def test_debug_build_contains_miss_markers() -> None:
    cave = _build_cave(debug_log=True)
    assert len(cave) <= GEM_BONUS_CAVE_MAX_SIZE
    for marker in (
        b"MISS\0",
        b"i=%lld r=%d\0",
    ):
        assert marker in cave


def test_function_entry_bridge_accepts_identical_ambiguous_candidates() -> None:
    pytest.importorskip("unicorn")
    values = (256000, 180, 96000, 120, 5, 10, 15, 20, 25)
    result, calls, copied, source_after = _run_wrapper(
        source_ids=(6081, 6082),
        source_attributes=(values, values),
    )
    assert result == 0x50003300
    assert calls == [-9223372036854772613, 6081, 6082, 6081]
    assert copied == values
    assert source_after == values

    zero = (0,) * 9
    lines: list[tuple[str, str, int, int]] = []
    result, calls, copied, source_after = _run_wrapper(
        source_ids=(6081, 6082),
        source_attributes=(zero, zero),
        debug_log=True,
        log_lines=lines,
    )
    assert result == 0x50003300
    assert copied == zero
    assert source_after == zero
    assert any(tag == "MISS" and reason == "6" for tag, reason, _, _ in lines)


def test_debug_build_logs_fail_closed_reasons() -> None:
    pytest.importorskip("unicorn")
    clone_id = -9223372036854772613
    values = (256000, 180, 96000, 120, 5, 10, 15, 20, 25)
    cases = (
        ({"caller_return_rva": 0x16E3000}, "1", [clone_id]),  # caller
        ({"context_clone_id": 1234}, "2", [clone_id]),  # context
        ({"source_table_matches": (False,)}, "3", [clone_id]),  # no-source
        (
            {
                "source_ids": (6081, 6082),
                "source_attributes": (
                    values,
                    (128000, 90, 48000, 60, 2, 5, 7, 10, 12),
                ),
            },
            "4",
            [clone_id, 6081, 6082],
        ),  # ambiguous-conflicting
        ({"source_attributes": ((0,) * 9,)}, "6", [clone_id, 6081, 6081]),  # source-empty
    )
    for kwargs, reason, expected_calls in cases:
        lines: list[tuple[str, str, int, int]] = []
        result, calls, copied, source_after = _run_wrapper(
            debug_log=True, log_lines=lines, **kwargs
        )
        assert result == 0x50003300
        print("LOG_LINES:", lines)
        assert calls == expected_calls
        assert copied == (0,) * 9
        assert source_after == ((0,) * 9 if reason == "6" else values)
        miss_lines = [line for line in lines if line[0] == "MISS"]
        assert len(miss_lines) == 1
        tag, logged_reason, logged_id, logged_lr = miss_lines[0]
        assert (tag, logged_reason) == ("MISS", reason)
        assert logged_id == clone_id & 0xFFFFFFFFFFFFFFFF
