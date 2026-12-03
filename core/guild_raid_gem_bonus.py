"""Runtime function-entry bridge for Guild Raid mercenary gem bonuses.

Guild Raid creates temporary equipment objects with synthetic negative IDs.
The shared InventoryGemsManager.GetBonusAttributes entry hook resolves the
owned source row and returns its GemAttributes object for every caller/stat.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from functools import lru_cache


@dataclass(frozen=True)
class GuildRaidGemLayout:
    """Single descriptor for every Guild Raid gem-bridge address.

    Relocating the whole feature is a one-line edit of the module-level
    ``GUILD_RAID_GEM_LAYOUT`` instance below; every derived constant, ADRP
    immediate, branch offset and cave base reads from it.
    """

    cave_base: int  # gem-bonus installer cave (code, libfwt .so VA)
    cave_max_size: int
    origin_cave_base: int  # capture/lookup/reset cave (code, libfwt .so VA)
    origin_cave_max_size: int
    side_table_base: int  # RW scratch table (libfwt .so VA)
    side_table_entries: int
    side_table_entry_size: int
    capture_site_rva: int  # client libil2cpp RVA patched for capture
    get_bonus_rva: int  # InventoryGemsManager.GetBonusAttributes RVA
    forward_site: int  # MERCENARY_CLIENT_FORWARD_SITE


GUILD_RAID_GEM_LAYOUT = GuildRaidGemLayout(
    cave_base=0xB35DE4,
    cave_max_size=0x4E4,
    origin_cave_base=0xB3D544,
    origin_cave_max_size=0x3E4,
    side_table_base=0xBE6338,
    side_table_entries=128,
    side_table_entry_size=16,
    capture_site_rva=0x16041C0,
    get_bonus_rva=0x1EF0168,
    forward_site=0xB33710,
)

PATCH_IL2CPP_HELPER = 0xAB575C
IL2CPP_BASE_CACHE = 0xBE3798

GEM_BONUS_CAVE_VADDR = GUILD_RAID_GEM_LAYOUT.cave_base
GEM_BONUS_CAVE_MAX_SIZE = GUILD_RAID_GEM_LAYOUT.cave_max_size
GEM_BONUS_CAVE_PATCH_SIZE = GEM_BONUS_CAVE_MAX_SIZE
GEM_BONUS_CAVE_ORIGINAL_SHA256 = (
    "b874252769faa9cd51faa3122fddaea1ffe613a42522c7c25205ee883225d1ac"
)
ANDROID_LOG_PRINT = 0xB464B0
GEM_BONUS_DEBUG_LOG = False
GEM_BONUS_INSTALL_CONTINUATION = 0xAB3384
MERCENARY_CLIENT_FORWARD_SITE = GUILD_RAID_GEM_LAYOUT.forward_site

GEM_ORIGIN_CAVE_VADDR = GUILD_RAID_GEM_LAYOUT.origin_cave_base
GEM_ORIGIN_CAVE_MAX_SIZE = GUILD_RAID_GEM_LAYOUT.origin_cave_max_size
GEM_ORIGIN_TABLE_VADDR = GUILD_RAID_GEM_LAYOUT.side_table_base
GEM_ORIGIN_TABLE_SIZE = (
    GUILD_RAID_GEM_LAYOUT.side_table_entries
    * GUILD_RAID_GEM_LAYOUT.side_table_entry_size
)
GEM_ORIGIN_TABLE_ENTRIES = GUILD_RAID_GEM_LAYOUT.side_table_entries
GEM_ORIGIN_RESET_SIZE = 0x40
GEM_ORIGIN_LOOKUP_SIZE = 0x80

GET_BONUS_ATTRIBUTES_RVA = GUILD_RAID_GEM_LAYOUT.get_bonus_rva
CAPTURE_SITE_RVA = GUILD_RAID_GEM_LAYOUT.capture_site_rva
GET_BONUS_ATTRIBUTES_ORIGINAL = bytes.fromhex("f50f1df8")
GEMS_MANAGER_GET_INSTANCE_RVA = 0x1EF3778
EQUIPMENT_MANAGER_GET_INSTANCE_RVA = 0x1EF1DFC
GEM_BONUS_CALLER_X23_RETURN_RVAS = (
    0x16E259C,  # HP
    0x16EC194,  # Defense
    0x16EEF0C,  # Dodge
    0x16F1290,  # Hit rate
    0x16F82B4,  # Counter rate
    0x16FA200,  # Counter damage
)
GEM_BONUS_CALLER_X24_RETURN_RVAS = (
    0x16E929C,  # Attack
    0x16F34DC,  # Critical rate
)

GEM_MANAGER_ACTIVE_OFFSET = 0x30
EQUIPMENT_MANAGER_USED_ITEMS_OFFSET = 0x20
LIST_ITEMS_OFFSET = 0x10
LIST_SIZE_OFFSET = 0x18
ARRAY_ITEMS_OFFSET = 0x20
EQUIPMENT_INSTANCE_ID_OFFSET = 0x10
EQUIPMENT_TABLE_OFFSET = 0x28
GEM_ATTRIBUTE_OFFSETS = tuple(range(0x48, 0x6C, 4))


def _encode_branch(source: int, target: int, *, link: bool = False) -> bytes:
    delta = target - source
    if delta & 3 or not -(1 << 27) <= delta < (1 << 27):
        raise ValueError(f"ARM64 branch out of range: {source:#x} -> {target:#x}")
    opcode = 0x94000000 if link else 0x14000000
    return struct.pack("<I", opcode | ((delta >> 2) & 0x03FFFFFF))


MERCENARY_CLIENT_FORWARD_BRANCH = _encode_branch(
    MERCENARY_CLIENT_FORWARD_SITE, GEM_BONUS_CAVE_VADDR
)


def _mov_u32(register: str, value: int) -> str:
    value &= 0xFFFFFFFF
    low = value & 0xFFFF
    high = value >> 16
    result = [f"movz {register}, #{low:#x}"]
    if high:
        result.append(f"movk {register}, #{high:#x}, lsl #16")
    return "\n    ".join(result)


def _load_cached_il2cpp_base(register: str) -> str:
    page = IL2CPP_BASE_CACHE & ~0xFFF
    offset = IL2CPP_BASE_CACHE & 0xFFF
    return f"""
    adrp {register}, {page:#x}
    ldr {register}, [{register}, #{offset:#x}]"""


def _add_rva(destination: str, base: str, rva: int, scratch: str = "w17") -> str:
    if not 0 <= rva < 0x04000000:
        raise ValueError(f"IL2CPP RVA is outside the supported 26-bit range: {rva:#x}")
    top = rva >> 24
    high = (rva >> 12) & 0xFFF
    low = rva & 0xFFF
    if top:
        return "\n    ".join(
            (_mov_u32(scratch, rva), f"add {destination}, {base}, {scratch}, uxtw")
        )
    operations: list[str] = []
    if high:
        operations.append(f"add {destination}, {base}, #{high:#x}, lsl #12")
        base = destination
    if low:
        operations.append(f"add {destination}, {base}, #{low:#x}")
    elif not operations:
        operations.append(f"mov {destination}, {base}")
    return "\n    ".join(operations)


def _load_function(register: str, rva: int) -> str:
    return f"""
    {_load_cached_il2cpp_base("x16")}
    {_add_rva(register, "x16", rva)}"""


def _gem_attributes_nonzero(base: str, zero_label: str) -> str:
    # Each 64-bit load covers two adjacent 32-bit gem fields. The final
    # 32-bit load covers 0x68, so all nine fields from 0x48 through 0x68
    # participate in the test.
    operations = [f"ldr x8, [{base}, #{GEM_ATTRIBUTE_OFFSETS[0]:#x}]"]
    for offset in GEM_ATTRIBUTE_OFFSETS[2::2]:
        operations.extend((f"ldr x9, [{base}, #{offset:#x}]", "orr x8, x8, x9"))
    operations.extend(
        (
            f"ldr w9, [{base}, #{GEM_ATTRIBUTE_OFFSETS[-1]:#x}]",
            "orr x8, x8, x9",
            f"cbz x8, {zero_label}",
        )
    )
    return "\n    ".join(operations)


def _copy_gem_attributes(destination: str, source: str) -> str:
    # Copy the nine values as four 64-bit pairs plus the final 32-bit field.
    operations: list[str] = []
    for offset in GEM_ATTRIBUTE_OFFSETS[:-1:2]:
        operations.extend(
            (
                f"ldr x9, [{source}, #{offset:#x}]",
                f"str x9, [{destination}, #{offset:#x}]",
            )
        )
    operations.extend(
        (
            f"ldr w9, [{source}, #{GEM_ATTRIBUTE_OFFSETS[-1]:#x}]",
            f"str w9, [{destination}, #{GEM_ATTRIBUTE_OFFSETS[-1]:#x}]",
        )
    )
    return "\n    ".join(operations)


def _gem_attributes_equal(left: str, right: str, different_label: str) -> str:
    # Compare all nine 32-bit gem fields as four 64-bit pairs plus the final
    # 32-bit field. Reuse x9/x10 as temporaries.
    operations: list[str] = []
    for offset in (0x48, 0x50, 0x58, 0x60):
        operations.extend(
            (
                f"ldr x9, [{left}, #{offset:#x}]",
                f"ldr x10, [{right}, #{offset:#x}]",
                "cmp x9, x10",
                f"b.ne {different_label}",
            )
        )
    operations.extend(
        (
            f"ldr w9, [{left}, #0x68]",
            f"ldr w10, [{right}, #0x68]",
            "cmp w9, w10",
            f"b.ne {different_label}",
        )
    )
    return "\n    ".join(operations)


@lru_cache(maxsize=1)
def build_guild_raid_gem_bonus_cave(
    *,
    cave_base: int | None = None,
    side_table_base: int | None = None,
    origin_cave_base: int | None = None,
) -> bytes:
    """Build the installer, shared getter wrapper, and original-entry trampoline."""
    from keystone import KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN, Ks

    resolved_cave_base = cave_base if cave_base is not None else GEM_BONUS_CAVE_VADDR
    resolved_origin_base = (
        origin_cave_base if origin_cave_base is not None else GEM_ORIGIN_CAVE_VADDR
    )
    resolved_origin_lookup = resolved_origin_base + GEM_ORIGIN_RESET_SIZE

    original_word = int.from_bytes(GET_BONUS_ATTRIBUTES_ORIGINAL, "little")
    function_continuation_rva = GET_BONUS_ATTRIBUTES_RVA + 4
    context_dispatch: list[str] = [
        _load_cached_il2cpp_base("x16"),
        "cbz x16, lookup_return_stock",
        "ldr x8, [sp, #0x58]             // saved caller return address",
    ]
    for return_rva in GEM_BONUS_CALLER_X24_RETURN_RVAS:
        context_dispatch.extend(
            (
                _add_rva("x17", "x16", return_rva),
                "cmp x8, x17",
                "b.eq clone_context_x24",
            )
        )
    for return_rva in GEM_BONUS_CALLER_X23_RETURN_RVAS:
        context_dispatch.extend(
            (
                _add_rva("x17", "x16", return_rva),
                "cmp x8, x17",
                "b.eq clone_context_x23",
            )
        )
    if GEM_BONUS_DEBUG_LOG:
        unknown_caller_exit = "mov w25, #1\n    b gem_bonus_miss"
    else:
        unknown_caller_exit = "b lookup_return_stock"
    context_dispatch.extend(
        (
            unknown_caller_exit,
            "clone_context_x24:",
            "mov x21, x24",
            "b clone_context_ready",
            "clone_context_x23:",
            "mov x21, x23",
            "clone_context_ready:",
        )
    )
    context_dispatch_source = "\n    ".join(context_dispatch)
    if GEM_BONUS_DEBUG_LOG:
        context_check = f"""cbz x21, gem_bonus_miss_context
    ldr x8, [x21, #{EQUIPMENT_INSTANCE_ID_OFFSET:#x}]
    cmp x8, x20
    b.eq gem_bonus_context_ok
gem_bonus_miss_context:
    mov w25, #2
    b gem_bonus_miss
gem_bonus_context_ok:
    mov x0, x20
    bl #{resolved_origin_lookup:#x}
    str x0, [sp, #0x98]"""
        source_done_check = """cmp w8, #1
    b.eq source_resolved
    mov w25, #3
    cbz w8, gem_bonus_miss
    mov w25, #4
    b gem_bonus_miss
source_resolved:"""
        source_lookup_null = "gem_bonus_miss"
        source_attrs_empty = "gem_bonus_miss_source_attrs"
        no_source_site = "gem_bonus_miss_no_source_site"
    else:
        context_check = f"""cbz x21, lookup_return_stock
    ldr x8, [x21, #{EQUIPMENT_INSTANCE_ID_OFFSET:#x}]
    cmp x8, x20
    b.ne lookup_return_stock
    mov x0, x20
    bl #{resolved_origin_lookup:#x}
    str x0, [sp, #0x98]"""
        source_done_check = """cmp w8, #1
    b.ne lookup_return_stock"""
        source_lookup_null = "lookup_return_stock"
        source_attrs_empty = "lookup_return_stock"
        no_source_site = "lookup_return_stock"
    miss_diagnostic = ""
    debug_strings = ""
    if GEM_BONUS_DEBUG_LOG:
        miss_diagnostic = f"""
gem_bonus_miss_no_source_site:
    mov w25, #3
    b gem_bonus_miss
gem_bonus_miss_source_attrs:
    mov w25, #6
gem_bonus_miss:
    mov w0, #4
    adr x1, gem_bonus_miss_tag
    adr x2, gem_bonus_miss_format
    mov x3, x20
    mov w4, w25
    bl {ANDROID_LOG_PRINT:#x}"""
        debug_strings = """
gem_bonus_miss_tag:
    .asciz "MISS"
gem_bonus_miss_format:
    .asciz "i=%lld r=%d"
"""

    if GEM_BONUS_DEBUG_LOG:
        capture_installer_reset = ""
        capture_installer_patch = ""
    else:
        capture_installer_reset = f"    bl #{resolved_origin_base:#x}"
        _mov_lines = _mov_u32("w1", CAPTURE_SITE_RVA)
        capture_installer_patch = (
            "    mov x0, x19\n"
            + "    " + _mov_lines + "\n"
            + "    adr x2, capture_expected\n"
            + "    adr x3, capture_replacement\n"
            + "    mov w4, #1\n"
            + "    add x5, sp, #0x14\n"
            + f"    bl {PATCH_IL2CPP_HELPER:#x}"
        )
    source = f"""
installer_entry:
    sub sp, sp, #0x60
    stp x29, x30, [sp, #0x50]
    stp x19, x20, [sp, #0x30]
    stp x21, x22, [sp, #0x40]
    stp x23, x24, [sp, #0x20]
    {_load_cached_il2cpp_base("x19")}
    cbz x19, installer_resume
    {capture_installer_reset}
    adr x20, gem_bonus_lookup
    {_add_rva("x21", "x19", GET_BONUS_ATTRIBUTES_RVA)}
    sub x22, x20, x21
    movz x23, #0x800, lsl #16
    cmp x22, x23
    b.ge installer_resume
    neg x23, x23
    cmp x22, x23
    b.lt installer_resume
    tst x22, #3
    b.ne installer_resume
    asr x22, x22, #2
    and w22, w22, #0x03ffffff
    movz w23, #0x1400, lsl #16
    orr w22, w22, w23
    str w22, [sp, #0x10]
    mov x0, x19
    {_mov_u32("w1", GET_BONUS_ATTRIBUTES_RVA)}
    adr x2, expected_get_bonus_entry
    add x3, sp, #0x10
    mov w4, #1
    adr x5, gem_bonus_hook_name
    bl {PATCH_IL2CPP_HELPER:#x}
{capture_installer_patch}
installer_resume:
    ldp x23, x24, [sp, #0x20]
    ldp x21, x22, [sp, #0x40]
    ldp x19, x20, [sp, #0x30]
    ldp x29, x30, [sp, #0x50]
    add sp, sp, #0x60
    b {GEM_BONUS_INSTALL_CONTINUATION:#x}

gem_bonus_lookup:
    sub sp, sp, #0xa0
    stp x19, x20, [sp, #0x00]
    stp x21, x22, [sp, #0x10]
    stp x23, x24, [sp, #0x20]
    stp x25, x26, [sp, #0x30]
    stp x27, x28, [sp, #0x40]
    stp x29, x30, [sp, #0x50]
    mov x19, x0
    mov x20, x1
    str x2, [sp, #0x60]
    mov x0, x19
    mov x1, x20
    bl gem_bonus_trampoline
    mov x22, x0
    str x22, [sp, #0x68]
    cbz x22, lookup_return_stock
    cmp x20, #0
    b.ge lookup_return_stock
    {_gem_attributes_nonzero("x22", "clone_attrs_empty")}
    b lookup_return_stock
clone_attrs_empty:
    {context_dispatch_source}
    {context_check}
    ldr x23, [x21, #{EQUIPMENT_TABLE_OFFSET:#x}]
    cbz x23, {no_source_site}
    ldrb w8, [x19, #{GEM_MANAGER_ACTIVE_OFFSET:#x}]
    cbz w8, {no_source_site}
    mov x0, xzr
    mov x1, xzr
    mov x2, xzr
    {_load_function("x16", EQUIPMENT_MANAGER_GET_INSTANCE_RVA)}
    blr x16
    mov x24, x0
    cbz x24, {no_source_site}
    ldr x25, [x24, #{EQUIPMENT_MANAGER_USED_ITEMS_OFFSET:#x}]
    cbz x25, {no_source_site}
    ldr x26, [x25, #{LIST_ITEMS_OFFSET:#x}]
    cbz x26, {no_source_site}
    ldr w27, [x25, #{LIST_SIZE_OFFSET:#x}]
    cbz w27, {no_source_site}
    str x21, [sp, #0x78]
    str wzr, [sp, #0x80]
    str xzr, [sp, #0x70]
    mov w28, wzr
source_loop:
    cmp w28, w27
    b.hs source_done
    sxtw x8, w28
    add x8, x26, x8, lsl #3
    ldr x21, [x8, #{ARRAY_ITEMS_OFFSET:#x}]
    cbz x21, source_next
    ldr x8, [x21, #{EQUIPMENT_TABLE_OFFSET:#x}]
    cmp x8, x23
    b.ne source_next
    ldr x9, [x21, #{EQUIPMENT_INSTANCE_ID_OFFSET:#x}]
    cmp x9, #0
    b.le source_next
    ldr x10, [sp, #0x98]
    cbz x10, preferred_done
    cmp x9, x10
    b.ne source_next
preferred_done:
    ldr x10, [sp, #0x78]
    ldr w8, [x21, #0x108]
    ldr w11, [x10, #0x108]
    cmp w8, w11
    b.ne source_next
    ldr w8, [x21, #0x10c]
    ldr w11, [x10, #0x10c]
    cmp w8, w11
    b.ne source_next
    ldr w8, [x21, #0x110]
    ldr w11, [x10, #0x110]
    cmp w8, w11
    b.ne source_next
    ldrb w8, [x21, #0x114]
    ldrb w11, [x10, #0x114]
    cmp w8, w11
    b.ne source_next
    ldr w8, [x21, #0x118]
    ldr w11, [x10, #0x118]
    cmp w8, w11
    b.ne source_next
    ldr w10, [sp, #0x80]
    cbz w10, first_source
    str x9, [sp, #0x90]
    mov x0, x19
    mov x1, x9
    ldr x2, [sp, #0x60]
    bl gem_bonus_trampoline
    cbz x0, source_conflicting
    ldr x11, [sp, #0x88]
    cbz x11, source_conflicting
    {_gem_attributes_equal("x11", "x0", "source_conflicting")}
    b source_next
source_conflicting:
    mov w10, #2
    str w10, [sp, #0x80]
    b source_next
first_source:
    mov w10, #1
    str w10, [sp, #0x80]
    str x9, [sp, #0x70]
    mov x0, x19
    mov x1, x9
    ldr x2, [sp, #0x60]
    bl gem_bonus_trampoline
    str x0, [sp, #0x88]
source_next:
    add w28, w28, #1
    b source_loop
source_done:
    ldr w8, [sp, #0x80]
    {source_done_check}
    mov x0, x19
    ldr x1, [sp, #0x70]
    ldr x2, [sp, #0x60]
    bl gem_bonus_trampoline
    mov x23, x0
    cbz x23, {source_lookup_null}
    {_gem_attributes_nonzero("x23", source_attrs_empty)}
    {_copy_gem_attributes("x22", "x23")}
    mov x0, x22
    b lookup_epilogue
{miss_diagnostic}
lookup_return_stock:
    ldr x0, [sp, #0x68]
lookup_epilogue:
    ldp x29, x30, [sp, #0x50]
    ldp x27, x28, [sp, #0x40]
    ldp x25, x26, [sp, #0x30]
    ldp x23, x24, [sp, #0x20]
    ldp x21, x22, [sp, #0x10]
    ldp x19, x20, [sp, #0x00]
    add sp, sp, #0xa0
    ret

gem_bonus_trampoline:
    .word {original_word:#010x}
    {_load_cached_il2cpp_base("x16")}
    {_add_rva("x17", "x16", function_continuation_rva)}
    br x17

.p2align 2
expected_get_bonus_entry:
    .word {original_word:#010x}
capture_expected:
    .word 0xf9000aa8
capture_replacement:
    .word 0x176cb3c7
gem_bonus_hook_name:
    .asciz "guild-raid-gem-bonus-entry"
{debug_strings}"""
    code, count = Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN).asm(
        source,
        addr=resolved_cave_base,
    )
    if not count or code is None:
        raise RuntimeError("Keystone failed to assemble Guild Raid gem bonus cave")
    cave = bytes(code)
    # The stock digest covers the whole reserved dead-code tail, so the
    # checked/written span stays fixed even when the assembled code is shorter.
    if len(cave) < GEM_BONUS_CAVE_PATCH_SIZE:
        cave += bytes(GEM_BONUS_CAVE_PATCH_SIZE - len(cave))
    if len(cave) > GEM_BONUS_CAVE_MAX_SIZE:
        raise ValueError(
            f"Guild Raid gem bonus cave is {len(cave)} bytes, "
            f"limit is {GEM_BONUS_CAVE_MAX_SIZE}"
        )
    return cave

def build_guild_raid_gem_origin_cave(
    *,
    cave_base: int | None = None,
    side_table_base: int | None = None,
) -> bytes:
    """Build the side-table capture/lookup/reset cave."""
    from keystone import KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN, Ks

    resolved_cave_base = cave_base if cave_base is not None else GEM_ORIGIN_CAVE_VADDR
    resolved_side_table_base = (
        side_table_base if side_table_base is not None else GEM_ORIGIN_TABLE_VADDR
    )
    side_table_page = resolved_side_table_base & ~0xFFF
    side_table_offset = resolved_side_table_base & 0xFFF
    table_size = GEM_ORIGIN_TABLE_SIZE

    nop = bytes.fromhex("1f2003d5")

    reset_src = f"""
    adrp x8, {side_table_page:#x}
    add x8, x8, #{side_table_offset:#x}
    add x9, x8, #{table_size:#x}
    mov x10, xzr
reset_loop:
    str x10, [x8], #0x10
    cmp x8, x9
    b.lo reset_loop
    ret
    """
    code, _ = Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN).asm(
        reset_src, addr=resolved_cave_base
    )
    reset_bytes = bytes(code)
    if len(reset_bytes) > GEM_ORIGIN_RESET_SIZE:
        raise ValueError(f"gem origin reset is {len(reset_bytes)} bytes")
    reset_bytes += nop * ((GEM_ORIGIN_RESET_SIZE - len(reset_bytes)) // 4)

    lookup_base = resolved_cave_base + GEM_ORIGIN_RESET_SIZE
    lookup_src = f"""
    and w1, w0, #0x7F
    adrp x2, {side_table_page:#x}
    add x2, x2, #{side_table_offset:#x}
    mov w3, wzr
lookup_probe:
    add x4, x2, w1, uxtw #4
    ldr x5, [x4]
    cbz x5, lookup_miss
    cmp x5, x0
    b.eq lookup_hit
    add w1, w1, #1
    and w1, w1, #0x7F
    add w3, w3, #1
    cmp w3, #128
    b.lo lookup_probe
lookup_miss:
    mov x0, xzr
    ret
lookup_hit:
    ldr x0, [x4, #0x8]
    ret
    """
    code, _ = Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN).asm(
        lookup_src, addr=lookup_base
    )
    lookup_bytes = bytes(code)
    if len(lookup_bytes) > GEM_ORIGIN_LOOKUP_SIZE:
        raise ValueError(f"gem origin lookup is {len(lookup_bytes)} bytes")
    lookup_bytes += nop * ((GEM_ORIGIN_LOOKUP_SIZE - len(lookup_bytes)) // 4)

    capture_base = lookup_base + GEM_ORIGIN_LOOKUP_SIZE
    capture_src = f"""
    sub sp, sp, #0x20
    stp x29, x30, [sp, #0x10]
    ldr x10, [x21, #0x10]
    cmp x10, #0
    b.le capture_store
    movz x11, #1, lsl #32
    cmp x10, x11
    b.ge capture_store
    str x10, [sp]
    and w12, w8, #0x7F
    adrp x13, {side_table_page:#x}
    add x13, x13, #{side_table_offset:#x}
    mov w14, wzr
capture_probe:
    add x15, x13, w12, uxtw #4
    ldr x16, [x15]
    cbz x16, capture_insert
    cmp x16, x8
    b.eq capture_insert
    add w12, w12, #1
    and w12, w12, #0x7F
    add w14, w14, #1
    cmp w14, #128
    b.lo capture_probe
    mov x17, x13
    add x9, x13, #{table_size:#x}
    mov x10, xzr
capture_reset_loop:
    str x10, [x17], #0x10
    cmp x17, x9
    b.lo capture_reset_loop
    and w12, w8, #0x7F
    add x15, x13, w12, uxtw #4
capture_insert:
    ldr x10, [sp]
    str x8, [x15]
    str x10, [x15, #0x8]
capture_store:
    ldp x29, x30, [sp, #0x10]
    add sp, sp, #0x20
    str x8, [x21, #0x10]
    {_load_cached_il2cpp_base("x17")}
    {_add_rva("x17", "x17", 0x16041C4, scratch="w16")}
    br x17
    """
    code, _ = Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN).asm(
        capture_src, addr=capture_base
    )
    capture_bytes = bytes(code)
    capture_size = GEM_ORIGIN_CAVE_MAX_SIZE - GEM_ORIGIN_RESET_SIZE - GEM_ORIGIN_LOOKUP_SIZE
    if len(capture_bytes) > capture_size:
        raise ValueError(f"gem origin capture is {len(capture_bytes)} bytes")
    capture_bytes += nop * ((capture_size - len(capture_bytes)) // 4)

    cave = reset_bytes + lookup_bytes + capture_bytes
    if len(cave) != GEM_ORIGIN_CAVE_MAX_SIZE:
        raise ValueError(f"gem origin cave is {len(cave)} bytes")
    return cave
