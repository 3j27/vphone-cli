#!/usr/bin/env python3
"""Apply the vPhone ANE bring-up binary patches to AppleH16ANEInterface.

The offsets are file offsets (equal to virtual addresses) in the donor
AppleH16ANEInterface Mach-O from iPhone18,2 iOS 27.2.1 (24B156).  Each patch
is a single 32-bit ARM64 instruction word; every entry records the function
that contains it and why the vPhone guest needs it.  Applying the script is
idempotent: a word already equal to the replacement is left alone, and any
other value aborts before writing.
"""

from __future__ import annotations

import os
import stat
import struct
import sys
import tempfile
from dataclasses import dataclass


@dataclass(frozen=True)
class Patch:
    offset: int
    before: int
    after: int
    symbol: str
    rationale: str


PATCHES = [
    # --- EnableANEClocksAndPower (0x5fbe0) ---------------------------------
    Patch(
        0x60108, 0xf9449680, 0x52800000, "EnableANEClocksAndPower",
        "Load 0 instead of the DART mapper before the kIODARTFunctionSetActive(true) call.",
    ),
    Patch(
        0x6010c, 0xf9400010, 0x14000010, "EnableANEClocksAndPower",
        "Branch over the DART mapper setActive(true) virtual call and report success (w0=0); vPhone has no matching ANE DART provider.",
    ),

    # --- DisableANEClocksAndPower (0x60be4) --------------------------------
    Patch(
        0x60dbc, 0xf9449680, 0x14000016, "DisableANEClocksAndPower",
        "Skip the DART mapper setActive(false) call on the firmware-timeout dirty-shutdown path.",
    ),
    Patch(
        0x60e94, 0xf9449680, 0x52800016, "DisableANEClocksAndPower",
        "Set w22=0 instead of loading the DART mapper before the normal setActive(false) call.",
    ),
    Patch(
        0x60e98, 0xf9400010, 0x14000011, "DisableANEClocksAndPower",
        "Branch over the normal DART mapper setActive(false) virtual call, treating it as returning 0.",
    ),

    # --- ANE_FlushInactiveDARTMappings_gated (0x69f74) ---------------------
    Patch(
        0x69f74, 0xd503245f, 0x52800000, "ANE_FlushInactiveDARTMappings_gated",
        "Replace the function prologue with mov w0,#0 so the DART cache flush returns success.",
    ),
    Patch(
        0x69f78, 0xd503237f, 0xd65f03c0, "ANE_FlushInactiveDARTMappings_gated",
        "Replace the stack-pac prologue with ret to finish the stub started at 0x69f74.",
    ),

    # --- ANE firmware command wait helper (0x82500; calls handleAneFirmwareCommandWaitResult)
    Patch(
        0x8253c, 0x39418028, 0x52800028, "aneFirmwareCommandSend wait helper (0x82500)",
        "Set w8=1 in place of loading the command-complete flag byte [x1,#0x60].",
    ),
    Patch(
        0x82540, 0x36000088, 0x39018028, "aneFirmwareCommandSend wait helper (0x82500)",
        "Store the complete flag [x1,#0x60]=1 and take the immediate-success path instead of waiting for a firmware interrupt.",
    ),

    # --- ANE_Init / H11ANEIn start path (0x907a4) --------------------------
    Patch(
        0x912f0, 0x940059ec, 0x52800000, "ANE_Init (0x907a4)",
        "Force the ANEExclaveProxy availability check (bl 0xa7aa0) to return false; disable the Exclave path in the guest.",
    ),
    Patch(
        0x92ce0, 0xb4000cc0, 0x529cca18, "ANE_Init (0x907a4)",
        "Replace the null check on copyMapperForDeviceWithIndex with a fixed status value (w24=0xe650).",
    ),
    Patch(
        0x92ce4, 0x54000e08, 0x140000d1, "ANE_Init (0x907a4)",
        "Branch directly to the DART page-size setup at 0x93028 instead of the mapper-version switch.",
    ),
    Patch(
        0x93028, 0xf94496c0, 0x52880000, "ANE_Init (0x907a4)",
        "Load the fixed DART page size 0x4000 into x0 instead of dereferencing the absent DART mapper.",
    ),
    Patch(
        0x9302c, 0xf9400010, 0x14000009, "ANE_Init (0x907a4)",
        "Branch over the DART mapper virtual call after setting x0=0x4000.",
    ),
    Patch(
        0x93058, 0xf94496c0, 0x14000016, "ANE_Init (0x907a4)",
        "Skip the second DART mapper virtual call used to query the DART segment layout.",
    ),
    Patch(
        0x930b0, 0xf9403be8, 0x52a80008, "ANE_Init (0x907a4)",
        "Use the fixed 0x40000000 DART span constant instead of the skipped mapper call's result.",
    ),
    Patch(
        0x9315c, 0x395e22c8, 0xaa1f03f7, "ANE_Init (0x907a4)",
        "Set x23=0 instead of loading the platform flag [x22,#0x788].",
    ),
    Patch(
        0x93160, 0x37000828, 0x14000041, "ANE_Init (0x907a4)",
        "Unconditionally branch to 0x93264, skipping the conditional Exclave/platform block.",
    ),
    Patch(
        0x93374, 0x36001648, 0x14000088, "ANE_Init (0x907a4)",
        "Branch to 0x93594, skipping the platform capability block guarded by [x22+0x178]->0x1d5.",
    ),
    Patch(
        0x93674, 0xb4000060, 0x14000003, "ANE_Init (0x907a4)",
        "Always skip the IOSurfaceRoot mapper call (0x1aff04) when x0 is non-null; the guest has no matching IOSurface DART mapping.",
    ),
    Patch(
        0x9487c, 0x37000608, 0x14000030, "ANE_Init (0x907a4)",
        "Unconditionally branch to 0x9493c, skipping the conditional block selected by bit 0 of [x22,#0x788].",
    ),

    # --- setPowerStateGatedPriv (0x9953c) ----------------------------------
    Patch(
        0x99630, 0x3965e268, 0x52800028, "setPowerStateGatedPriv",
        "Treat [x19,#0x978] (ANE clock/power-on state) as true so power-state transitions proceed without a PMGR clock-gate provider.",
    ),

    # --- ANE_HWDevicePowerOn_gated (0x9cd78) -------------------------------
    Patch(
        0x9cd9c, 0x3965e008, 0x52800028, "ANE_HWDevicePowerOn_gated",
        "Treat [x19,#0x978] as true so HWDevice power-on runs the firmware wake path instead of reporting firmware not loaded.",
    ),

    # --- ANEExclaveInit (0xa7da4) and exclave mapper thunk (0xe8930) ------
    Patch(
        0xa7da8, 0xd503237f, 0x52800000, "ANEExclaveInit",
        "Replace pacibsp with mov w0,#0 so ANEExclaveInit returns success immediately.",
    ),
    Patch(
        0xa7dac, 0xd10283ff, 0xd65f03c0, "ANEExclaveInit",
        "Replace the stack allocation with ret to complete the ANEExclaveInit early-return stub.",
    ),
    Patch(
        0xa7db0, 0xa90757f6, 0xb40000a0, "ANEExclaveInit prologue reused as null-safe thunk",
        "Carve a guarded thunk from the old prologue: cbz x0,+0x14 returns when the Exclave object is null.",
    ),
    Patch(
        0xa7db4, 0xa9084ff4, 0xf941bc00, "ANEExclaveInit prologue reused as null-safe thunk",
        "Load the mapper/object field [x0,#0x378] for the non-null path of the guarded thunk.",
    ),
    Patch(
        0xa7db8, 0xa9097bfd, 0x14022892, "ANEExclaveInit prologue reused as null-safe thunk",
        "Tail-branch to 0x132000 after the null-safe field load.",
    ),
    Patch(
        0xa7dc4, 0xaa0003f3, 0xd65f03c0, "ANEExclaveInit prologue reused as null-safe thunk",
        "Return from the null path of the guarded thunk instead of executing the original mov x19,x0.",
    ),
    Patch(
        0xe8934, 0xf941bc00, 0x17fefd1f, "exclave mapper thunk (0xe8930)",
        "Retarget the unguarded ldr x0,[x0,#0x378] thunk to the null-safe stub at 0xa7db0 so a missing Exclave proxy does not dereference null.",
    ),

    # --- ANEHWDevice::validate (0xc43c4, ANERegisterControl.cpp) -----------
    Patch(
        0xc43c4, 0xd503245f, 0x52800000, "ANEHWDevice::validate",
        "Replace the function prologue with mov w0,#0 so HAL register validation returns success against the stub register file.",
    ),
    Patch(
        0xc43c8, 0xd503237f, 0xd65f03c0, "ANEHWDevice::validate",
        "Replace the stack-pac prologue with ret to finish the validation stub.",
    ),

    # --- programLoadFromMachoFile (0x15a774) -------------------------------
    Patch(
        0x15a8cc, 0xb9400348, 0x52800008, "programLoadFromMachoFile",
        "Force w8=1 for the first 4-entry status/string table lookup instead of reading global 0x1b94f0 (0xffffffff in the guest).",
    ),
    Patch(
        0x15ae34, 0xb9400348, 0x52800008, "programLoadFromMachoFile",
        "Force w8=1 for the post-preProcess table lookup instead of the out-of-range global selector.",
    ),
    Patch(
        0x15ae68, 0xb9400348, 0x52800008, "programLoadFromMachoFile",
        "Force w8=1 for the program-create failure table lookup.",
    ),
    Patch(
        0x15aef0, 0xb9400348, 0x52800008, "programLoadFromMachoFile",
        "Force w8=1 for the program-load result table lookup.",
    ),
    Patch(
        0x15afc8, 0xb9400349, 0x52800009, "programLoadFromMachoFile",
        "Force w9=1 for the buffer-count warning table lookup (same out-of-range selector, register w9).",
    ),
    Patch(
        0x15b070, 0xb9400348, 0x52800008, "programLoadFromMachoFile",
        "Force w8=1 for the procedure-count table lookup.",
    ),
    Patch(
        0x15b0e0, 0xb9400348, 0x52800008, "programLoadFromMachoFile",
        "Force w8=1 for the input-count table lookup.",
    ),
    Patch(
        0x15b14c, 0xb9400348, 0x52800008, "programLoadFromMachoFile",
        "Force w8=1 for the output-count table lookup.",
    ),
    Patch(
        0x15b1b0, 0xb9400348, 0x52800008, "programLoadFromMachoFile",
        "Force w8=1 for the intermediate-buffer table lookup.",
    ),
    Patch(
        0x15b1ec, 0xb9400348, 0x52800008, "programLoadFromMachoFile",
        "Force w8=1 for the final program-load-status table lookup.",
    ),

    # --- program preProcess / operation-graph traversal (0x15ba6c) ---------
    # The function establishes x29 = sp + 0x240, so x29-0x80 == sp+0x1c0,
    # x29-0x70 == sp+0x1d0, x29-0x64 == sp+0x1dc, x29-0x68 == sp+0x1d8 and
    # x29-0x60 == sp+0x1e0.  The patches keep these locals addressed off SP and
    # move the saved node pointer out of the low scratch area to sp+0x1e8.
    Patch(
        0x15bb5c, 0xf81803a8, 0xf900e3e8, "program preProcess (0x15ba6c)",
        "Store the graph iterator pointer at sp+0x1c0 instead of the equivalent x29-0x80 slot.",
    ),
    Patch(
        0x15bb60, 0xd10203aa, 0x910703ea, "program preProcess (0x15ba6c)",
        "Form the iterator pointer as sp+0x1c0 instead of x29-0x80 (same address).",
    ),
    Patch(
        0x15bba0, 0xa9386bb3, 0xa91c6bf3, "program preProcess (0x15ba6c)",
        "Store x19/x26 at sp+0x1c0 instead of x29-0x80 (same address).",
    ),
    Patch(
        0x15bba8, 0xf81903aa, 0xf900ebea, "program preProcess (0x15ba6c)",
        "Store x10 at sp+0x1d0 instead of x29-0x70 (same address).",
    ),
    Patch(
        0x15bc3c, 0xd10203a0, 0x910703e0, "program preProcess (0x15ba6c)",
        "Pass sp+0x1c0 as the iterator argument instead of x29-0x80 (same address).",
    ),
    Patch(
        0x15beac, 0xf90073f3, 0xf900f7f3, "program preProcess (0x15ba6c)",
        "Save the node pointer at sp+0x1e8 instead of sp+0xe0, away from the low scratch/graph state.",
    ),
    Patch(
        0x15c218, 0xb819c3bf, 0xb901dfff, "program preProcess (0x15ba6c)",
        "Clear the local status word at sp+0x1dc instead of x29-0x64 (same address).",
    ),
    Patch(
        0x15c228, 0xd10193a1, 0x910773e1, "program preProcess (0x15ba6c)",
        "Pass sp+0x1dc as the status pointer instead of x29-0x64 (same address).",
    ),
    Patch(
        0x15c2d4, 0xf94073e2, 0xf940f7e2, "program preProcess (0x15ba6c)",
        "Reload the saved node pointer from its new slot sp+0x1e8.",
    ),
    Patch(
        0x15c500, 0xb859c3a8, 0xb941dfe8, "program preProcess (0x15ba6c)",
        "Read the local status word from sp+0x1dc instead of x29-0x64 (same address).",
    ),
    Patch(
        0x15c514, 0xb81983a8, 0xb901dbe8, "program preProcess (0x15ba6c)",
        "Store the next status word at sp+0x1d8 instead of x29-0x68 (same address).",
    ),
    Patch(
        0x15c518, 0xd101a3a1, 0x910763e1, "program preProcess (0x15ba6c)",
        "Pass sp+0x1d8 as the status pointer instead of x29-0x68 (same address).",
    ),
    Patch(
        0x15c5c0, 0xf94073e2, 0xf940f7e2, "program preProcess (0x15ba6c)",
        "Reload the saved node pointer from sp+0x1e8.",
    ),
    Patch(
        0x15c5d0, 0xb85983a8, 0xb941dbe8, "program preProcess (0x15ba6c)",
        "Read the local status word from sp+0x1d8 instead of x29-0x68 (same address).",
    ),
    Patch(
        0x15c5f0, 0xf94073e2, 0xf940f7e2, "program preProcess (0x15ba6c)",
        "Reload the saved node pointer from sp+0x1e8 for the next graph callback.",
    ),
    Patch(
        0x15c604, 0x3c9803a0, 0x3d8073e0, "program preProcess (0x15ba6c)",
        "Store the 16-byte operation value at sp+0x1c0 instead of x29-0x80 (same address).",
    ),
    Patch(
        0x15c60c, 0xf81903a8, 0xf900ebe8, "program preProcess (0x15ba6c)",
        "Store the operation field at sp+0x1d0 instead of x29-0x70 (same address).",
    ),
    Patch(
        0x15c8f8, 0xf94073e8, 0xf940f7e8, "program preProcess (0x15ba6c)",
        "Load the saved node pointer from sp+0x1e8.",
    ),
    Patch(
        0x15c98c, 0xf94073ec, 0xf940f7ec, "program preProcess (0x15ba6c)",
        "Load the saved node pointer from sp+0x1e8 in the operation walk.",
    ),
    Patch(
        0x15cf68, 0x3cd803a0, 0x3dc073e0, "program preProcess (0x15ba6c)",
        "Load the 16-byte operation value from sp+0x1c0 instead of x29-0x80 (same address).",
    ),
    Patch(
        0x15cf70, 0xf85903aa, 0xf940ebea, "program preProcess (0x15ba6c)",
        "Load the operation field from sp+0x1d0 instead of x29-0x70 (same address).",
    ),
    Patch(
        0x15d184, 0xd10183a4, 0x910783e4, "program preProcess (0x15ba6c)",
        "Pass sp+0x1e0 as the output argument instead of x29-0x60 (same address).",
    ),
    Patch(
        0x15d310, 0xf94073f3, 0xf940f7f3, "program preProcess (0x15ba6c)",
        "Load the saved node pointer from sp+0x1e8.",
    ),
    Patch(
        0x15d324, 0x910443fa, 0xf940f7f3, "program preProcess (0x15ba6c)",
        "Reload x19 from sp+0x1e8 in place of the dead x26=sp+0x110 setup.",
    ),
    Patch(
        0x15d338, 0xaa1303e2, 0xf940f7e2, "program preProcess (0x15ba6c)",
        "Reload the node pointer argument from sp+0x1e8 instead of copying x19.",
    ),
    Patch(
        0x15d448, 0xf94073f3, 0xf940f7f3, "program preProcess (0x15ba6c)",
        "Load the saved node pointer from sp+0x1e8.",
    ),
    Patch(
        0x15d4dc, 0xf94073e8, 0xf940f7e8, "program preProcess (0x15ba6c)",
        "Load the saved node pointer from sp+0x1e8.",
    ),
    Patch(
        0x15d4e4, 0xf81803bf, 0xf900e3ff, "program preProcess (0x15ba6c)",
        "Clear the local operation value at sp+0x1c0 instead of x29-0x80 (same address).",
    ),
    Patch(
        0x15d50c, 0xd10203a4, 0x910703e4, "program preProcess (0x15ba6c)",
        "Pass sp+0x1c0 as the operation argument instead of x29-0x80 (same address).",
    ),
    Patch(
        0x15d51c, 0xf94073f3, 0xf940f7f3, "program preProcess (0x15ba6c)",
        "Load the saved node pointer from sp+0x1e8.",
    ),
    Patch(
        0x15d840, 0xf85803a8, 0xf940e3e8, "program preProcess (0x15ba6c)",
        "Load the local operation value from sp+0x1c0 instead of x29-0x80 (same address).",
    ),

    # --- firmware command channel exhaustion (enqueueFirmwareCommand) -----
    # The firmware stub completes commands synchronously through the patched
    # wait helper, so the ANECommandChannel message enqueued here is never
    # delivered by a firmware ack.  After eight commands its submission limit
    # fills and it stops processing.  Return success without enqueueing.
    Patch(
        0x64a58, 0xd503237f, 0x52800000, "enqueueFirmwareCommand (0x64a54)",
        "Return w0=0 from the command enqueue entry instead of building an ANECommandChannel message.",
    ),
    Patch(
        0x64a5c, 0xd10203ff, 0xd65f03c0, "enqueueFirmwareCommand (0x64a54)",
        "Return immediately after setting success.",
    ),

    # --- program creation cap (ANE_DoProgramCreate 0xd0720) ----------------
    # A failed program load can leave its ANEProgramResource counted until the
    # process exits.  Bypass the totalPrograms cap check so repeated load
    # attempts cannot fail with ANE program-resource exhaustion.
    Patch(
        0xd0b38, 0x540001e2, 0xd503201f, "ANE_DoProgramCreate (0xd0720)",
        "Replace the b.hs max-program cap branch with nop so program creation does not stop at the controller limit.",
    ),

    # --- release successful malformed carrier resources (ANE_CompleteProgramCreate) --
    # The post-store carrier path returns success from programLoadFromMachoFile,
    # but user-space aned then fails to allocate its program_create output struct
    # and returns code=6 without unloading.  The resource would remain in the
    # controller map forever.  Return success from ANE_CompleteProgramCreate
    # without creating the process object so ANE_DoProgramCreate releases the
    # outer resource and ~ANEProgramResource removes the map entry.
    Patch(
        0xd0f48, 0x34000620, 0x17ff5ba0, "ANE_CompleteProgramCreate (0xd0ed8)",
        "Branch to the release cave instead of directly entering the process-create success path.",
    ),
    Patch(
        0xa7dc8, 0xf9441c00, 0x34000080, "ANEExclaveInit dead-body release cave",
        "Cave: if programLoadFromMachoFile failed (w0!=0) preserve the original error path.",
    ),
    Patch(
        0xa7dcc, 0xf940be68, 0x1400a460, "ANEExclaveInit dead-body release cave",
        "Cave: branch to the original ANE_CompleteProgramCreate failure handler with w0 intact.",
    ),
    Patch(
        0xa7dd0, 0x3946b108, 0xd503201f, "ANEExclaveInit dead-body release cave",
        "Cave: nop padding.",
    ),
    Patch(
        0xa7dd4, 0x52800029, 0xd503201f, "ANEExclaveInit dead-body release cave",
        "Cave: nop padding.",
    ),
    Patch(
        0xa7dd8, 0x0a280121, 0x52800015, "ANEExclaveInit dead-body release cave",
        "Cave: set w21=0 so ANE_CompleteProgramCreate returns success without creating a process object.",
    ),
    Patch(
        0xa7ddc, 0x97ff1ddd, 0x1400a543, "ANEExclaveInit dead-body release cave",
        "Cave: branch to ANE_CompleteProgramCreate cleanup so the caller releases the resource.",
    ),
]


def apply_patches(data: bytearray) -> None:
    for patch in PATCHES:
        cur = struct.unpack_from("<I", data, patch.offset)[0]
        if cur == patch.after:
            continue
        if cur != patch.before:
            raise ValueError(
                f"unexpected word at 0x{patch.offset:x} ({patch.symbol}): "
                f"got 0x{cur:08x}, expected 0x{patch.before:08x} or 0x{patch.after:08x}"
            )
        struct.pack_into("<I", data, patch.offset, patch.after)


def atomic_write(path: str, data: bytes) -> None:
    directory = os.path.dirname(os.path.abspath(path)) or "."
    mode = stat.S_IMODE(os.stat(path).st_mode)
    fd, temporary = tempfile.mkstemp(prefix=f".{os.path.basename(path)}.", dir=directory)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <path-to-AppleH16ANEInterface>", file=sys.stderr)
        return 2
    path = sys.argv[1]
    with open(path, "rb") as handle:
        data = bytearray(handle.read())
    try:
        apply_patches(data)
    except (ValueError, struct.error) as error:
        print(error, file=sys.stderr)
        return 1
    atomic_write(path, bytes(data))
    print(f"applied {len(PATCHES)} ANE kext patches to {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
