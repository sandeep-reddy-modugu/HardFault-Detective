#!/usr/bin/env python3
"""faultline: explain an ARM Cortex-M crash from a crash log and an ELF file.

    python faultline.py crash.log firmware.elf
"""
import argparse
import bisect
import json
import os
import re
import sys

try:
    from elftools.elf.elffile import ELFFile
except ImportError:
    sys.exit("Missing library. Run: pip install -r requirements.txt")
try:
    import capstone
    from capstone import arm
except ImportError:
    capstone = None

# ---------------------------------------------------------------- crash log

NAMES = {f"R{i}": f"R{i}" for i in range(13)}
NAMES.update({n: n for n in ("SP", "LR", "PC", "XPSR", "CFSR", "HFSR", "MMFAR",
                             "BFAR", "EXC_RETURN", "RAM_START", "RAM_END")})
NAMES.update({"R13": "SP", "R14": "LR", "R15": "PC", "PSR": "XPSR"})
REG_RE = re.compile(r"(?<![A-Za-z0-9_])(" + "|".join(sorted(NAMES, key=len, reverse=True)) +
                    r")\s*[:=]?\s*0x([0-9a-f]{1,8})(?![0-9a-f])", re.I)
STACK_RE = re.compile(r"STACK\s+0x([0-9a-f]{8}):((?:\s+0x[0-9a-f]{8})+)", re.I)
HEADER = "=== FAULTLINE CRASH ==="


MI_RE = re.compile(r'^\s*~"((?:[^"\\]|\\.)*)"\s*$', re.M)


def unwrap_mi(text):
    """Undo the format IDEs such as STM32CubeIDE use to talk to GDB.

    There, printed text arrives as ~"..." pieces that can split a line anywhere:
        ~"08000669\\nPC = 0x"
        ~"0800063A\\n"
    """
    pieces = MI_RE.findall(text)
    if not pieces:
        return text
    escapes = {"n": "\n", "t": "\t", "r": "\r"}
    return re.sub(r"\\(.)", lambda m: escapes.get(m[1], m[1]), "".join(pieces))


def parse_log(text):
    """Return (registers, {address: word}, number of crashes). Uses the last crash."""
    parts = unwrap_mi(text).split(HEADER)
    count = max(1, len(parts) - 1)
    text = parts[-1]
    regs, stack = {}, {}
    for line in text.splitlines():
        m = STACK_RE.search(line)
        if m:
            addr = int(m[1], 16)
            for i, word in enumerate(m[2].split()):
                stack[addr + 4 * i] = int(word, 16)
            continue
        for name, value in REG_RE.findall(line):
            regs[NAMES[name.upper()]] = int(value, 16)
    return regs, stack, count


# ---------------------------------------------------------------------- ELF

class Firmware:
    def __init__(self, path):
        with open(path, "rb") as f:
            elf = ELFFile(f)
            if elf["e_machine"] != "EM_ARM":
                raise ValueError(f"{path} is not an ARM ELF file (it is {elf['e_machine']})")
            self.code, self.data = [], []
            for s in elf.iter_sections():
                flags = s["sh_flags"]
                if not flags & 2 or s["sh_type"] == "SHT_NOBITS" or not s["sh_size"]:
                    continue
                item = (s["sh_addr"], s.data())
                self.data.append(item)
                if flags & 4:
                    self.code.append(item)
            self.funcs = []
            symtab = elf.get_section_by_name(".symtab")
            for sym in symtab.iter_symbols() if symtab else ():
                if sym["st_info"]["type"] == "STT_FUNC" and sym["st_shndx"] != "SHN_UNDEF":
                    self.funcs.append((sym["st_value"] & ~1, sym["st_size"], sym.name))
            self.funcs.sort()
            self.lines = self._load_lines(elf)
            self.line_starts = [r[0] for r in self.lines]
        self.initial_sp = self._initial_sp()

    @staticmethod
    def _load_lines(elf):
        rows = []
        if not elf.has_dwarf_info():
            return rows
        dwarf = elf.get_dwarf_info()
        for cu in dwarf.iter_CUs():
            program = dwarf.line_program_for_CU(cu)
            if not program:
                continue
            files, dirs = program["file_entry"], program["include_directory"]
            v5 = program["version"] >= 5
            comp = cu.get_top_DIE().attributes.get("DW_AT_comp_dir")
            comp = comp.value.decode(errors="replace") if comp else ""

            def name(index):
                try:
                    entry = files[index if v5 else index - 1]
                    d = entry.dir_index
                    folder = dirs[d].decode(errors="replace") if v5 else (
                        dirs[d - 1].decode(errors="replace") if d else "")
                    return os.path.normpath(os.path.join(
                        comp, folder, entry.name.decode(errors="replace")))
                except (IndexError, AttributeError):
                    return "?"

            prev = None
            for entry in program.get_entries():
                st = entry.state
                if st is None:
                    continue
                if prev and prev.address < st.address and prev.line:
                    rows.append((prev.address, st.address, name(prev.file), prev.line))
                prev = None if st.end_sequence else st
        # Linkers park the lines of removed functions at address 0. Real code wins.
        return sorted(rows)

    def _initial_sp(self):
        """First word of the vector table, which is also the chip's initial SP."""
        for base in (0x08000000, 0x0, min((a for a, _ in self.data), default=0)):
            sp, reset = self.word(base), self.word(base + 4)
            if sp and reset and sp >> 28 in (1, 2, 3) and self.in_code(reset & ~1):
                return sp
        return None

    def read(self, addr, size):
        for base, blob in self.data:
            if base <= addr and addr + size <= base + len(blob):
                return blob[addr - base:addr - base + size]
        return None

    def word(self, addr):
        raw = self.read(addr, 4)
        return int.from_bytes(raw, "little") if raw else None

    def in_code(self, addr):
        return any(base <= addr < base + len(blob) for base, blob in self.code)

    def function(self, addr):
        i = bisect.bisect_right(self.funcs, (addr, float("inf"), "")) - 1
        if i >= 0:
            start, size, name = self.funcs[i]
            if addr < start + size or (size == 0 and self.in_code(addr)):
                return name
        return None

    def source(self, addr):
        i = bisect.bisect_right(self.line_starts, addr) - 1
        while i >= 0 and addr - self.line_starts[i] < 0x1000:
            start, end, path, line = self.lines[i]
            if start <= addr < end:
                return path, line
            i -= 1
        return None

    def locate(self, addr):
        if not self.in_code(addr):
            return None
        src = self.source(addr)
        return {"address": addr, "function": self.function(addr),
                "file": src[0] if src else None, "line": src[1] if src else None}

    def is_return_address(self, value):
        """True if value points just after a BL or BLX instruction."""
        if not value & 1 or not self.in_code(value - 1):
            return False
        raw = self.read(value - 5, 4)
        if raw is None:
            return False
        a, b = int.from_bytes(raw[:2], "little"), int.from_bytes(raw[2:], "little")
        return (a & 0xF800 == 0xF000 and b & 0xD000 == 0xD000) or b & 0xFF87 == 0x4780


# ----------------------------------------------------------------- analysis

CFSR_BITS = {
    0: ("IACCVIOL", "tried to run code from a protected address"),
    1: ("DACCVIOL", "accessed a protected address"),
    3: ("MUNSTKERR", "protected memory hit while leaving an interrupt"),
    4: ("MSTKERR", "protected memory hit while saving registers to the stack"),
    5: ("MLSPERR", "protected memory hit while saving floating-point registers"),
    8: ("IBUSERR", "could not fetch an instruction"),
    9: ("PRECISERR", "accessed an invalid address"),
    10: ("IMPRECISERR", "a delayed write hit an invalid address"),
    11: ("UNSTKERR", "bad memory hit while leaving an interrupt"),
    12: ("STKERR", "bad memory hit while saving registers to the stack"),
    13: ("LSPERR", "bad memory hit while saving floating-point registers"),
    16: ("UNDEFINSTR", "ran an undefined instruction"),
    17: ("INVSTATE", "jumped to an address that is not valid Thumb code"),
    18: ("INVPC", "invalid return from an interrupt"),
    19: ("NOCP", "used the FPU while it was switched off"),
    20: ("STKOF", "the hardware stack limit was exceeded"),
    24: ("UNALIGNED", "unaligned memory access"),
    25: ("DIVBYZERO", "divided by zero"),
}
PATTERNS = {0xA5A5A5A5: "the fill value FreeRTOS uses for unused stack",
            0xDEADBEEF: "a common 'freed or unused memory' marker",
            0xCCCCCCCC: "a common 'uninitialized memory' marker",
            0xFFFFFFFF: "erased flash or an error value of -1"}


def flags_of(cfsr):
    return [CFSR_BITS[b][0] for b in CFSR_BITS if cfsr >> b & 1]


def describe_address(addr, fw, ram):
    """Return (what the address is, likely cause, what to check)."""
    if addr < 0x1000:
        return ("almost zero", "A NULL pointer was used"
                + (f" (field or element at offset {addr})." if addr else "."),
                "Find where the pointer is set, and check it for NULL before use.")
    if fw.initial_sp is not None and 0 <= addr - fw.initial_sp < 0x100:
        return ("the chip's initial stack pointer value, which is stored at address 0",
                "A NULL pointer was followed twice, as in ptr->a->b with ptr == NULL. Reading "
                "address 0 worked and returned this value, and using that value crashed.",
                "Check the first pointer in the expression for NULL. If it is valid, look for "
                "a write past the end of RAM.")
    for pattern, meaning in PATTERNS.items():
        if abs(addr - pattern) < 0x100:
            return (f"close to 0x{pattern:08X}, {meaning}",
                    "The pointer was never initialized, or its memory was freed or overwritten.",
                    "Check that the pointer is set before use and that its object still exists.")
    if ram and ram[1] <= addr < ram[1] + 0x1000:
        return ("just past the end of RAM", "The code ran past the end of an array or buffer.",
                "Check loop limits and buffer sizes near this line.")
    if ram and ram[0] - 0x1000 <= addr < ram[0]:
        return ("just below the start of RAM", "The stack overflowed, or an index was negative.",
                "Check the stack size and any array index near this line.")
    if 0x40000000 <= addr < 0x60000000:
        return ("in the peripheral area", "The peripheral's clock is off, or no register exists "
                "at this address.", "Check that the clock is enabled and the base address is right.")
    text = addr.to_bytes(4, "little")
    if all(32 <= c < 127 for c in text):
        return (f"also the text {text.decode()!r}", "A string may have been written over a pointer.",
                "Look for a buffer overflow, such as strcpy or sprintf into a small array.")
    return ("not a recognizable address", "The pointer is corrupted or uninitialized.",
            "Check where the pointer was last set. A watchpoint on it helps.")


def instruction_at(fw, pc, regs):
    """Disassemble the crashing instruction and name the pointer register it used."""
    if capstone is None:
        return None
    raw = fw.read(pc, 4) or fw.read(pc, 2)
    if not raw:
        return None
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB | capstone.CS_MODE_MCLASS)
    md.detail = True
    ins = next(md.disasm(raw, pc), None)
    if ins is None:
        return None
    result = {"text": f"{ins.mnemonic} {ins.op_str}".strip(), "base": None}
    for op in ins.operands:
        if op.type == arm.ARM_OP_MEM and op.mem.base:
            name = ins.reg_name(op.mem.base).upper()
            name = {"SB": "R9", "SL": "R10", "FP": "R11", "IP": "R12"}.get(name, name)
            if name in regs:
                result["base"] = (name, regs[name])
    return result


def call_path(fw, regs, stack, limit=12):
    """Guess the callers: LR, then stack words that look like return addresses."""
    found = []

    def add(value):
        where = fw.locate(value - 3)      # -3: inside the call, not after it
        if not where or not where["function"]:
            return
        if found and found[-1]["function"] == where["function"] and found[-1]["line"] == where["line"]:
            found[-1]["repeat"] += 1
        elif len(found) < limit:
            found.append({**where, "repeat": 1})

    words = [stack[a] for a in sorted(stack)]
    lr = regs.get("LR", 0)
    here = fw.function(regs.get("PC", 0) & ~1)
    # If LR points into the crashing function, it is left over from a finished call.
    if fw.is_return_address(lr) and (here is None or fw.function(lr - 3) != here):
        add(lr)
        if lr in words[:8]:               # same call, also saved on the stack
            words.remove(lr)
    for w in words:
        if fw.is_return_address(w):
            add(w)
    return found


def analyze(regs, stack, fw):
    if "PC" not in regs and "CFSR" not in regs:
        raise ValueError("No crash registers found in the log. Expected lines such as "
                         "'PC = 0x08003A1C' and 'CFSR = 0x00008200'.")
    cfsr, hfsr, pc = regs.get("CFSR"), regs.get("HFSR", 0), regs.get("PC")
    flags = flags_of(cfsr or 0)
    ram = (regs["RAM_START"], regs["RAM_END"]) if {"RAM_START", "RAM_END"} <= regs.keys() else None
    notes = []
    where = fw.locate(pc & ~1) if pc is not None else None
    ins = instruction_at(fw, pc & ~1, regs) if where else None
    path = call_path(fw, regs, stack)

    fault_addr = None
    if (cfsr or 0) >> 15 & 1:
        fault_addr = regs.get("BFAR")
    elif (cfsr or 0) >> 7 & 1:
        fault_addr = regs.get("MMFAR")

    sp = regs.get("SP")
    has = lambda *names: any(n in flags for n in names)
    sp_below = bool(ram and sp is not None and sp < ram[0])
    if has("STKOF", "STKERR", "MSTKERR") or sp_below:
        what = "Stack overflow"
        cause = "The stack ran out of space, or the stack pointer was corrupted."
        check = "Increase the stack size, and look for large local arrays or deep recursion."
        top = max(path, key=lambda p: p["repeat"], default=None)
        if top and top["repeat"] >= 3:
            cause = (f"{top['function']}() keeps calling itself: {top['repeat']} nested calls "
                     "are visible in the printed part of the stack.")
            check = f"Check the condition that should stop {top['function']}()."
        if where is None:
            notes.append("The CPU could not save its registers, so the exact line is unknown.")
    elif has("DIVBYZERO"):
        what, cause = "Divide by zero", "The divisor on this line was 0."
        check = "Check the divisor before dividing."
    elif has("NOCP"):
        what, cause = "FPU is switched off", "Floating-point code ran before the FPU was enabled."
        check = "Enable the FPU at startup (SCB->CPACR), usually in SystemInit()."
    elif has("INVSTATE", "IBUSERR", "IACCVIOL") or (has("UNDEFINSTR") and not where):
        what = "Jump to an invalid address"
        if pc is not None and pc & ~1 == 0:
            cause = "A NULL function pointer was called."
            check = "Check that the callback is registered before it is called."
        else:
            cause = "A function pointer or a saved return address was corrupted."
            check = ("Check function pointers near the caller, and look for a local buffer "
                     "that was written past its end.")
        if where is None and path:
            where = path[0]
            notes.append("The location is the last known caller, taken from LR.")
    elif has("UNDEFINSTR"):
        what, cause = "Undefined instruction", ("The code reached an instruction this chip cannot "
            "run. Compilers also insert one on purpose where code has undefined behavior.")
        check = "Check compiler warnings here, and that the build targets the right CPU."
    elif has("UNALIGNED"):
        what, cause = "Unaligned memory access", "A pointer was cast to a type it is not aligned for."
        check = "Use memcpy() to read multi-byte values out of byte buffers."
    elif has("INVPC", "UNSTKERR", "MUNSTKERR"):
        what, cause = "Bad return from an interrupt", "The stack was corrupted during an interrupt."
        check = "Check interrupt handlers for buffer overflows and the stack for enough space."
    elif has("IMPRECISERR"):
        what, cause = "Invalid write, reported late", ("A write to a bad address happened shortly "
            "BEFORE the line shown.")
        check = ("On Cortex-M3/M4, set bit 1 (DISDEFWBUF) of ACTLR at 0xE000E008 while debugging. "
                 "The crash then becomes exact.")
        notes.append("The location is approximate.")
    elif has("PRECISERR", "DACCVIOL"):
        what = "Access to an invalid address"
        if fault_addr is not None:
            desc, cause, check = describe_address(fault_addr, fw, ram)
            what += f": 0x{fault_addr:08X}"
            notes.append(f"0x{fault_addr:08X} is {desc}.")
        else:
            cause, check = "A pointer was invalid.", "Check the pointers used on this line."
    elif hfsr >> 1 & 1:
        what, cause = "Vector table read failed", "The vector table address (VTOR) is wrong."
        check = "Check VTOR, especially if you use a bootloader."
    elif hfsr >> 31 & 1:
        what, cause = "Breakpoint without a debugger", ("The code hit a BKPT instruction, which is "
            "often a failed assert.")
        check = "Look for an assert on this line."
    else:
        what = "Unknown fault"
        cause = ("The log has no fault status (CFSR). Cortex-M0 and M0+ chips do not have it."
                 if cfsr is None else "The fault status registers are empty.")
        check = "Start from the line and registers shown."

    if pc is not None and pc and not fw.in_code(pc & ~1) and not has(
            "INVSTATE", "IBUSERR", "IACCVIOL", "UNDEFINSTR"):
        notes.append("PC is outside this firmware. Is this the exact ELF that was running?")
    if not pc and where is None and "Stack overflow" not in what:
        notes.append("The log has no usable PC (crash address), so the line is unknown. "
                     "The saved registers were probably not read correctly.")
    if not fw.lines:
        notes.append("The ELF has no line information. Build with -g to get file and line.")
    return {"what": what, "cause": cause, "check": check, "where": where, "flags": flags,
            "fault_address": fault_addr, "instruction": ins, "call_path": path, "notes": notes}


# ------------------------------------------------------------------- output

def place(w):
    text = f"{w['function'] or '?'}()"
    if w["file"]:
        text += f"  {w['file']}:{w['line']}"
    return text


def source_lines(where, root):
    if not where or not where["file"]:
        return []
    for path in (os.path.join(root, where["file"]), where["file"]):
        if os.path.isfile(path):
            with open(path, errors="replace") as f:
                lines = f.read().splitlines()
            n = where["line"]
            return [f"  {'>' if i == n else ' '} {i:4} | {lines[i - 1]}"
                    for i in range(max(1, n - 2), min(len(lines), n + 2) + 1)]
    return []


def report(r, root):
    out = ["", f"CRASH: {r['what']}"]
    if r["where"]:
        out += [f"Where: {place(r['where'])}", ""] + source_lines(r["where"], root)
    out += ["", f"Likely cause:  {r['cause']}", f"What to check: {r['check']}"]
    if r["notes"]:
        out += ["", "Notes:"] + [f"  - {n}" for n in r["notes"]]
    if r["call_path"]:
        out += ["", "Possible call path, newest first (guessed from the stack):"]
        out += [f"  {place(p)}" + (f"  (x{p['repeat']})" if p["repeat"] > 1 else "")
                for p in r["call_path"]]
    details = [f"  {f}: {next(d for n, d in CFSR_BITS.values() if n == f)}" for f in r["flags"]]
    if r["instruction"]:
        base = r["instruction"]["base"]
        details.append(f"  Instruction: {r['instruction']['text']}"
                       + (f"   ({base[0]} = 0x{base[1]:08X})" if base else ""))
    if details:
        out += ["", "Details:"] + details
    return "\n".join(out) + "\n"


def main(argv=None):
    p = argparse.ArgumentParser(description="Explain an ARM Cortex-M crash.")
    p.add_argument("log", help="text file with the crash output, or - to paste it")
    p.add_argument("elf", help="the exact ELF file that was running (.elf, .axf or .out)")
    p.add_argument("--src", default=".", help="project folder, used to show source lines")
    p.add_argument("--json", action="store_true", help="print JSON instead of text")
    a = p.parse_args(argv)
    try:
        if a.log == "-":
            text = sys.stdin.read()
        else:
            with open(a.log, "rb") as f:
                raw = f.read()
            # PowerShell's > writes UTF-16
            text = raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8", "replace")
        regs, stack, count = parse_log(text)
        result = analyze(regs, stack, Firmware(a.elf))
    except Exception as e:
        if not isinstance(e, (OSError, ValueError)) and type(e).__name__ != "ELFError":
            raise
        print(f"Error: {e}", file=sys.stderr)
        return 1
    if count > 1:
        result["notes"].insert(0, f"The log has {count} crashes. This is the last one.")
    print(json.dumps(result, indent=2) if a.json else report(result, a.src))
    return 0


if __name__ == "__main__":
    sys.exit(main())
