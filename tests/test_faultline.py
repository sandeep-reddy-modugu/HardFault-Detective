import json
import pathlib
import sys

import pytest

HERE = pathlib.Path(__file__).parent
sys.path.insert(0, str(HERE.parent))
import faultline

ELF = str(HERE / "GPIO_InfiniteLedToggling.elf")
LOG = (HERE / "crash.log").read_text()


def run(text=LOG):
    regs, stack, _ = faultline.parse_log(text)
    return faultline.analyze(regs, stack, faultline.Firmware(ELF))


def test_sample():
    r = run()
    assert "invalid address" in r["what"] and "NULL pointer" in r["cause"]
    assert r["where"]["function"] == "set_rate" and r["where"]["line"]
    assert [p["function"] for p in r["call_path"]] == ["main", "Reset_Handler"]


@pytest.mark.parametrize("log,what", [
    ("PC = 0x08000100 CFSR = 0x02000000", "Divide by zero"),
    ("SP = 0x1FFFFF98 CFSR = 0x00001000", "Stack overflow"),
    ("PC = 0x00000000 CFSR = 0x00020000", "Jump to an invalid address"),
    ("PC = 0x08000100 CFSR = 0x00000400", "Invalid write, reported late"),
    ("PC = 0x08000100 CFSR = 0x01000000", "Unaligned memory access"),
    ("PC = 0x08000100", "Unknown fault"),
])
def test_fault_types(log, what):
    assert run(log)["what"] == what


def test_null_pointer_offset():
    r = run("CFSR: 0x00000082\nMMFAR: 0x00000004\npc 0x08000100\n")
    assert "NULL pointer" in r["cause"] and "offset 4" in r["cause"]


def test_stm32cubeide_log():
    """Real log from an STM32G431 debugged in STM32CubeIDE."""
    regs, stack, count = faultline.parse_log((HERE / "crash.log").read_text())
    assert count == 1
    assert regs["PC"] == 0x0800063A and regs["LR"] == 0x08000669
    assert regs["SP"] == 0x20007FE8 and stack[0x20007FFC] == 0x0800033B


@pytest.mark.parametrize("size", [7, 18, 1000])
def test_ide_format_gives_same_answer(size):
    pieces = [LOG[i:i + size].replace("\n", "\\n") for i in range(0, len(LOG), size)]
    assert run("\n".join(f'~"{p}"' for p in pieces)) == run()


def test_uses_last_crash():
    other = LOG.replace("CFSR = 0x00008200", "CFSR = 0x02000000")
    regs, _, count = faultline.parse_log(other + LOG)
    assert count == 2 and regs["CFSR"] == 0x8200


def test_warnings():
    r = run("PC = 0x08099999 CFSR = 0x00008200 BFAR = 0x00000000")
    assert any("exact ELF" in n for n in r["notes"])
    assert any("no usable PC" in n for n in run("CFSR = 0x00000400")["notes"])


def test_command_line(tmp_path, capsys):
    bad = tmp_path / "bad.log"
    bad.write_text("hello")
    assert faultline.main([str(bad), ELF]) == 1
    assert faultline.main([str(HERE / "crash.log"), str(bad)]) == 1
    assert faultline.main(["missing.log", ELF]) == 1
    capsys.readouterr()
    assert faultline.main([str(HERE / "crash.log"), ELF, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["fault_address"] == 0x20020000
