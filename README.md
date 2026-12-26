# faultline

Explains ARM Cortex-M crashes. When your firmware ends up in `HardFault_Handler`, faultline
reads the crash data through your debugger and tells you where it crashed, the likely cause
and what to check.

You don't need to change your firmware. The default `HardFault_Handler` that loops forever is fine.

It works in two steps:

1. `logger.gdb` runs in the GDB console and saves the fault registers and part of the stack to `crash.log`.
2. `faultline.py` runs on your PC and combines `crash.log` with your ELF file to explain the crash.

## Example

The `tests` folder has a log and ELF from an STM32G431 that wrote to a bad pointer:

    python faultline.py tests/crash.log tests/GPIO_InfiniteLedToggling.elf

Output, with file paths shortened:

```
CRASH: Invalid write, reported late
Where: crash_test()  Src/main.c:46

Likely cause:  A write to a bad address happened shortly BEFORE the line shown.
What to check: On Cortex-M3/M4, set bit 1 (DISDEFWBUF) of ACTLR at 0xE000E008 while debugging. The crash then becomes exact.

Notes:
  - The location is approximate.

Possible call path, newest first (guessed from the stack):
  main()  Src/main.c:60
  Reset_Handler()  Startup/startup_stm32g431rbtx.s:101

Details:
  IMPRECISERR: a delayed write hit an invalid address
  Instruction: ldr r7, [sp], #4   (SP = 0x20007FF4)
```

The bad write is on line 45, one line before the one reported. If the source files are on your
PC, the output also shows the code around the line.

## Install

You need Python 3.8 or newer.

On Windows, run `setup.bat`. It creates a virtual environment in `.venv`, installs the
requirements and opens a prompt that is ready to use.

On any system, you can also install them yourself:

    pip install -r requirements.txt

## Use

1. Build with debug information (`-g`), start debugging and let the program run until it crashes.
2. Press Pause. The chip should be stopped in a fault handler. Do not reset it.
3. In the GDB console (STM32CubeIDE: *Debugger Console*), load the script. Use forward
   slashes and **no quotes**:

       source C:/path/to/logger.gdb

   This writes `crash.log`, replacing any earlier one, and prints the folder it is in.
4. In a normal terminal, run the following. Here, paths with spaces do need quotes:

       python faultline.py "C:/path/to/crash.log" "C:/path/to/Debug/project.elf"

**The log and the ELF must come from the same build.** Otherwise the reported line will be
wrong, and faultline often cannot tell.

### Options

| Option | Effect |
|---|---|
| `--json` | Prints the result as JSON. |
| `--src FOLDER` | Project folder to find source files in. Only matters if the ELF stores relative paths. |
| `-` in place of the log file | Reads the log from standard input, so you can paste it. |

### Logs from other sources

`faultline.py` also accepts a log you write yourself, for example over a UART. It looks for
register names followed by hex values:

    PC = 0x08003A1C
    LR = 0x08000669
    CFSR = 0x00008200
    BFAR = 0x20020000
    STACK 0x20007FF4: 0x20007FF8 0x00000000

At least `PC` or `CFSR` is required. You can also add `RAM_START` and `RAM_END`, which
`logger.gdb` does not write. They let faultline recognize addresses just outside RAM.

## What it recognizes

- Access to an invalid address. It also recognizes likely NULL pointers, disabled peripheral
  clocks, common memory fill patterns and text written over a pointer.
- Invalid writes that the CPU reports late
- Stack overflow, including a function that keeps calling itself
- Jumps to an invalid address, such as a NULL function pointer
- Divide by zero and unaligned access
- Undefined instructions, and floating-point code running with the FPU off
- Bad return from an interrupt
- Vector table errors, and breakpoints hit without a debugger

The script works in `HardFault_Handler`, `MemManage_Handler`, `BusFault_Handler` and
`UsageFault_Handler`. It does not cover `Error_Handler()`, asserts that only loop, watchdog
resets, `NMI_Handler` or `SecureFault_Handler`.

## Troubleshooting

- **"The chip is not stopped inside a fault handler":** your handler may be calling other
  functions. Before the crash, type `break *HardFault_Handler` in the GDB console, then
  resume. Load `logger.gdb` when it stops there.
- **"Invalid write, reported late":** on Cortex-M3/M4, add this line at the start of `main()`
  while debugging to get the exact location:

      *(volatile uint32_t *)0xE000E008 |= 2;

- **Dividing by zero does not crash:** by default, integer division by zero returns 0. To make
  it crash, add `SCB->CCR |= SCB_CCR_DIV_0_TRP_Msk;`
- **No file or line is shown:** build with `-g`.

## Limits

- `logger.gdb` needs a Cortex-M3 or higher and a connected debugger. Cortex-M0 and M0+ do not
  have the fault status registers it reads.
- The fault type comes from the chip, but the likely cause is a rule-based guess.
- The call path is guessed from the stack, so it may contain old entries or miss some.
- With compiler optimization, the line can be off by a line or two.

## Tests

`pytest` is included in the requirements:

    python -m pytest

Some tests currently fail because they expect values from an earlier version of `tests/crash.log`.

## Files

| File | Purpose |
|---|---|
| `logger.gdb` | GDB script that writes `crash.log` |
| `faultline.py` | Explains the crash |
| `setup.bat` | Windows setup |
| `requirements.txt` | Python packages: pyelftools, capstone, pytest |
| `tests/` | Tests, with a real crash log and its ELF |
