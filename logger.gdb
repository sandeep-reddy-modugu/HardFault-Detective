# logger.gdb: writes crash.log from a chip that is stuck in a fault handler
# (HardFault, MemManage, BusFault or UsageFault).
# No firmware changes needed. Pause the debugger after the crash, then type
# this in the GDB console:
#     source C:/path/to/logger.gdb

set pagination off
set $fl_lr = (unsigned int)$lr
set $fl_cfsr = *(unsigned int *)0xE000ED28
set $fl_hfsr = *(unsigned int *)0xE000ED2C

# Which exception is running now? 3 to 6 are the fault handlers.
set $fl_exc = *(unsigned int *)0xE000ED04 & 0x1FF

if ($fl_lr & 0xFFFFFF80) != 0xFFFFFF80 || $fl_exc < 3 || $fl_exc > 6
  printf "\nThe chip is not stopped inside a fault handler, so no log was written.\n"
  printf "Let it crash, press Pause, and try again. If your handler calls other\n"
  printf "functions, set a breakpoint on HardFault_Handler instead of pausing.\n\n"
else
  frame 0
  set $fl_raw = (unsigned int)$sp
  # Go to the caller's view, which undoes anything the handler itself pushed.
  # If the CPU has locked up, the handler never started and pushed nothing.
  if (unsigned int)$pc < 0xE0000000
    up-silently 1
  end
  set $fl_frame = (unsigned int)$sp
  if $fl_lr & 4
    set $fl_frame = (unsigned int)$psp
  end

  # Check that this looks like the 8 registers the CPU saves in a crash. If it
  # does not, search the words just above the handler's stack pointer. Skip this
  # after a jump to a bad address, because PC is then invalid for a good reason.
  set $fl_end = **(unsigned int **)0xE000ED08
  if !($fl_lr & 4) && !($fl_cfsr & 0x00121111)
    set $fl_i = -1
    set $fl_try = $fl_frame
    set $fl_ok = 0
    while !$fl_ok && $fl_i < 16 && $fl_try + 0x20 <= $fl_end
      set $fl_f = (unsigned int *)$fl_try
      if ($fl_f[7] & 0x01F00000) == 0x01000000 && ($fl_f[7] & 0x1FF) < 256 && !($fl_f[6] & 1) && $fl_f[6] >= 0x100 && $fl_f[6] < 0x40000000 && ($fl_f[5] & 1)
        set $fl_ok = 1
        set $fl_frame = $fl_try
      else
        set $fl_i = $fl_i + 1
        set $fl_try = $fl_raw + 4 * $fl_i
      end
    end
  end

  set logging file crash.log
  set logging overwrite on
  set logging on
  printf "=== FAULTLINE CRASH ===\n"
  printf "CFSR = 0x%08X\n", $fl_cfsr
  printf "HFSR = 0x%08X\n", $fl_hfsr
  printf "MMFAR = 0x%08X\n", *(unsigned int *)0xE000ED34
  printf "BFAR = 0x%08X\n", *(unsigned int *)0xE000ED38
  printf "EXC_RETURN = 0x%08X\n", $fl_lr
  printf "HANDLER_STACK 0x%08X, FRAME 0x%08X\n", $fl_raw, $fl_frame
  printf "R4 = 0x%08X\nR5 = 0x%08X\nR6 = 0x%08X\nR7 = 0x%08X\n", $r4, $r5, $r6, $r7
  printf "R8 = 0x%08X\nR9 = 0x%08X\nR10 = 0x%08X\nR11 = 0x%08X\n", $r8, $r9, $r10, $r11

  set $fl_sp = $fl_frame
  # These bits mean the CPU could not save its registers (stack overflow).
  if $fl_cfsr & 0x00101010
    printf "FRAME_UNREADABLE\n"
    printf "SP = 0x%08X\n", $fl_sp
    if $fl_sp < 0x20000000
      set $fl_sp = 0x20000000
    end
  else
    set $fl_f = (unsigned int *)$fl_frame
    printf "R0 = 0x%08X\nR1 = 0x%08X\nR2 = 0x%08X\nR3 = 0x%08X\n", $fl_f[0], $fl_f[1], $fl_f[2], $fl_f[3]
    printf "R12 = 0x%08X\nLR = 0x%08X\nPC = 0x%08X\nXPSR = 0x%08X\n", $fl_f[4], $fl_f[5], $fl_f[6], $fl_f[7]
    if $fl_lr & 0x10
      set $fl_sp = $fl_sp + 0x20
    else
      set $fl_sp = $fl_sp + 0x68
    end
    if $fl_f[7] & 0x200
      set $fl_sp = $fl_sp + 4
    end
    printf "SP = 0x%08X\n", $fl_sp
  end

  # Print the stack, stopping at the top of RAM (first word of the vector table).
  set $fl_n = 0
  while $fl_n < 128 && $fl_sp < $fl_end
    printf "STACK 0x%08X: 0x%08X\n", $fl_sp, *(unsigned int *)$fl_sp
    set $fl_sp = $fl_sp + 4
    set $fl_n = $fl_n + 1
  end
  printf "=== FAULTLINE END ===\n"
  set logging off
  frame 0
  printf "\nSaved crash.log in this folder:\n"
  pwd
end
