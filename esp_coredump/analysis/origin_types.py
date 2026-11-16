#
# SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
#
# SPDX-License-Identifier: Apache-2.0
#
"""
The names value-origin.v1 gives the steps of a register origin, and the limits its
text mentions. esp-riscv-trace walks the trace. trace.py maps its results to these
names, so the rules do not import it.
"""

# Events the walk keeps before the fault, the fault trap included. trace.py checks it against esp-riscv-trace
WINDOW_EVENTS = 1 << 15
# Steps one walk records. trace.py checks it against esp-riscv-trace
MAX_STEPS = 8

# OriginStep.kind values
SET = 'set'  # a constant, from li, lui or auipc
COPIED = 'copied'  # by mv or a Zcmp move
COMPUTED = 'computed'  # from other registers
LOADED = 'loaded'  # from memory, by a load or a cm.pop form
LINKED = 'linked'  # the return address a call wrote
READ = 'read'  # from a CSR
WRITTEN = 'written'  # by another instruction with no register sources, such as fmv.x.w or sc.w
POINTER = 'pointer'  # sp, gp or tp, which a value was computed from and which is not followed
UNKNOWN = 'unknown'  # no writer found, stop says why
KINDS = frozenset({SET, COPIED, COMPUTED, LOADED, LINKED, READ, WRITTEN, POINTER, UNKNOWN})

# OriginStep.stop values
STOP_TRACE_START = 'trace_start'  # the trace starts before the writer
STOP_WINDOW = 'window'  # the events the walk keeps start before the writer
STOP_LOST = 'trace_lost'  # trace was lost
STOP_UNTRACED = 'untraced'  # untraced code ran, and the register is not one a call keeps
STOP_CONTEXT_SWITCH = 'context_switch'  # a trap handler returned to another place than where the trap was taken
STOP_SCHEDULER = 'scheduler'  # a trap handler ran the scheduler, which can resume another task where the trap was taken
STOP_SYSCALL = 'syscall'  # the handler of an ecall returns its result in a0 and a1
STOP_UNSUPPORTED = 'unsupported'  # an instruction whose written registers are not known
STOP_UNREADABLE = 'unreadable'  # an instruction whose code is in no ELF
STOP_STEPS = 'steps'  # the walk has recorded MAX_STEPS steps
STOPS = frozenset(
    {
        STOP_TRACE_START,
        STOP_WINDOW,
        STOP_LOST,
        STOP_UNTRACED,
        STOP_CONTEXT_SWITCH,
        STOP_SCHEDULER,
        STOP_SYSCALL,
        STOP_UNSUPPORTED,
        STOP_UNREADABLE,
        STOP_STEPS,
    }
)

# OriginStep.crossed values
CROSSED_INTERRUPT = 'interrupt'  # an interrupt handler that returned to where it was taken
CROSSED_EXCEPTION = 'exception'  # an exception handler that returned to where it was taken
CROSSED_SYSCALL = 'syscall'  # an ecall handler that returned after the ecall
CROSSED_UNTRACED_CALL = 'untraced_call'  # a call to untraced code that returned to its call site
CROSSED_TRAP_ENTRY = 'trap_entry'  # the value was used in a trap handler and comes from the code it interrupted
CROSSED_WARNING = 'trace_warning'  # a decoder warning
CROSSED_UNCHECKED = 'unchecked_value'  # a value went through memory, and the stored value is not known to compare
CROSSINGS = frozenset(
    {
        CROSSED_INTERRUPT,
        CROSSED_EXCEPTION,
        CROSSED_SYSCALL,
        CROSSED_UNTRACED_CALL,
        CROSSED_TRAP_ENTRY,
        CROSSED_WARNING,
        CROSSED_UNCHECKED,
    }
)

# OriginStep.relation values
CALLEE = 'callee'  # the writer ran in a function that returned before the value was used
CALLER = 'caller'  # the writer ran before a call to the function that used the value
RELATIONS = frozenset({CALLEE, CALLER})
