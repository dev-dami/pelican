//! Stack switch for fibers. One exported symbol, `flock_swap(from, to)`:
//! pushes the callee-saved registers on the current stack, stores the stack
//! pointer in `from.*`, loads `to` and pops the registers saved there.
//! `initFrame` lays out a fresh stack so the first swap "returns" into `entry`.
const std = @import("std");
const builtin = @import("builtin");

pub extern fn flock_swap(from: *usize, to: usize) callconv(.c) void;

comptime {
    // Module-level asm is dropped by some backends; a naked export is not.
    @export(&flockSwapImpl, .{ .name = "flock_swap", .linkage = .strong });
}

fn flockSwapImpl() callconv(.naked) void {
    switch (builtin.cpu.arch) {
        .x86_64 => asm volatile (
            \\pushq %%rbp
            \\pushq %%rbx
            \\pushq %%r12
            \\pushq %%r13
            \\pushq %%r14
            \\pushq %%r15
            \\subq $8, %%rsp
            \\stmxcsr (%%rsp)
            \\fnstcw 4(%%rsp)
            \\movq %%rsp, (%%rdi)
            \\movq %%rsi, %%rsp
            \\ldmxcsr (%%rsp)
            \\fldcw 4(%%rsp)
            \\addq $8, %%rsp
            \\popq %%r15
            \\popq %%r14
            \\popq %%r13
            \\popq %%r12
            \\popq %%rbx
            \\popq %%rbp
            \\retq
        ),
        .aarch64 => asm volatile (
            \\sub sp, sp, #176
            \\stp x19, x20, [sp, #0]
            \\stp x21, x22, [sp, #16]
            \\stp x23, x24, [sp, #32]
            \\stp x25, x26, [sp, #48]
            \\stp x27, x28, [sp, #64]
            \\stp x29, x30, [sp, #80]
            \\stp d8, d9, [sp, #96]
            \\stp d10, d11, [sp, #112]
            \\stp d12, d13, [sp, #128]
            \\stp d14, d15, [sp, #144]
            \\mrs x10, fpcr
            \\str x10, [sp, #160]
            \\mov x9, sp
            \\str x9, [x0]
            \\mov sp, x1
            \\ldp x19, x20, [sp, #0]
            \\ldp x21, x22, [sp, #16]
            \\ldp x23, x24, [sp, #32]
            \\ldp x25, x26, [sp, #48]
            \\ldp x27, x28, [sp, #64]
            \\ldp x29, x30, [sp, #80]
            \\ldp d8, d9, [sp, #96]
            \\ldp d10, d11, [sp, #112]
            \\ldp d12, d13, [sp, #128]
            \\ldp d14, d15, [sp, #144]
            \\ldr x10, [sp, #160]
            \\msr fpcr, x10
            \\add sp, sp, #176
            \\ret
        ),
        else => @compileError("flock fibers support x86_64 and aarch64 only"),
    }
}

/// Write the first frame below `top` (16-byte aligned) and return the
/// stack pointer to hand to `flock_swap`. `entry` must never return.
pub fn initFrame(top: usize, entry: *const fn () callconv(.c) noreturn) usize {
    std.debug.assert(top % 16 == 0);
    switch (builtin.cpu.arch) {
        .x86_64 => {
            // sp+0 mxcsr|fcw, +8..+48 r15 r14 r13 r12 rbx rbp, +56 entry, +64 fake ret.
            const sp = top - 72;
            const w: [*]usize = @ptrFromInt(sp);
            w[0] = 0x1F80 | (@as(usize, 0x037F) << 32);
            for (1..7) |i| w[i] = 0;
            w[7] = @intFromPtr(entry);
            w[8] = 0;
            return sp;
        },
        .aarch64 => {
            const sp = top - 176;
            const w: [*]usize = @ptrFromInt(sp);
            for (0..22) |i| w[i] = 0;
            w[11] = @intFromPtr(entry); // x30 (lr) slot at +88
            return sp;
        },
        else => unreachable,
    }
}
