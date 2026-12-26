/*
 * Permanent Gate trampolines (AArch64 ABI).
 *
 * The blobs are position-independent relative to their own literal pool:
 * each template loads x19 = RW state page and x20 = RO metadata page from two
 * embedded 8-byte literals patched by permanent_gate.c before the page becomes
 * RX.  Copying the whole template preserves the PC-relative literal offsets.
 *
 * ABI:
 *   show:    int (*)(struct seq_file *, struct vfsmount *)  x0..x1 -> x0
 *   open:    int (*)(struct inode *, struct file *)         x0..x1 -> x0
 *   syscall: long (*)(const struct pt_regs *)               x0 -> x0
 * All templates preserve x19-x22, x29, x30 and keep SP 16-byte aligned.
 * Entry has a BTI c landing pad (encoded as a HINT-compatible .inst).
 * CFI/KCFI/BTI/PAC compatibility must be verified for each target KMI.
 */
    .text

.macro GATE_PROLOGUE
    .inst 0xd503245f              /* bti c (hint-compatible on older CPUs) */
    stp x29, x30, [sp, #-64]!
    stp x19, x20, [sp, #16]
    stp x21, x22, [sp, #32]
.endm

.macro GATE_EPILOGUE
    ldp x21, x22, [sp, #32]
    ldp x19, x20, [sp, #16]
    ldp x29, x30, [sp], #64
    ret
.endm

/* ---------------------------------------------------------------- show */
    .balign 4
    .global ksu_gate_template_show_start
ksu_gate_template_show_start:
    GATE_PROLOGUE
    ldr x19, .Lshow_rw_literal
    ldr x20, .Lshow_meta_literal
.Lshow_admit:
    ldxr x9, [x19]
    tbnz x9, #63, .Lshow_fallback
    add x10, x9, #1
    lsr x11, x10, #32
    cbnz x11, .Lshow_fallback
    stlxr w11, x10, [x19]
    cbnz w11, .Lshow_admit
    dmb ish
    ldr x16, [x19, #8]
    cbz x16, .Lshow_release_then_fallback
    blr x16
    mov x21, x0
    dmb ish
.Lshow_release:
    ldxr x9, [x19]
    sub x10, x9, #1
    stlxr w11, x10, [x19]
    cbnz w11, .Lshow_release
    mov x0, x21
    b .Lshow_epilogue
.Lshow_release_then_fallback:
    ldxr x9, [x19]
    sub x10, x9, #1
    stlxr w11, x10, [x19]
    cbnz w11, .Lshow_release_then_fallback
.Lshow_fallback:
    ldr x16, [x20, #0]            /* meta.orig_fn */
    cbz x16, .Lshow_no_orig
    blr x16
    b .Lshow_epilogue
.Lshow_no_orig:
    ldr x9, [x20, #56]            /* meta.flags: bit0 = return 0 fallback */
    cbz x9, .Lshow_enosys
    mov x0, #0
    b .Lshow_epilogue
.Lshow_enosys:
    movn x0, #37                  /* -ENOSYS */
.Lshow_epilogue:
    GATE_EPILOGUE
    .balign 8
    .global ksu_gate_template_show_rw_literal
ksu_gate_template_show_rw_literal:
.Lshow_rw_literal:
    .quad 0
    .global ksu_gate_template_show_meta_literal
ksu_gate_template_show_meta_literal:
.Lshow_meta_literal:
    .quad 0
    .global ksu_gate_template_show_end
ksu_gate_template_show_end:

/* ---------------------------------------------------------------- open */
    .balign 4
    .global ksu_gate_template_open_start
ksu_gate_template_open_start:
    GATE_PROLOGUE
    ldr x19, .Lopen_rw_literal
    ldr x20, .Lopen_meta_literal
.Lopen_admit:
    ldxr x9, [x19]
    tbnz x9, #63, .Lopen_fallback
    add x10, x9, #1
    lsr x11, x10, #32
    cbnz x11, .Lopen_fallback
    stlxr w11, x10, [x19]
    cbnz w11, .Lopen_admit
    dmb ish
    ldr x16, [x19, #8]
    cbz x16, .Lopen_release_then_fallback
    blr x16
    mov x21, x0
    dmb ish
.Lopen_release:
    ldxr x9, [x19]
    sub x10, x9, #1
    stlxr w11, x10, [x19]
    cbnz w11, .Lopen_release
    mov x0, x21
    b .Lopen_epilogue
.Lopen_release_then_fallback:
    ldxr x9, [x19]
    sub x10, x9, #1
    stlxr w11, x10, [x19]
    cbnz w11, .Lopen_release_then_fallback
.Lopen_fallback:
    ldr x16, [x20, #0]            /* meta.orig_fn */
    cbz x16, .Lopen_no_orig
    blr x16
    b .Lopen_epilogue
.Lopen_no_orig:
    ldr x9, [x20, #56]            /* meta.flags: bit0 = return 0 fallback */
    cbz x9, .Lopen_enosys
    mov x0, #0
    b .Lopen_epilogue
.Lopen_enosys:
    movn x0, #37                  /* -ENOSYS */
.Lopen_epilogue:
    GATE_EPILOGUE
    .balign 8
    .global ksu_gate_template_open_rw_literal
ksu_gate_template_open_rw_literal:
.Lopen_rw_literal:
    .quad 0
    .global ksu_gate_template_open_meta_literal
ksu_gate_template_open_meta_literal:
.Lopen_meta_literal:
    .quad 0
    .global ksu_gate_template_open_end
ksu_gate_template_open_end:

/* ------------------------------------------------------------- syscall */
    .balign 4
    .global ksu_gate_template_syscall_start
ksu_gate_template_syscall_start:
    GATE_PROLOGUE
    ldr x19, .Lsys_rw_literal
    ldr x20, .Lsys_meta_literal
.Lsys_admit:
    ldxr x9, [x19]
    tbnz x9, #63, .Lsys_fallback
    add x10, x9, #1
    lsr x11, x10, #32
    cbnz x11, .Lsys_fallback
    stlxr w11, x10, [x19]
    cbnz w11, .Lsys_admit
    dmb ish
    ldr x16, [x19, #8]
    cbz x16, .Lsys_release_then_fallback
    blr x16
    mov x21, x0
    dmb ish
.Lsys_release:
    ldxr x9, [x19]
    sub x10, x9, #1
    stlxr w11, x10, [x19]
    cbnz w11, .Lsys_release
    mov x0, x21
    b .Lsys_epilogue
.Lsys_release_then_fallback:
    ldxr x9, [x19]
    sub x10, x9, #1
    stlxr w11, x10, [x19]
    cbnz w11, .Lsys_release_then_fallback
.Lsys_fallback:
    ldr x9, [x20, #56]            /* meta.flags */
    tbz x9, #0, .Lsys_direct_fallback
    cbz x0, .Lsys_direct_fallback

    /* Transparent fallback only for the dispatcher slot. */
    ldr x9, [x20, #40]            /* syscallno_offset */
    ldr w10, [x0, x9]
    ldr x11, [x20, #24]           /* dispatcher_nr */
    cmp w10, w11
    b.ne .Lsys_direct_fallback
    ldr x9, [x20, #48]            /* orig_syscall_offset */
    ldr x12, [x0, x9]             /* original syscall number */
    cmp x12, x11                  /* direct call to ni slot? */
    b.eq .Lsys_direct_fallback
    ldr x11, [x20, #32]           /* nr_syscalls */
    cmp x12, x11
    b.hs .Lsys_direct_fallback

    /* Restore the kernel's expected syscall number state before the call. */
    ldr x9, [x20, #40]
    str w12, [x0, x9]
    ldr x9, [x20, #48]
    str x12, [x0, x9]

    ldr x9, [x20, #8]             /* original sys_call_table */
    cbz x9, .Lsys_direct_fallback
    ldr x16, [x9, x12, lsl #3]
    cbz x16, .Lsys_direct_fallback
    blr x16
    b .Lsys_epilogue
.Lsys_direct_fallback:
    ldr x16, [x20, #16]           /* orig_slot_handler */
    cbz x16, .Lsys_enosys
    blr x16
    b .Lsys_epilogue
.Lsys_enosys:
    movn x0, #37                  /* -ENOSYS */
.Lsys_epilogue:
    GATE_EPILOGUE
    .balign 8
    .global ksu_gate_template_syscall_rw_literal
ksu_gate_template_syscall_rw_literal:
.Lsys_rw_literal:
    .quad 0
    .global ksu_gate_template_syscall_meta_literal
ksu_gate_template_syscall_meta_literal:
.Lsys_meta_literal:
    .quad 0
    .global ksu_gate_template_syscall_end
ksu_gate_template_syscall_end:
