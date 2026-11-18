/*
 * vuln.S - the vulnerable stack frame, written in assembly on purpose.
 *
 * The challenge is about a frame layout, so the layout must not depend on
 * the compiler version or on the optimisation level. The equivalent C code
 * would be:
 *
 *   void vulnerable_read(void)
 *   {
 *     char buf[0x20];
 *     uint64_t guard = __readfsqword(0x28);   // glibc canary
 *     read(0, buf, 0x88);             // 0x88 bytes into 0x20 bytes
 *     if (guard != __readfsqword(0x28))
 *       __stack_chk_fail();
 *   }
 *
 * Frame, relative to the buffer:
 *
 *   +0x00 .. +0x1f   buf
 *   +0x20 .. +0x27   canary
 *   +0x28 .. +0x2f   saved rbp
 *   +0x30 .. +0x37   return address
 *
 * Build: gcc -c vuln.S   (AT&T syntax, x86-64 System V, Linux)
 */

    .text
    .globl vulnerable_read
    .type  vulnerable_read, @function
vulnerable_read:
    pushq   %rbp
    movq    %rsp, %rbp
    subq    $0x30, %rsp             /* keeps rsp 16-byte aligned */
    movq    %fs:0x28, %rax          /* glibc stack canary */
    movq    %rax, -0x8(%rbp)        /* canary slot, right after buf */
    xorl    %edi, %edi              /* stdin  */
    leaq    -0x28(%rbp), %rsi       /* buf    */
    movl    $0x88, %edx             /* 136 bytes into a 32-byte buffer */
    call    read@PLT
    movq    -0x8(%rbp), %rax
    subq    %fs:0x28, %rax
    je      .Lcanary_ok
    call    __stack_chk_fail@PLT
.Lcanary_ok:
    leave
    ret
    .size vulnerable_read, .-vulnerable_read

/*
 * One-byte `ret` gadget. Needed because vulnerable_read's ret lands with
 * rsp % 16 == 0, while a normal function expects rsp % 16 == 8.
 */
    .globl kart_ret
    .type  kart_ret, @function
kart_ret:
    ret
    .size kart_ret, .-kart_ret

    .section .note.GNU-stack,"",@progbits
