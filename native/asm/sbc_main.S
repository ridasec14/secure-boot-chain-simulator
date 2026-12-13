/*
 * sbc_main.S - standalone command line program: a boot-chain verifier in pure x86-64
 * assembly for Linux.  No C library, no Python: it talks to the kernel with raw system calls.
 *
 *   sbc_verify <boot.img> <trust.bin> [-v]     verify a boot image against a trust block
 *   sbc_verify --selftest                      check the assembly primitives with known answers
 *
 *   exit status: 0 = chain of trust established, 1 = boot halted (suspicious image),
 *                2 = usage or I/O error
 *
 *   The verification itself is sbc_verify_boot() from sbc_verify.S.  This file only
 *   reads the two files, calls the engine and prints the report.
 *
 *   System calls used (x86-64 Linux: number in rax, args in rdi rsi rdx, "syscall"):
 *       0 read   1 write   2 open   3 close   60 exit
 */
#include "sbc_common.h"
#ifdef _WIN32
#error "sbc_main.S is the Linux standalone program (system calls)"
#endif
.intel_syntax noprefix

.equ IMG_CAP,   1048576
.equ TRUST_CAP, 65536

.text
.globl _start

/* write_str: rsi = buffer, rdx = length -> write(1, rsi, rdx). Keeps rsi, rdx. */
write_str:
    mov     eax, 1
    mov     edi, 1
    syscall
    ret

/* print_cstr: rsi = NUL terminated string */
print_cstr:
    xor     edx, edx
1:  cmp     byte ptr [rsi + rdx], 0
    je      2f
    inc     rdx
    jmp     1b
2:  jmp     write_str

/* print_dec: eax = unsigned number -> decimal on stdout */
print_dec:
    sub     rsp, 32
    lea     rsi, [rsp + 32]
    mov     ecx, 10
1:  xor     edx, edx
    div     ecx                                     /* eax = quotient, edx = remainder */
    add     dl, '0'
    dec     rsi
    mov     byte ptr [rsi], dl
    test    eax, eax
    jnz     1b
    lea     rdx, [rsp + 32]
    sub     rdx, rsi
    call    write_str
    add     rsp, 32
    ret

/* print_hex: rsi = bytes, ecx = count -> lowercase hex on stdout */
print_hex:
    push    rbx
    push    r12
    sub     rsp, 16
    mov     r12, rsi
    mov     ebx, ecx
1:  test    ebx, ebx
    jz      2f
    movzx   eax, byte ptr [r12]
    mov     edx, eax
    shr     eax, 4
    lea     rcx, [rip + hexdigits]
    mov     al, byte ptr [rcx + rax]
    mov     byte ptr [rsp], al
    and     edx, 15
    mov     dl, byte ptr [rcx + rdx]
    mov     byte ptr [rsp + 1], dl
    mov     rsi, rsp
    mov     edx, 2
    call    write_str
    inc     r12
    dec     ebx
    jmp     1b
2:  add     rsp, 16
    pop     r12
    pop     rbx
    ret

/* streq: rdi, rsi = strings -> eax = 1 if equal */
streq:
1:  mov     al, byte ptr [rdi]
    cmp     al, byte ptr [rsi]
    jne     2f
    test    al, al
    jz      3f
    inc     rdi
    inc     rsi
    jmp     1b
2:  xor     eax, eax
    ret
3:  mov     eax, 1
    ret

/* read_file: rdi = path, rsi = buffer, rdx = capacity -> rax = bytes read, -1 on error,
 * -2 if the file does not fit */
read_file:
    push    rbx
    push    r12
    push    r13
    mov     r12, rsi
    mov     r13, rdx
    xor     esi, esi                                /* O_RDONLY */
    xor     edx, edx
    mov     eax, 2                                  /* open */
    syscall
    test    rax, rax
    js      9f
    mov     ebx, eax                                /* file descriptor */
    xor     r8d, r8d                                /* bytes so far */
1:  mov     rdx, r13
    sub     rdx, r8
    jz      8f                                      /* buffer full */
    lea     rsi, [r12 + r8]
    mov     edi, ebx
    xor     eax, eax                                /* read */
    syscall
    test    rax, rax
    js      7f
    jz      6f                                      /* end of file */
    add     r8, rax
    jmp     1b
8:  mov     r8, -2                                  /* too large */
    jmp     6f
7:  mov     r8, -1
6:  mov     edi, ebx
    mov     eax, 3                                  /* close */
    syscall
    mov     rax, r8
    jmp     5f
9:  mov     rax, -1
5:  pop     r13
    pop     r12
    pop     rbx
    ret

/* print_report: r13 = report, r14d = verbose flag */
print_report:
    push    rbx
    push    r12
    push    r15
    xor     r12d, r12d                              /* stage index */
.Lpr_stage:
    cmp     r12d, 14
    jae     .Lpr_result
    lea     rsi, [rip + t_sp2]
    call    print_cstr
    lea     rsi, [rip + t_s]
    call    print_cstr
    mov     eax, r12d
    call    print_dec
    cmp     r12d, 10
    jae     1f
    lea     rsi, [rip + t_sp1]
    call    print_cstr
1:  lea     rsi, [rip + t_sp2]
    call    print_cstr
    movzx   eax, byte ptr [r13 + 32 + r12*4]        /* stage status */
    lea     rsi, [rip + status_words]
    lea     rsi, [rsi + rax*8]
    call    print_cstr
    lea     rsi, [rip + t_sp2]
    call    print_cstr
    mov     eax, r12d
    imul    eax, eax, 40
    lea     rsi, [rip + stage_names]
    add     rsi, rax
    call    print_cstr
    lea     rsi, [rip + t_nl]
    call    print_cstr
    xor     r15d, r15d                              /* check entry index */
.Lpr_chk:
    cmp     r15d, dword ptr [r13 + 16]
    jae     .Lpr_nextstage
    cmp     r15d, 200
    jae     .Lpr_nextstage
    lea     rbx, [r13 + 96 + r15*4]
    movzx   eax, byte ptr [rbx]
    cmp     eax, r12d
    jne     .Lpr_nextchk
    movzx   eax, byte ptr [rbx + 2]
    cmp     eax, 2                                  /* only WARN / FAIL unless verbose */
    jae     1f
    test    r14d, r14d
    jz      .Lpr_nextchk
1:  lea     rsi, [rip + t_sp8]
    call    print_cstr
    movzx   eax, byte ptr [rbx + 2]
    lea     rsi, [rip + status_words]
    lea     rsi, [rsi + rax*8]
    call    print_cstr
    lea     rsi, [rip + t_sp1]
    call    print_cstr
    movzx   eax, byte ptr [rbx + 1]                 /* check name */
    cmp     eax, 33
    jae     2f
    imul    eax, eax, 48
    lea     rsi, [rip + check_names]
    add     rsi, rax
    call    print_cstr
2:  lea     rsi, [rip + t_dash]
    call    print_cstr
    movzx   eax, byte ptr [rbx + 3]                 /* reason */
    cmp     eax, 29
    jae     3f
    imul    eax, eax, 56
    lea     rsi, [rip + reason_texts]
    add     rsi, rax
    call    print_cstr
3:  lea     rsi, [rip + t_nl]
    call    print_cstr
.Lpr_nextchk:
    inc     r15d
    jmp     .Lpr_chk
.Lpr_nextstage:
    inc     r12d
    jmp     .Lpr_stage
.Lpr_result:
    lea     rsi, [rip + t_nl]
    call    print_cstr
    cmp     dword ptr [r13 + 12], 0                 /* trusted? */
    je      1f
    lea     rsi, [rip + t_trusted]
    call    print_cstr
    jmp     2f
1:  lea     rsi, [rip + t_halted]
    call    print_cstr
    mov     eax, dword ptr [r13 + 8]
    call    print_dec
    lea     rsi, [rip + t_paren]
    call    print_cstr
    mov     eax, dword ptr [r13 + 8]
    imul    eax, eax, 40
    lea     rsi, [rip + stage_names]
    add     rsi, rax
    call    print_cstr
    lea     rsi, [rip + t_close]
    call    print_cstr
2:  pop     r15
    pop     r12
    pop     rbx
    ret

/* ---------------------------------------------------------------------------
 * program entry
 * ------------------------------------------------------------------------- */
_start:
    mov     r12, qword ptr [rsp]                    /* argc */
    lea     r13, [rsp + 8]                          /* argv */
    and     rsp, -16
    sub     rsp, 64                                 /* [rsp] = struct sbc_ctx */
    cmp     r12, 2
    jb      .Lusage
    mov     rdi, qword ptr [r13 + 8]
    lea     rsi, [rip + s_selftest]
    call    streq
    test    eax, eax
    jnz     .Lselftest
    cmp     r12, 3
    jb      .Lusage
    xor     r14d, r14d                              /* verbose? */
    cmp     r12, 4
    jb      1f
    mov     rdi, qword ptr [r13 + 24]
    lea     rsi, [rip + s_v]
    call    streq
    mov     r14d, eax
1:  mov     rdi, qword ptr [r13 + 8]
    lea     rsi, [rip + image_buf]
    mov     edx, IMG_CAP
    call    read_file
    test    rax, rax
    js      .Lioerr
    mov     qword ptr [rsp + 8], rax
    lea     rax, [rip + image_buf]
    mov     qword ptr [rsp], rax
    mov     rdi, qword ptr [r13 + 16]
    lea     rsi, [rip + trust_buf]
    mov     edx, TRUST_CAP
    call    read_file
    test    rax, rax
    js      .Lioerr
    mov     qword ptr [rsp + 24], rax
    lea     rax, [rip + trust_buf]
    mov     qword ptr [rsp + 16], rax
    lea     rax, [rip + report_buf]
    mov     qword ptr [rsp + 32], rax
    lea     rsi, [rip + t_banner]
    call    print_cstr
    mov     rdi, rsp
    call    sbc_verify_boot                         /* the engine (sbc_verify.S) */
    lea     r13, [rip + report_buf]
    call    print_report
    mov     edi, dword ptr [r13 + 12]
    xor     edi, 1                                  /* exit 0 when trusted, 1 when halted */
    mov     eax, 60
    syscall

.Lusage:
    lea     rsi, [rip + t_usage]
    call    print_cstr
    mov     edi, 2
    mov     eax, 60
    syscall
.Lioerr:
    lea     rsi, [rip + t_ioerr]
    call    print_cstr
    mov     edi, 2
    mov     eax, 60
    syscall

/* --selftest: known-answer tests of the assembly primitives.  r15d counts failures. */
.Lselftest:
    xor     r15d, r15d
    lea     rsi, [rip + t_banner]
    call    print_cstr
    /* SHA-256("abc") */
    lea     rdi, [rip + s_abc]
    mov     esi, 3
    lea     rdx, [rsp + 32]
    call    sbc_sha256
    lea     rsi, [rip + t_sha]
    call    print_cstr
    lea     rsi, [rsp + 32]
    mov     ecx, 32
    call    print_hex
    lea     rdi, [rsp + 32]
    lea     rsi, [rip + exp_sha]
    mov     edx, 32
    call    sbc_ct_compare
    call    .Lreport_ok
    /* HMAC-SHA256(key = 00 01 .. 1f, "abc") */
    lea     rdi, [rip + hmac_key]
    lea     rsi, [rip + s_abc]
    mov     edx, 3
    lea     rcx, [rsp + 32]
    call    sbc_hmac_sha256
    lea     rsi, [rip + t_hmac]
    call    print_cstr
    lea     rsi, [rsp + 32]
    mov     ecx, 32
    call    print_hex
    lea     rdi, [rsp + 32]
    lea     rsi, [rip + exp_hmac]
    mov     edx, 32
    call    sbc_ct_compare
    call    .Lreport_ok
    /* constant-time compare: equal -> 0, different -> 1 */
    lea     rdi, [rip + s_secret]
    lea     rsi, [rip + s_secret]
    mov     edx, 8
    call    sbc_ct_compare
    mov     r14d, eax                               /* must be 0 */
    lea     rdi, [rip + s_secret]
    lea     rsi, [rip + s_secret2]
    mov     edx, 8
    call    sbc_ct_compare
    mov     r12d, eax                               /* must be 1 */
    lea     rsi, [rip + t_ct]
    call    print_cstr                              /* (print_cstr clobbers rax, so results are in r14d/r12d) */
    mov     eax, 1
    test    r14d, r14d
    jnz     1f
    cmp     r12d, 1
    jne     1f
    xor     eax, eax
1:  call    .Lreport_ok
    /* early-exit compare returns the matching prefix length (the leak): 6 of 8 bytes match */
    lea     rdi, [rip + s_secret]
    lea     rsi, [rip + s_secret2]
    mov     edx, 8
    call    sbc_naive_compare
    mov     r12d, eax
    lea     rsi, [rip + t_naive]
    call    print_cstr
    mov     eax, 1
    cmp     r12d, 6
    jne     2f
    xor     eax, eax
2:  call    .Lreport_ok
    /* CPU feature report */
    call    sbc_has_shani
    mov     r14d, eax
    lea     rsi, [rip + t_cpu]
    call    print_cstr
    lea     rsi, [rip + t_no]
    test    r14d, r14d
    jz      3f
    lea     rsi, [rip + t_yes]
3:  call    print_cstr
    call    sbc_get_mode
    lea     rsi, [rip + t_portable]
    cmp     eax, 2
    jne     4f
    lea     rsi, [rip + t_shani]
4:  call    print_cstr
    mov     edi, r15d
    test    edi, edi
    jz      5f
    mov     edi, 1
5:  mov     eax, 60
    syscall

/* .Lreport_ok: eax = 0 means the test passed. Prints OK/FAILED and counts failures in r15d. */
.Lreport_ok:
    test    eax, eax
    jnz     1f
    lea     rsi, [rip + t_ok]
    jmp     2f
1:  inc     r15d
    lea     rsi, [rip + t_failed]
2:  jmp     print_cstr

RODATA
hexdigits: .ascii "0123456789abcdef"
s_selftest: .asciz "--selftest"
s_v:        .asciz "-v"
s_abc:      .ascii "abc"
s_secret:   .ascii "secret!!"
s_secret2:  .ascii "secret?!"
t_banner:   .asciz "Secure Boot Chain - assembly verifier (x86-64, no libc)\n"
t_usage:    .asciz "usage: sbc_verify <boot.img> <trust.bin> [-v]\n       sbc_verify --selftest\n"
t_ioerr:    .asciz "error: cannot read an input file (missing, unreadable or too large)\n"
t_s:        .asciz "s"
t_sp1:      .asciz " "
t_sp2:      .asciz "  "
t_sp8:      .asciz "        "
t_dash:     .asciz " - "
t_nl:       .asciz "\n"
t_paren:    .asciz " ("
t_close:    .asciz ")\n"
t_trusted:  .asciz "RESULT: TRUSTED - the chain of trust was established (exit 0)\n"
t_halted:   .asciz "RESULT: HALTED at stage s"
t_sha:      .asciz "SHA-256(\"abc\")        "
t_hmac:     .asciz "\nHMAC-SHA256          "
t_ct:       .asciz "\nconstant-time compare "
t_naive:    .asciz "\nearly-exit compare    "
t_cpu:      .asciz "\nCPU SHA extensions    "
t_yes:      .asciz "yes, "
t_no:       .asciz "no, "
t_shani:    .asciz "SHA-256 engine: SHA-NI\n"
t_portable: .asciz "SHA-256 engine: portable assembly\n"
t_ok:       .asciz "  OK"
t_failed:   .asciz "  FAILED"
status_words:
    .asciz "idle"
    .space 3
    .asciz "PASS"
    .space 3
    .asciz "WARN"
    .space 3
    .asciz "FAIL"
    .space 3
    .asciz "SKIP"
    .space 3
.macro NAMEFIELD str, size
.Lnf\@s:
    .asciz "\str"
.Lnf\@e:
    .fill \size - (.Lnf\@e - .Lnf\@s), 1, 0
.endm
stage_names:
    NAMEFIELD "System Power-On & POST", 40
    NAMEFIELD "UEFI Shim & Secure Boot Handoff", 40
    NAMEFIELD "GRUB2 Bootloader Initialisation", 40
    NAMEFIELD "Boot Config Signature Verification", 40
    NAMEFIELD "Kernel Image Location & Header Check", 40
    NAMEFIELD "Kernel Image Signature Verification", 40
    NAMEFIELD "initrd / initramfs Verification", 40
    NAMEFIELD "Kernel Memory Load & Protection", 40
    NAMEFIELD "TPM PCR Measurement & Sealing", 40
    NAMEFIELD "dm-verity Root Filesystem Verification", 40
    NAMEFIELD "OS & Userspace Initialisation", 40
    NAMEFIELD "Kernel Module & Runtime Integrity", 40
    NAMEFIELD "Boot Attestation & Audit Log", 40
    NAMEFIELD "Trusted State Achieved", 40
check_names:
    NAMEFIELD "input", 48
    NAMEFIELD "CPU microcode digest", 48
    NAMEFIELD "firmware.bin authentication", 48
    NAMEFIELD "ACPI tables digest", 48
    NAMEFIELD "RAM scrub / ECC clear", 48
    NAMEFIELD "IOMMU active before PCIe enumeration", 48
    NAMEFIELD "shim.efi authentication", 48
    NAMEFIELD "boot sector (stage1) digest", 48
    NAMEFIELD "stage2 digest", 48
    NAMEFIELD "grub.efi authentication", 48
    NAMEFIELD "grubenv authentication", 48
    NAMEFIELD "grub.cfg authentication", 48
    NAMEFIELD "kernel header", 48
    NAMEFIELD "kernel image digest", 48
    NAMEFIELD "vmlinuz authentication", 48
    NAMEFIELD "initrd.img authentication", 48
    NAMEFIELD "syscall table baseline recorded", 48
    NAMEFIELD "live PCR matches sealed value", 48
    NAMEFIELD "PCR rebuilt from event log matches sealed value", 48
    NAMEFIELD "Merkle root matches sealed root hash", 48
    NAMEFIELD "root filesystem mountable", 48
    NAMEFIELD "kernel module authentication", 48
    NAMEFIELD "syscall table integrity", 48
    NAMEFIELD "attestation quote (model)", 48
    NAMEFIELD "comparison leaks no timing information", 48
    NAMEFIELD "model check", 48
    NAMEFIELD "", 48
    NAMEFIELD "", 48
    NAMEFIELD "", 48
    NAMEFIELD "", 48
    NAMEFIELD "signer not revoked (dbx)", 48
    NAMEFIELD "anti-replay nonce fresh", 48
    NAMEFIELD "version >= monotonic counter", 48
reason_texts:
    NAMEFIELD "ok", 56
    NAMEFIELD "file missing from disk", 56
    NAMEFIELD "authentication record (.mac) missing - fail-closed", 56
    NAMEFIELD "authentication record malformed", 56
    NAMEFIELD "signer not authorised for this artefact", 56
    NAMEFIELD "no trust anchor for the signer key", 56
    NAMEFIELD "tag does not match the content", 56
    NAMEFIELD "signing key is revoked", 56
    NAMEFIELD "nonce belongs to a superseded object (replay)", 56
    NAMEFIELD "version below the monotonic counter (rollback)", 56
    NAMEFIELD "older version accepted: rollback enforcement off", 56
    NAMEFIELD "digest differs from baseline", 56
    NAMEFIELD "no baseline digest", 56
    NAMEFIELD "invalid magic", 56
    NAMEFIELD "declared size differs from actual size", 56
    NAMEFIELD "PCR does not match the sealed value", 56
    NAMEFIELD "event log malformed", 56
    NAMEFIELD "Merkle root differs from sealed root", 56
    NAMEFIELD "key material found in DRAM after warm reset", 56
    NAMEFIELD "IOMMU not active: DMA attack succeeded", 56
    NAMEFIELD "rogue DMA device blocked by remapping", 56
    NAMEFIELD "IOMMU disabled in configuration", 56
    NAMEFIELD "dm-verity disabled: blocks are not verified", 56
    NAMEFIELD "attacker recovered the secret from the oracle", 56
    NAMEFIELD "root filesystem image has a bad size", 56
    NAMEFIELD "attacker recovered nothing (no usable signal)", 56
    NAMEFIELD "early-exit comparison configured", 56
    NAMEFIELD "trust block or image unusable", 56
    NAMEFIELD "too many blocks", 56
exp_sha:
    .byte 0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
exp_hmac:
    .byte 0xf0, 0x13, 0x37, 0x29, 0xc4, 0x16, 0x3d, 0xed, 0xe8, 0x1e, 0x21, 0xcd, 0x47, 0x83, 0x92, 0x56, 0xda, 0x58, 0x17, 0x12, 0x38, 0xc8, 0xa0, 0xd8, 0x74, 0x39, 0x7c, 0x73, 0xb1, 0x4e, 0x1e, 0x47
hmac_key:
    .byte 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f

.bss
.balign 16
image_buf:  .space IMG_CAP
trust_buf:  .space TRUST_CAP
report_buf: .space 1024

NOEXEC
