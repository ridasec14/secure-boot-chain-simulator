/*
 * sbc_verify.S - the boot-chain verification engine, written entirely in assembly.
 *
 *   int sbc_verify_boot(struct sbc_ctx *ctx);
 *
 *   struct sbc_ctx  (five 64-bit fields)
 *       +0  image   pointer to the raw boot disk image (SBIMG1 container)
 *       +8  imglen  its length in bytes
 *       +16 trust   pointer to the trust block (see below)
 *       +24 tlen    its length in bytes
 *       +32 report  pointer to a 1024-byte buffer that receives the report
 *
 *   The engine walks the 14 boot stages.  Every stage owns a list of checks held
 *   in a data table (sbc_desc_table); each check type is an assembly routine
 *   reached through a position-independent JUMP TABLE.  The first stage with a
 *   failed check halts the boot and the remaining stages are marked SKIPPED
 *   (fail-closed).
 *
 *   Trust block (little endian)               Report (little endian)
 *    0   "SBT1"                                0   "RPT1"
 *    4   u32 config flags  (F_*)               4   u32 status      0 ok, 1 bad input
 *    8   u32 version counter                   8   u32 halted stage (-1 = none)
 *   12   u32 attack flags  (A_*)              12   u32 trusted     1 / 0
 *   16   u32 key count                        16   u32 number of check entries
 *   20   u32 golden digest count              20   u32 number of stages with warnings
 *   24   u32 superseded nonce count           32   14 stage records: status, nfail, nwarn, first fail code
 *   32   Merkle root (32 bytes)               96   check entries (4 bytes each, max 200):
 *   64   sealed PCR  (32 bytes)                      stage, check code, status, reason
 *   96   keys   : name[24] mackey[32] revoked u32 pad u32      (64 bytes each)
 *        golden : name[32] sha256[32]                          (64 bytes each)
 *        nonces : 8 bytes each
 *
 *   Artefact authentication uses a detached record "<file>.mac":
 *       "MAC1", u8 keylen, key name, nonce[8], u32 version, tag[32]
 *       tag = HMAC-SHA256(key, "SBC-MAC1\0" || file name || 0 || nonce || version || SHA-256(file))
 *
 *   Internal conventions (these helpers are only called from this file):
 *       emit      edi = check code, esi = status, edx = reason       (clobbers rax rcx r8-r10)
 *       find_file rdi = 32-byte padded name -> rax = data (0 if absent), rdx = size
 *       cmpmem    rdi = a, rsi = b, rdx = n -> eax = 0 equal / 1 different
 *       handlers  rbx = pointer to the current descriptor; they preserve rbx, rbp, r12-r15, rdi, rsi
 */
#include "sbc_common.h"
.intel_syntax noprefix

/* statuses */
.equ ST_PASS, 1
.equ ST_WARN, 2
.equ ST_FAIL, 3
.equ ST_SKIP, 4
/* configuration flags (trust+4) */
.equ F_DMV,   1          /* dm-verity enabled */
.equ F_ROLL,  2          /* rollback protection enforced */
.equ F_TPM,   4          /* strict TPM: PCR mismatch halts */
.equ F_IOMMU, 8          /* IOMMU active */
.equ F_CT,    16         /* constant-time comparison */
.equ F_FOW,   32         /* fail on warning */
/* attack flags (trust+12) */
.equ A_COLD,  1
.equ A_DMA,   2
.equ A_TIMING,4
/* check reasons */
.equ R_OK, 0
.equ R_NOFILE, 1
.equ R_NOMAC, 2
.equ R_MALFORMED, 3
.equ R_NOTAUTH, 4
.equ R_NOANCHOR, 5
.equ R_MACBAD, 6
.equ R_REVOKED, 7
.equ R_REPLAY, 8
.equ R_ROLLBACK, 9
.equ R_ROLLOK, 10
.equ R_DIGEST, 11
.equ R_NOBASE, 12
.equ R_MAGIC, 13
.equ R_SIZE, 14
.equ R_PCR, 15
.equ R_LOG, 16
.equ R_MERKLE, 17
.equ R_COLD, 18
.equ R_DMAOK, 19
.equ R_DMABLK, 20
.equ R_IOMMUOFF, 21
.equ R_DMVOFF, 22
.equ R_LEAK, 23
.equ R_BADROOT, 24
.equ R_NOLEAK, 25
.equ R_NAIVE, 26
.equ R_INPUT, 27
.equ R_BIG, 28
/* extra check codes used by the MAC routine */
.equ C_REVOKED, 30
.equ C_REPLAY, 31
.equ C_ROLLBACK, 32

.text

/* ===========================================================================
 * Small helpers (internal convention, no platform ABI)
 * ========================================================================= */

/* emit: append one check entry to the report and update the stage counters.
 *   edi = check code, esi = status, edx = reason */
emit:
    mov     rax, qword ptr [rip + v_report]
    mov     ecx, dword ptr [rax + 16]               /* entries so far */
    cmp     ecx, 200
    jae     1f                                      /* log full: still count */
    lea     r8, [rax + 96 + rcx*4]
    mov     r9, qword ptr [rip + v_stage]
    mov     byte ptr [r8], r9b                      /* stage */
    mov     byte ptr [r8 + 1], dil                  /* check code */
    mov     byte ptr [r8 + 2], sil                  /* status */
    mov     byte ptr [r8 + 3], dl                   /* reason */
    inc     ecx
    mov     dword ptr [rax + 16], ecx
1:
    mov     r10, qword ptr [rip + v_worst]
    cmp     rsi, r10
    jbe     2f
    mov     qword ptr [rip + v_worst], rsi          /* worst status of this stage */
2:
    cmp     esi, ST_FAIL
    jne     3f
    inc     dword ptr [rip + v_nfail]
    cmp     dword ptr [rip + v_first], 0
    jne     4f
    mov     dword ptr [rip + v_first], edi          /* remember the first failing check */
    jmp     4f
3:
    cmp     esi, ST_WARN
    jne     4f
    inc     dword ptr [rip + v_nwarn]
4:
    ret

.macro EMIT code, status, reason
    mov     edi, \code
    mov     esi, \status
    mov     edx, \reason
    call    emit
.endm
.macro EMITC status, reason
    mov     edi, dword ptr [rip + v_curcode]
    mov     esi, \status
    mov     edx, \reason
    call    emit
.endm

/* eq24: compare 24 bytes. rdi = a, rsi = b -> eax = 1 if equal. clobbers r8 */
eq24:
    mov     r8, qword ptr [rdi]
    cmp     r8, qword ptr [rsi]
    jne     1f
    mov     r8, qword ptr [rdi + 8]
    cmp     r8, qword ptr [rsi + 8]
    jne     1f
    mov     r8, qword ptr [rdi + 16]
    cmp     r8, qword ptr [rsi + 16]
    jne     1f
    mov     eax, 1
    ret
1:  xor     eax, eax
    ret

/* cmpmem: constant-time (or, if the config says so, early-exit) comparison.
 *   rdi = a, rsi = b, rdx = n -> eax = 0 equal, 1 different */
cmpmem:
    push    r12                                     /* also aligns the stack for the call */
    mov     r12, rdx
    mov     ARG3, rdx
    mov     ARG2, rsi
    mov     ARG1, rdi
    test    dword ptr [rip + v_flags], F_CT
    jz      1f
    CALL(sbc_ct_compare)
    jmp     2f
1:  CALL(sbc_naive_compare)                         /* rax = number of matching bytes */
    cmp     rax, r12
    setne   al
    movzx   eax, al
2:  pop     r12
    ret

/* dir_info: validate the SBIMG1 directory.
 *   -> rax = first entry, ecx = entry count (0 if the directory is invalid)
 *   r8 = image, r9 = image length are left set for the caller. clobbers r10 */
dir_info:
    mov     r8, qword ptr [rip + v_image]
    mov     r9, qword ptr [rip + v_imglen]
    xor     ecx, ecx
    cmp     r9, 0x410
    jb      1f
    movabs  r10, 0x000031474D494253                 /* "SBIMG1\0\0" */
    cmp     qword ptr [r8 + 0x400], r10
    jne     1f
    mov     ecx, dword ptr [r8 + 0x408]
    cmp     ecx, 4096
    ja      2f
    mov     eax, ecx
    shl     rax, 6                                  /* entries * 64 bytes */
    add     rax, 0x410
    cmp     rax, r9                                 /* all entries must lie inside the image */
    ja      2f
    lea     rax, [r8 + 0x410]
    ret
2:  xor     ecx, ecx
1:  xor     eax, eax
    ret

/* find_file: look a file up by its 32-byte NUL-padded name.
 *   rdi = name -> rax = pointer to data (0 if missing/out of range), rdx = size */
find_file:
    call    dir_info
    mov     r11, rax
1:  test    ecx, ecx
    jz      9f
    mov     rax, qword ptr [r11]
    cmp     rax, qword ptr [rdi]
    jne     2f
    mov     rax, qword ptr [r11 + 8]
    cmp     rax, qword ptr [rdi + 8]
    jne     2f
    mov     rax, qword ptr [r11 + 16]
    cmp     rax, qword ptr [rdi + 16]
    jne     2f
    mov     rax, qword ptr [r11 + 24]
    cmp     rax, qword ptr [rdi + 24]
    jne     2f
    mov     eax, dword ptr [r11 + 32]               /* offset */
    mov     edx, dword ptr [r11 + 36]               /* size */
    lea     r10, [rax + rdx]
    cmp     r10, r9                                 /* file must lie inside the image */
    ja      9f
    add     rax, r8
    ret
2:  add     r11, 64
    dec     ecx
    jmp     1b
9:  xor     eax, eax
    xor     edx, edx
    ret

/* hexval: al = ASCII hex digit -> eax = 0..15, or -1 */
hexval:
    cmp     al, '0'
    jb      3f
    cmp     al, '9'
    jbe     1f
    or      al, 0x20
    cmp     al, 'a'
    jb      3f
    cmp     al, 'f'
    ja      3f
    sub     al, 'a' - 10
    movzx   eax, al
    ret
1:  sub     al, '0'
    movzx   eax, al
    ret
3:  mov     eax, -1
    ret

/* parse_log: parse "name <64 hex digits>\n" lines into v_logd.
 *   rsi = text, rdx = length -> eax = number of entries, or -1 if malformed (max 8) */
parse_log:
    lea     rdi, [rip + v_logd]
    xor     r9d, r9d
1:  test    rdx, rdx
    jz      8f
2:  test    rdx, rdx                                /* skip the descriptive name up to the blank */
    jz      9f
    movzx   eax, byte ptr [rsi]
    inc     rsi
    dec     rdx
    cmp     al, ' '
    je      3f
    cmp     al, 10
    je      9f
    jmp     2b
3:  cmp     r9d, 8
    jae     9f
    cmp     rdx, 64
    jb      9f
    mov     ecx, 32
4:  movzx   eax, byte ptr [rsi]                     /* two hex digits -> one byte */
    call    hexval
    test    eax, eax
    js      9f
    mov     r10d, eax
    shl     r10d, 4
    movzx   eax, byte ptr [rsi + 1]
    call    hexval
    test    eax, eax
    js      9f
    or      r10d, eax
    mov     byte ptr [rdi], r10b
    inc     rdi
    add     rsi, 2
    dec     ecx
    jnz     4b
    sub     rdx, 64
    inc     r9d
    test    rdx, rdx
    jz      8f
    cmp     byte ptr [rsi], 10
    jne     9f
    inc     rsi
    dec     rdx
    jmp     1b
8:  mov     eax, r9d
    ret
9:  mov     eax, -1
    ret

/* ===========================================================================
 * mac_core: authenticate one artefact through its "<name>.mac" record.
 *   rdi = file name (32 bytes, padded)   rsi = allowed signer 1 (24 bytes)
 *   rdx = allowed signer 2 (24 bytes)    ecx = aux flags (1 replay check, 2 rollback check)
 *   The check code comes from v_curcode.
 *
 *   Steps: locate file and record -> parse -> signer allowed? -> key known? ->
 *          SHA-256 of the file -> build message -> HMAC -> compare tags ->
 *          key revoked? -> nonce replayed? -> version rolled back?
 *
 *   Stack frame (296 bytes): 0 digest[32], 32 message[128], 160 tag[32],
 *   192 "<name>.mac"[32], 224 record signer[24], 248 signer1, 256 signer2,
 *   264 aux, 272 name pointer, 280 name length
 *   r12 = file data, r13 = file size / message length, r14 = record, rbp = record size / key entry
 * ========================================================================= */
mac_core:
    push    rbp
    push    r12
    push    r13
    push    r14
    push    rdi
    push    rsi
    sub     rsp, 296
    mov     qword ptr [rsp + 248], rsi
    mov     qword ptr [rsp + 256], rdx
    mov     qword ptr [rsp + 264], rcx
    mov     qword ptr [rsp + 272], rdi
    cld
    xor     ecx, ecx                                /* length of the name */
1:  cmp     ecx, 32
    jae     2f
    cmp     byte ptr [rdi + rcx], 0
    je      2f
    inc     ecx
    jmp     1b
2:  mov     qword ptr [rsp + 280], rcx
    cmp     rcx, 28                                 /* room for ".mac" */
    ja      .Lmc_nomac
    call    find_file
    test    rax, rax
    jz      .Lmc_nofile
    mov     r12, rax
    mov     r13, rdx
    lea     rdi, [rsp + 192]                        /* build "<name>.mac" */
    xor     eax, eax
    mov     ecx, 32
    rep stosb
    lea     rdi, [rsp + 192]
    mov     rsi, qword ptr [rsp + 272]
    mov     rcx, qword ptr [rsp + 280]
    rep movsb
    mov     dword ptr [rdi], 0x63616D2E             /* ".mac" */
    lea     rdi, [rsp + 192]
    call    find_file
    test    rax, rax
    jz      .Lmc_nomac
    mov     r14, rax
    mov     rbp, rdx
    cmp     rbp, 50                                 /* smallest legal record */
    jb      .Lmc_bad
    cmp     dword ptr [r14], 0x3143414D             /* "MAC1" */
    jne     .Lmc_bad
    movzx   eax, byte ptr [r14 + 4]                 /* key name length */
    test    eax, eax
    jz      .Lmc_bad
    cmp     eax, 23
    ja      .Lmc_bad
    lea     ecx, [rax + 49]                         /* 5 + len + 8 + 4 + 32 */
    cmp     rcx, rbp
    ja      .Lmc_bad
    lea     rdi, [rsp + 224]                        /* signer name, zero padded to 24 */
    xor     eax, eax
    mov     ecx, 24
    rep stosb
    movzx   ecx, byte ptr [r14 + 4]
    lea     rdi, [rsp + 224]
    lea     rsi, [r14 + 5]
    rep movsb
    lea     rdi, [rsp + 224]                        /* signer allowed? */
    mov     rsi, qword ptr [rsp + 248]
    call    eq24
    test    eax, eax
    jnz     3f
    lea     rdi, [rsp + 224]
    mov     rsi, qword ptr [rsp + 256]
    call    eq24
    test    eax, eax
    jz      .Lmc_notauth
3:  mov     rbp, qword ptr [rip + v_keys]           /* find the key (trust anchor) */
    mov     ecx, dword ptr [rip + v_nkeys]
4:  test    ecx, ecx
    jz      .Lmc_noanchor
    mov     rdi, rbp
    lea     rsi, [rsp + 224]
    call    eq24
    test    eax, eax
    jnz     5f
    add     rbp, 64
    dec     ecx
    jmp     4b
5:  mov     ARG1, r12                               /* SHA-256 of the file */
    mov     ARG2, r13
    lea     ARG3, [rsp]
    CALL(sbc_sha256)
    lea     rdi, [rsp + 32]                         /* message to authenticate */
    lea     rsi, [rip + sbc_mac_prefix]
    mov     ecx, 9
    rep movsb                                       /* "SBC-MAC1" + 0 */
    mov     rsi, qword ptr [rsp + 272]
    mov     rcx, qword ptr [rsp + 280]
    rep movsb                                       /* file name */
    mov     byte ptr [rdi], 0
    inc     rdi
    movzx   eax, byte ptr [r14 + 4]
    lea     rsi, [r14 + rax + 5]
    mov     ecx, 8
    rep movsb                                       /* nonce */
    movzx   eax, byte ptr [r14 + 4]
    lea     rsi, [r14 + rax + 13]
    mov     ecx, 4
    rep movsb                                       /* version */
    lea     rsi, [rsp]
    mov     ecx, 32
    rep movsb                                       /* content digest */
    lea     rax, [rsp + 32]
    sub     rdi, rax
    mov     r13, rdi                                /* message length */
    lea     ARG1, [rbp + 24]                        /* the key's MAC secret */
    lea     ARG2, [rsp + 32]
    mov     ARG3, r13
    lea     ARG4, [rsp + 160]
    CALL(sbc_hmac_sha256)
    lea     rdi, [rsp + 160]                        /* compare with the stored tag */
    movzx   eax, byte ptr [r14 + 4]
    lea     rsi, [r14 + rax + 17]
    mov     edx, 32
    call    cmpmem
    test    eax, eax
    jnz     .Lmc_macbad
    EMITC   ST_PASS, R_OK
    cmp     dword ptr [rbp + 56], 0                 /* revoked (dbx)? name 24 + secret 32 -> flag at +56 */
    jne     6f
    EMIT    C_REVOKED, ST_PASS, R_OK
    jmp     7f
6:  EMIT    C_REVOKED, ST_FAIL, R_REVOKED
7:  test    byte ptr [rsp + 264], 1                 /* replay check requested? */
    jz      .Lmc_roll
    movzx   eax, byte ptr [r14 + 4]
    mov     r8, qword ptr [r14 + rax + 5]           /* this record's nonce */
    mov     rcx, qword ptr [rip + v_nonces]
    mov     edx, dword ptr [rip + v_nnonce]
8:  test    edx, edx
    jz      9f
    cmp     r8, qword ptr [rcx]
    je      10f
    add     rcx, 8
    dec     edx
    jmp     8b
9:  EMIT    C_REPLAY, ST_PASS, R_OK
    jmp     .Lmc_roll
10: EMIT    C_REPLAY, ST_FAIL, R_REPLAY
.Lmc_roll:
    test    byte ptr [rsp + 264], 2                 /* rollback check requested? */
    jz      .Lmc_out
    movzx   eax, byte ptr [r14 + 4]
    mov     r8d, dword ptr [r14 + rax + 13]         /* signed version */
    cmp     r8d, dword ptr [rip + v_counter]
    jae     11f
    test    dword ptr [rip + v_flags], F_ROLL
    jz      12f
    EMIT    C_ROLLBACK, ST_FAIL, R_ROLLBACK
    jmp     .Lmc_out
12: EMIT    C_ROLLBACK, ST_WARN, R_ROLLOK
    jmp     .Lmc_out
11: EMIT    C_ROLLBACK, ST_PASS, R_OK
    jmp     .Lmc_out
.Lmc_nofile:
    EMITC   ST_FAIL, R_NOFILE
    jmp     .Lmc_out
.Lmc_nomac:
    EMITC   ST_FAIL, R_NOMAC
    jmp     .Lmc_out
.Lmc_bad:
    EMITC   ST_FAIL, R_MALFORMED
    jmp     .Lmc_out
.Lmc_notauth:
    EMITC   ST_FAIL, R_NOTAUTH
    jmp     .Lmc_out
.Lmc_noanchor:
    EMITC   ST_FAIL, R_NOANCHOR
    jmp     .Lmc_out
.Lmc_macbad:
    EMITC   ST_FAIL, R_MACBAD
.Lmc_out:
    add     rsp, 296
    pop     rsi
    pop     rdi
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    ret

/* ===========================================================================
 * Check handlers.  rbx = descriptor: +0 stage, +1 type, +2 code, +3 aux,
 * +8 name[32], +40 signer1[24], +64 signer2[24]
 * ========================================================================= */
.macro HPRO frm
    push    rbp
    push    r12
    push    r13
    push    r14
    push    rdi
    push    rsi
    sub     rsp, \frm
.endm
.macro HEPI frm
    add     rsp, \frm
    pop     rsi
    pop     rdi
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    ret
.endm

/* T_GOLD: SHA-256 of a file must equal its golden (baseline) digest */
h_gold:
    HPRO    40
    lea     rdi, [rbx + 8]
    call    find_file
    test    rax, rax
    jz      .Lg_nofile
    mov     ARG1, rax
    mov     ARG2, rdx
    lea     ARG3, [rsp]
    CALL(sbc_sha256)
    mov     rbp, qword ptr [rip + v_gold]
    mov     r12d, dword ptr [rip + v_ngold]
1:  test    r12d, r12d
    jz      .Lg_nobase
    mov     rax, qword ptr [rbp]
    cmp     rax, qword ptr [rbx + 8]
    jne     2f
    mov     rax, qword ptr [rbp + 8]
    cmp     rax, qword ptr [rbx + 16]
    jne     2f
    mov     rax, qword ptr [rbp + 16]
    cmp     rax, qword ptr [rbx + 24]
    jne     2f
    mov     rax, qword ptr [rbp + 24]
    cmp     rax, qword ptr [rbx + 32]
    je      3f
2:  add     rbp, 64
    dec     r12d
    jmp     1b
3:  lea     rdi, [rsp]
    lea     rsi, [rbp + 32]
    mov     edx, 32
    call    cmpmem
    test    eax, eax
    jnz     .Lg_bad
    EMITC   ST_PASS, R_OK
    jmp     .Lg_out
.Lg_nofile:
    EMITC   ST_FAIL, R_NOFILE
    jmp     .Lg_out
.Lg_nobase:
    EMITC   ST_FAIL, R_NOBASE
    jmp     .Lg_out
.Lg_bad:
    EMITC   ST_FAIL, R_DIGEST
.Lg_out:
    HEPI    40

/* T_MAC: authenticated artefact */
h_mac:
    HPRO    8
    lea     rdi, [rbx + 8]
    lea     rsi, [rbx + 40]
    lea     rdx, [rbx + 64]
    movzx   ecx, byte ptr [rbx + 3]
    call    mac_core
    HEPI    8

/* T_KHDR: kernel header = "SBKERNEL", u32 version, u32 payload size */
h_khdr:
    HPRO    8
    lea     rdi, [rbx + 8]
    call    find_file
    test    rax, rax
    jz      .Lk_nofile
    cmp     rdx, 16
    jb      .Lk_nofile
    mov     r12, rax
    mov     r13, rdx
    movabs  rax, 0x4C454E52454B4253                 /* "SBKERNEL" */
    cmp     qword ptr [r12], rax
    jne     1f
    EMITC   ST_PASS, R_OK
    jmp     2f
1:  EMITC   ST_FAIL, R_MAGIC
2:  lea     rax, [r13 - 16]                         /* actual payload size */
    mov     ecx, dword ptr [r12 + 12]               /* size declared in the header */
    cmp     rax, rcx
    jne     3f
    EMITC   ST_PASS, R_OK
    jmp     .Lk_out
3:  EMITC   ST_FAIL, R_SIZE
    jmp     .Lk_out
.Lk_nofile:
    EMITC   ST_FAIL, R_NOFILE
.Lk_out:
    HEPI    8

/* T_RAM: cold boot attack leaves key material in DRAM */
h_ram:
    test    dword ptr [rip + v_aflags], A_COLD
    jnz     1f
    EMITC   ST_PASS, R_OK
    ret
1:  EMITC   ST_FAIL, R_COLD
    ret

/* T_IOMMU: a DMA attack only works while the IOMMU is off */
h_iommu:
    test    dword ptr [rip + v_aflags], A_DMA
    jz      2f
    test    dword ptr [rip + v_flags], F_IOMMU
    jz      1f
    EMITC   ST_PASS, R_DMABLK
    ret
1:  EMITC   ST_FAIL, R_DMAOK
    ret
2:  test    dword ptr [rip + v_flags], F_IOMMU
    jz      3f
    EMITC   ST_PASS, R_OK
    ret
3:  EMITC   ST_WARN, R_IOMMUOFF
    ret

/* T_TIMING: with the timing attack active, play the attacker: recover an 8-byte
 * secret one byte at a time from the comparison oracle.  The early-exit compare
 * returns the number of matching bytes (a leak); the constant-time compare only
 * answers equal / different.  Stack: 0 recovered[8], 8 guess[8] */
h_timing:
    HPRO    40
    test    dword ptr [rip + v_aflags], A_TIMING
    jz      .Lt_idle
    cld
    lea     rdi, [rsp]
    xor     eax, eax
    mov     ecx, 16
    rep stosb
    xor     r12d, r12d                              /* byte position */
.Lt_pos:
    cmp     r12d, 8
    jae     .Lt_done
    mov     rbp, -1                                 /* best score */
    xor     r14d, r14d                              /* best value */
    xor     r13d, r13d                              /* candidate value */
.Lt_val:
    mov     rax, qword ptr [rsp]
    mov     qword ptr [rsp + 8], rax                /* known prefix, zeros after */
    mov     byte ptr [rsp + 8 + r12], r13b          /* candidate at this position */
    lea     ARG1, [rip + sbc_oracle_secret]
    lea     ARG2, [rsp + 8]
    mov     ARG3, 8
    test    dword ptr [rip + v_flags], F_CT
    jz      1f
    CALL(sbc_ct_compare)
    xor     ecx, ecx
    test    eax, eax
    sete    cl                                      /* score 1 only for a full match */
    mov     rax, rcx
    jmp     2f
1:  CALL(sbc_naive_compare)                         /* score = matching prefix length */
2:  cmp     rax, rbp
    jle     3f
    mov     rbp, rax
    mov     r14d, r13d
3:  inc     r13d
    cmp     r13d, 256
    jb      .Lt_val
    mov     byte ptr [rsp + r12], r14b
    inc     r12d
    jmp     .Lt_pos
.Lt_done:
    mov     rax, qword ptr [rsp]
    lea     rcx, [rip + sbc_oracle_secret]
    cmp     rax, qword ptr [rcx]
    je      1f
    EMITC   ST_PASS, R_NOLEAK
    jmp     .Lt_out
1:  EMITC   ST_WARN, R_LEAK
    jmp     .Lt_out
.Lt_idle:
    test    dword ptr [rip + v_flags], F_CT
    jz      2f
    EMITC   ST_PASS, R_OK
    jmp     .Lt_out
2:  EMITC   ST_WARN, R_NAIVE
.Lt_out:
    HEPI    40

/* T_PCR: measure the live artefacts into a PCR and compare with the sealed value.
 * Stack: 0 pcr[32], 32 digest[32] */
h_pcr:
    HPRO    72
    cld
    lea     rdi, [rsp]
    xor     eax, eax
    mov     ecx, 32
    rep stosb
    xor     r12d, r12d
    lea     r13, [rip + sbc_measured]
1:  cmp     r12d, 6
    jae     3f
    mov     rdi, r13
    call    find_file
    test    rax, rax
    jnz     2f
    xor     edx, edx                                /* a missing file measures as empty */
    mov     rax, r13
2:  mov     ARG1, rax
    mov     ARG2, rdx
    lea     ARG3, [rsp + 32]
    CALL(sbc_sha256)
    lea     ARG1, [rsp]
    lea     ARG2, [rsp + 32]
    CALL(sbc_pcr_extend)
    add     r13, 32
    inc     r12d
    jmp     1b
3:  lea     rdi, [rsp]
    mov     rsi, qword ptr [rip + v_trust]
    add     rsi, 64
    mov     edx, 32
    call    cmpmem
    test    eax, eax
    jz      4f
    mov     esi, ST_FAIL
    test    dword ptr [rip + v_flags], F_TPM
    jnz     5f
    mov     esi, ST_WARN                            /* non-strict TPM only warns */
5:  mov     edi, dword ptr [rip + v_curcode]
    mov     edx, R_PCR
    call    emit
    jmp     6f
4:  EMITC   ST_PASS, R_OK
6:  HEPI    72

/* T_LOG: rebuild the PCR from the event log (a text file) and compare */
h_log:
    HPRO    40
    lea     rdi, [rip + sbc_nm_eventlog]
    call    find_file
    test    rax, rax
    jz      .Ll_bad
    mov     rsi, rax
    call    parse_log
    test    eax, eax
    js      .Ll_bad
    mov     r12d, eax                               /* number of digests */
    cld
    lea     rdi, [rsp]
    xor     eax, eax
    mov     ecx, 32
    rep stosb
    xor     r13d, r13d
    lea     r14, [rip + v_logd]
1:  cmp     r13d, r12d
    jae     2f
    lea     ARG1, [rsp]
    mov     ARG2, r14
    CALL(sbc_pcr_extend)
    add     r14, 32
    inc     r13d
    jmp     1b
2:  lea     rdi, [rsp]
    mov     rsi, qword ptr [rip + v_trust]
    add     rsi, 64
    mov     edx, 32
    call    cmpmem
    test    eax, eax
    jz      3f
    mov     edx, R_PCR
    jmp     .Ll_emit_bad
.Ll_bad:
    mov     edx, R_LOG
.Ll_emit_bad:
    mov     esi, ST_FAIL
    test    dword ptr [rip + v_flags], F_TPM
    jnz     4f
    mov     esi, ST_WARN
4:  mov     edi, dword ptr [rip + v_curcode]
    call    emit
    jmp     .Ll_out
3:  EMITC   ST_PASS, R_OK
.Ll_out:
    HEPI    40

/* T_MERKLE: dm-verity - rebuild the Merkle root of the root filesystem */
h_merkle:
    HPRO    40
    test    dword ptr [rip + v_flags], F_DMV
    jnz     1f
    EMITC   ST_WARN, R_DMVOFF
    jmp     .Lm_out
1:  lea     rdi, [rip + sbc_nm_rootfs]
    call    find_file
    test    rax, rax
    jnz     2f
    xor     edx, edx
    lea     rax, [rip + sbc_nm_rootfs]
2:  mov     ARG1, rax
    mov     ARG2, rdx
    lea     ARG3, [rsp]
    CALL(sbc_merkle_root)
    test    eax, eax
    jnz     .Lm_big
    lea     rdi, [rsp]
    mov     rsi, qword ptr [rip + v_trust]
    add     rsi, 32
    mov     edx, 32
    call    cmpmem
    test    eax, eax
    jnz     3f
    EMITC   ST_PASS, R_OK
    jmp     .Lm_out
3:  EMITC   ST_FAIL, R_MERKLE
    jmp     .Lm_out
.Lm_big:
    EMITC   ST_FAIL, R_BIG
.Lm_out:
    HEPI    40

/* T_ROOTFS: the root filesystem image must be a non-empty multiple of 1024 bytes */
h_rootfs:
    HPRO    8
    lea     rdi, [rip + sbc_nm_rootfs]
    call    find_file
    test    rax, rax
    jz      1f
    test    edx, 1023
    jnz     1f
    test    rdx, rdx
    jz      1f
    EMITC   ST_PASS, R_OK
    jmp     2f
1:  EMITC   ST_FAIL, R_BADROOT
2:  HEPI    8

/* T_MODS: every "modules/*.ko" file must be authenticated */
h_mods:
    HPRO    8
    call    dir_info
    test    ecx, ecx
    jz      .Lmo_out
    mov     r12d, ecx
    mov     r13, rax
.Lmo_loop:
    test    r12d, r12d
    jz      .Lmo_out
    movabs  rax, 0x2F73656C75646F6D                 /* "modules/" */
    cmp     qword ptr [r13], rax
    jne     .Lmo_next
    xor     ecx, ecx
1:  cmp     ecx, 32
    jae     2f
    cmp     byte ptr [r13 + rcx], 0
    je      2f
    inc     ecx
    jmp     1b
2:  cmp     ecx, 12                                 /* "modules/x.ko" */
    jb      .Lmo_next
    cmp     byte ptr [r13 + rcx - 1], 'o'
    jne     .Lmo_next
    cmp     byte ptr [r13 + rcx - 2], 'k'
    jne     .Lmo_next
    cmp     byte ptr [r13 + rcx - 3], '.'
    jne     .Lmo_next
    mov     rdi, r13
    lea     rsi, [rbx + 40]
    lea     rdx, [rbx + 64]
    xor     ecx, ecx
    call    mac_core
.Lmo_next:
    add     r13, 64
    dec     r12d
    jmp     .Lmo_loop
.Lmo_out:
    HEPI    8

/* T_PASS: informational check that always passes (properties modelled elsewhere) */
h_pass:
    EMITC   ST_PASS, R_OK
    ret

/* jump table: position independent 32-bit offsets, indexed by the check type */
.balign 4
.Ljt:
    .long   h_gold - .Ljt           /* 0  T_GOLD   */
    .long   h_mac - .Ljt            /* 1  T_MAC    */
    .long   h_khdr - .Ljt           /* 2  T_KHDR   */
    .long   h_ram - .Ljt            /* 3  T_RAM    */
    .long   h_iommu - .Ljt          /* 4  T_IOMMU  */
    .long   h_timing - .Ljt         /* 5  T_TIMING */
    .long   h_pcr - .Ljt            /* 6  T_PCR    */
    .long   h_log - .Ljt            /* 7  T_LOG    */
    .long   h_merkle - .Ljt         /* 8  T_MERKLE */
    .long   h_rootfs - .Ljt         /* 9  T_ROOTFS */
    .long   h_mods - .Ljt           /* 10 T_MODS   */
    .long   h_pass - .Ljt           /* 11 T_PASS   */

/* ===========================================================================
 * sbc_verify_boot(ctx) - the engine
 *   r12 = stage number, r13 = 1 once a stage has failed, rbx = descriptor
 * ========================================================================= */
FUNC(sbc_verify_boot)
    PUSH8
    sub     rsp, 8
    mov     rax, ARG1
    mov     rcx, qword ptr [rax]
    mov     qword ptr [rip + v_image], rcx
    mov     rcx, qword ptr [rax + 8]
    mov     qword ptr [rip + v_imglen], rcx
    mov     rcx, qword ptr [rax + 16]
    mov     qword ptr [rip + v_trust], rcx
    mov     rcx, qword ptr [rax + 24]
    mov     qword ptr [rip + v_tlen], rcx
    mov     rdi, qword ptr [rax + 32]
    mov     qword ptr [rip + v_report], rdi
    cld
    xor     eax, eax
    mov     ecx, 1024
    rep stosb                                       /* clear the report */
    mov     rdi, qword ptr [rip + v_report]
    mov     dword ptr [rdi], 0x31545052             /* "RPT1" */
    mov     dword ptr [rdi + 8], 0xFFFFFFFF         /* no halted stage yet */
    /* ---- validate the trust block (fail closed on any inconsistency) ---- */
    mov     rsi, qword ptr [rip + v_trust]
    mov     rcx, qword ptr [rip + v_tlen]
    cmp     rcx, 96
    jb      .Lv_input
    cmp     dword ptr [rsi], 0x31544253             /* "SBT1" */
    jne     .Lv_input
    mov     eax, dword ptr [rsi + 16]
    mov     edx, dword ptr [rsi + 20]
    mov     r8d, dword ptr [rsi + 24]
    cmp     eax, 64
    ja      .Lv_input
    cmp     edx, 64
    ja      .Lv_input
    cmp     r8d, 256
    ja      .Lv_input
    mov     dword ptr [rip + v_nkeys], eax
    mov     dword ptr [rip + v_ngold], edx
    mov     dword ptr [rip + v_nnonce], r8d
    shl     rax, 6
    shl     rdx, 6
    shl     r8, 3
    lea     r9, [rsi + 96]
    mov     qword ptr [rip + v_keys], r9
    add     r9, rax
    mov     qword ptr [rip + v_gold], r9
    add     r9, rdx
    mov     qword ptr [rip + v_nonces], r9
    add     r9, r8
    mov     r10, rsi
    add     r10, rcx                                /* end of the trust block */
    cmp     r9, r10
    ja      .Lv_input
    mov     eax, dword ptr [rsi + 4]
    mov     dword ptr [rip + v_flags], eax
    mov     eax, dword ptr [rsi + 8]
    mov     dword ptr [rip + v_counter], eax
    mov     eax, dword ptr [rsi + 12]
    mov     dword ptr [rip + v_aflags], eax
    /* ---- stage loop ---- */
    xor     r12d, r12d
    xor     r13d, r13d
.Lv_stage:
    cmp     r12d, 14
    jae     .Lv_end
    mov     rdi, qword ptr [rip + v_report]
    lea     rdi, [rdi + 32 + r12*4]                 /* this stage's record */
    test    r13d, r13d
    jz      1f
    mov     byte ptr [rdi], ST_SKIP                 /* an earlier stage halted the boot */
    jmp     .Lv_nextstage
1:  mov     qword ptr [rip + v_stage], r12
    mov     qword ptr [rip + v_worst], 0
    mov     dword ptr [rip + v_nfail], 0
    mov     dword ptr [rip + v_nwarn], 0
    mov     dword ptr [rip + v_first], 0
    lea     rbx, [rip + sbc_desc_table]
.Lv_desc:
    cmp     byte ptr [rbx], 0xFF                    /* end of table */
    je      .Lv_stagedone
    movzx   eax, byte ptr [rbx]
    cmp     eax, r12d
    jne     .Lv_dnext
    movzx   eax, byte ptr [rbx + 2]
    mov     dword ptr [rip + v_curcode], eax
    movzx   eax, byte ptr [rbx + 1]                 /* check type -> jump table */
    lea     rdx, [rip + .Ljt]
    movsxd  rax, dword ptr [rdx + rax*4]
    add     rax, rdx
    call    rax
.Lv_dnext:
    add     rbx, 88
    jmp     .Lv_desc
.Lv_stagedone:
    mov     rax, qword ptr [rip + v_worst]
    test    rax, rax
    jnz     2f
    mov     eax, ST_PASS                            /* a stage without checks passes */
2:  cmp     eax, ST_WARN
    jne     3f
    test    dword ptr [rip + v_flags], F_FOW
    jz      3f
    mov     eax, ST_FAIL                            /* warnings treated as failures */
3:  mov     rdi, qword ptr [rip + v_report]
    lea     rdi, [rdi + 32 + r12*4]
    mov     byte ptr [rdi], al
    mov     ecx, dword ptr [rip + v_nfail]
    mov     byte ptr [rdi + 1], cl
    mov     ecx, dword ptr [rip + v_nwarn]
    mov     byte ptr [rdi + 2], cl
    mov     ecx, dword ptr [rip + v_first]
    mov     byte ptr [rdi + 3], cl
    cmp     eax, ST_WARN
    jne     4f
    mov     rdx, qword ptr [rip + v_report]
    inc     dword ptr [rdx + 20]
4:  cmp     eax, ST_FAIL
    jne     .Lv_nextstage
    mov     r13d, 1
    mov     rdx, qword ptr [rip + v_report]
    mov     dword ptr [rdx + 8], r12d               /* halted stage */
.Lv_nextstage:
    inc     r12d
    jmp     .Lv_stage
.Lv_end:
    mov     rdx, qword ptr [rip + v_report]
    mov     eax, 1
    sub     eax, r13d
    mov     dword ptr [rdx + 12], eax               /* trusted = 1 - halted */
    xor     eax, eax
    jmp     .Lv_ret
.Lv_input:                                          /* unusable input: halted at stage 0 */
    mov     rdx, qword ptr [rip + v_report]
    mov     dword ptr [rdx + 4], 1
    mov     dword ptr [rdx + 8], 0
    mov     qword ptr [rip + v_stage], 0
    mov     qword ptr [rip + v_worst], 0
    mov     dword ptr [rip + v_nfail], 0
    mov     dword ptr [rip + v_first], 0
    EMIT    0, ST_FAIL, R_INPUT
    mov     rdx, qword ptr [rip + v_report]
    mov     byte ptr [rdx + 32], ST_FAIL
    mov     dword ptr [rdx + 12], 0
    mov     eax, -1
.Lv_ret:
    add     rsp, 8
    POP8
    ret
ENDF(sbc_verify_boot)

/* ===========================================================================
 * tables
 * ========================================================================= */
RODATA
sbc_mac_prefix: .ascii "SBC-MAC1"
                .byte 0
sbc_oracle_secret: .byte 0x53, 0xA7, 0x1C, 0xE4, 0x9B, 0x02, 0xD8, 0x6F

.macro NAMEFIELD str, size
.Lnf\@s:
    .ascii "\str"
.Lnf\@e:
    .fill \size - (.Lnf\@e - .Lnf\@s), 1, 0
.endm

sbc_nm_eventlog: NAMEFIELD "tpm.eventlog", 32
sbc_nm_rootfs:   NAMEFIELD "rootfs.img", 32
/* artefacts measured into the PCR, in boot order */
sbc_measured:
    NAMEFIELD "firmware.bin", 32
    NAMEFIELD "stage1.bin", 32
    NAMEFIELD "shim.efi", 32
    NAMEFIELD "grub.efi", 32
    NAMEFIELD "grub.cfg", 32
    NAMEFIELD "vmlinuz", 32

/* check types */
.equ T_GOLD, 0
.equ T_MAC, 1
.equ T_KHDR, 2
.equ T_RAM, 3
.equ T_IOMMU, 4
.equ T_TIMING, 5
.equ T_PCR, 6
.equ T_LOG, 7
.equ T_MERKLE, 8
.equ T_ROOTFS, 9
.equ T_MODS, 10
.equ T_PASS, 11

/* one descriptor = 88 bytes: stage, type, code, aux, 4 pad, name[32], signer1[24], signer2[24] */
.macro DESC stage, type, code, aux, name, s1, s2
    .byte \stage, \type, \code, \aux
    .long 0
    NAMEFIELD "\name", 32
    NAMEFIELD "\s1", 24
    NAMEFIELD "\s2", 24
.endm

.balign 8
sbc_desc_table:
    DESC 0, T_GOLD,   1, 0, "microcode.bin", "", ""
    DESC 0, T_MAC,    2, 0, "firmware.bin", "firmware_key", ""
    DESC 0, T_GOLD,   3, 0, "acpi.aml", "", ""
    DESC 0, T_RAM,    4, 0, "", "", ""
    DESC 0, T_IOMMU,  5, 0, "", "", ""
    DESC 1, T_MAC,    6, 0, "shim.efi", "firmware_key", "firmware_key_old"
    DESC 2, T_GOLD,   7, 0, "stage1.bin", "", ""
    DESC 2, T_GOLD,   8, 0, "stage2.bin", "", ""
    DESC 2, T_MAC,    9, 0, "grub.efi", "bootloader", ""
    DESC 2, T_MAC,   10, 0, "grubenv", "config_key", ""
    DESC 3, T_MAC,   11, 3, "grub.cfg", "config_key", ""
    DESC 4, T_KHDR,  12, 0, "vmlinuz", "", ""
    DESC 4, T_GOLD,  13, 0, "vmlinuz", "", ""
    DESC 5, T_MAC,   14, 0, "vmlinuz", "kernel", ""
    DESC 5, T_TIMING,24, 0, "", "", ""
    DESC 6, T_MAC,   15, 0, "initrd.img", "initrd_key", ""
    DESC 7, T_PASS,  16, 0, "", "", ""
    DESC 7, T_PASS,  25, 0, "", "", ""
    DESC 8, T_PCR,   17, 0, "", "", ""
    DESC 8, T_LOG,   18, 0, "", "", ""
    DESC 9, T_MERKLE,19, 0, "", "", ""
    DESC 10, T_ROOTFS,20, 0, "", "", ""
    DESC 10, T_PASS, 25, 0, "", "", ""
    DESC 11, T_MODS, 21, 0, "", "kernel", ""
    DESC 11, T_GOLD, 22, 0, "ksyms.bin", "", ""
    DESC 12, T_PASS, 23, 0, "", "", ""
    .byte 0xFF
    .fill 87, 1, 0

/* ===========================================================================
 * state (not re-entrant: one verification at a time)
 * ========================================================================= */
.bss
.balign 8
v_image:    .space 8
v_imglen:   .space 8
v_trust:    .space 8
v_tlen:     .space 8
v_report:   .space 8
v_keys:     .space 8
v_gold:     .space 8
v_nonces:   .space 8
v_stage:    .space 8
v_worst:    .space 8
v_curcode:  .space 4
v_flags:    .space 4
v_aflags:   .space 4
v_counter:  .space 4
v_nkeys:    .space 4
v_ngold:    .space 4
v_nnonce:   .space 4
v_nfail:    .space 4
v_nwarn:    .space 4
v_first:    .space 4
v_logd:     .space 8 * 32          /* digests parsed from the event log */

NOEXEC
