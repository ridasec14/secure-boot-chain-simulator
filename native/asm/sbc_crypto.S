/*
 * sbc_crypto.S - SHA-256 (one-shot), HMAC-SHA256, PCR extend, Merkle root,
 * engine selection and cycle-counter timing.  Pure assembly, no C.
 *
 * All functions follow the platform calling convention (see sbc_common.h).
 *
 *   void     sbc_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
 *   void     sbc_hmac_sha256(const uint8_t key[32], const uint8_t *msg, size_t len, uint8_t out[32]);
 *   void     sbc_pcr_extend(uint8_t pcr[32], const uint8_t meas[32]);
 *   int      sbc_merkle_root(const uint8_t *data, size_t len, uint8_t out[32]);
 *   int      sbc_set_mode(int mode);      0 = auto, 1 = portable, 2 = SHA-NI
 *   int      sbc_get_mode(void);          effective engine: 1 or 2
 *   int      sbc_has_shani(void);
 *   int      sbc_version(void);
 *   uint64_t sbc_time_ct(a, b, n, iters), sbc_time_naive(a, b, n, iters)   (TSC cycles)
 */
#include "sbc_common.h"
.intel_syntax noprefix

.text

/* ---------------------------------------------------------------------------
 * sbc_version - returns the backend version number (520 = 5.2.0).
 * ------------------------------------------------------------------------- */
FUNC(sbc_version)
    mov     eax, 520
    ret
ENDF(sbc_version)

/* ---------------------------------------------------------------------------
 * sbc_get_mode - which compression function is in use (1 portable, 2 SHA-NI).
 *   mode variable 2 -> 2, 1 -> 1, 0 (auto) -> ask CPUID once and cache the answer
 *   in sbc_shani_cache (CPUID can be slow inside virtual machines).
 * ------------------------------------------------------------------------- */
FUNC(sbc_get_mode)
    mov     eax, dword ptr [rip + sbc_mode_var]
    cmp     eax, 2
    je      .Lgm_ret
    cmp     eax, 1
    je      .Lgm_ret
    mov     eax, dword ptr [rip + sbc_shani_cache]   /* 0 unknown, 1 no, 2 yes */
    test    eax, eax
    jnz     .Lgm_ret
    sub     rsp, 8                                   /* align the stack for the call */
    CALL(sbc_cpuid_features)
    add     rsp, 8
    shr     eax, 2                                   /* bit 2 = SHA-NI -> 0 or 1 */
    and     eax, 1
    inc     eax                                      /* 1 = portable, 2 = SHA-NI */
    mov     dword ptr [rip + sbc_shani_cache], eax
.Lgm_ret:
    ret
ENDF(sbc_get_mode)

/* sbc_has_shani - 1 if the CPU reports the SHA extensions, else 0. */
FUNC(sbc_has_shani)
    sub     rsp, 8
    CALL(sbc_cpuid_features)
    add     rsp, 8
    shr     eax, 2
    and     eax, 1
    ret
ENDF(sbc_has_shani)

/* sbc_set_mode(mode) - 0 ok, -1 if mode > 2 or SHA-NI requested but unsupported. */
FUNC(sbc_set_mode)
    mov     eax, ARG1D
    cmp     eax, 2
    ja      .Lsm_bad
    jne     .Lsm_store
    sub     rsp, 8
    CALL(sbc_cpuid_features)
    add     rsp, 8
    test    eax, 4
    jz      .Lsm_bad
    mov     eax, 2
.Lsm_store:
    mov     dword ptr [rip + sbc_mode_var], eax
    xor     eax, eax
    ret
.Lsm_bad:
    mov     eax, -1
    ret
ENDF(sbc_set_mode)

/* ---------------------------------------------------------------------------
 * sbc_compress - internal: picks the compression function.
 *   in : ARG1 = state*, ARG2 = block*     (same contract as sbc_sha256_compress)
 *   The two argument registers are saved on the stack around the call to
 *   sbc_get_mode, then control jumps (tail call) to the chosen routine.
 * ------------------------------------------------------------------------- */
sbc_compress:
    push    ARG1
    push    ARG2
    sub     rsp, 8
    CALL(sbc_get_mode)
    add     rsp, 8
    pop     ARG2
    pop     ARG1
    cmp     eax, 2
    je      sbc_sha256_compress_shani
    jmp     sbc_sha256_compress

/* ---------------------------------------------------------------------------
 * sbc_sha256(data, len, out) - SHA-256 of a memory block (FIPS 180-4).
 *
 *   state  : 8 x 32-bit words at [rsp+0]            (rbx points to it)
 *   tail   : 128-byte buffer at [rsp+32]            (rbp points to it)
 *   r12 = data pointer, r13 = bytes left, r14 = out, r15 = original length
 *
 *   1. state = initial hash values H0..H7
 *   2. compress every complete 64-byte block straight from the input
 *   3. copy the remaining 0..63 bytes into the tail buffer, append 0x80,
 *      zero fill, store the 64-bit big-endian bit length at the end of the
 *      last block (block 56..63 of the first, or of a second padding block)
 *   4. write the state out as big-endian words
 * ------------------------------------------------------------------------- */
FUNC(sbc_sha256)
    PUSH8
    sub     rsp, 168
    mov     r12, ARG1
    mov     r13, ARG2
    mov     r14, ARG3
    mov     r15, ARG2
    lea     rbx, [rsp]
    lea     rbp, [rsp + 32]
    mov     dword ptr [rbx],      0x6a09e667
    mov     dword ptr [rbx + 4],  0xbb67ae85
    mov     dword ptr [rbx + 8],  0x3c6ef372
    mov     dword ptr [rbx + 12], 0xa54ff53a
    mov     dword ptr [rbx + 16], 0x510e527f
    mov     dword ptr [rbx + 20], 0x9b05688c
    mov     dword ptr [rbx + 24], 0x1f83d9ab
    mov     dword ptr [rbx + 28], 0x5be0cd19
.Lsha_full:
    cmp     r13, 64
    jb      .Lsha_tail
    mov     ARG1, rbx
    mov     ARG2, r12
    CALL(sbc_compress)
    add     r12, 64
    sub     r13, 64
    jmp     .Lsha_full
.Lsha_tail:
    cld
    mov     rdi, rbp
    mov     rsi, r12
    mov     rcx, r13
    rep movsb                                       /* copy the leftover bytes */
    mov     byte ptr [rbp + r13], 0x80              /* mandatory 1 bit */
    lea     rdi, [rbp + r13 + 1]
    mov     eax, 64
    mov     edx, 128
    cmp     r13, 56
    cmovae  eax, edx                                /* 2 padding blocks if >= 56 bytes left */
    mov     rcx, rax
    sub     rcx, r13
    dec     rcx                                     /* zero bytes still to write */
    mov     r13, rax                                /* r13 = tail length (64 or 128) */
    xor     eax, eax
    rep stosb
    lea     rax, [r15*8]                            /* message length in bits */
    bswap   rax
    mov     qword ptr [rbp + r13 - 8], rax
    mov     ARG1, rbx
    mov     ARG2, rbp
    CALL(sbc_compress)
    cmp     r13, 128
    jne     .Lsha_out
    mov     ARG1, rbx
    lea     ARG2, [rbp + 64]
    CALL(sbc_compress)
.Lsha_out:
    xor     ecx, ecx
.Lsha_wr:
    mov     eax, dword ptr [rbx + rcx*4]
    bswap   eax                                     /* words are big-endian in the digest */
    mov     dword ptr [r14 + rcx*4], eax
    inc     ecx
    cmp     ecx, 8
    jb      .Lsha_wr
    add     rsp, 168
    POP8
    ret
ENDF(sbc_sha256)

/* ---------------------------------------------------------------------------
 * sbc_hmac_sha256(key32, msg, len, out) - HMAC (RFC 2104) with a 32-byte key.
 *   len must be <= 192.   HMAC = H((K^opad) || H((K^ipad) || msg))
 *   buf1 [rsp+0..255]    ipad block + message
 *   inner[rsp+256..287]  inner digest
 *   buf2 [rsp+288..383]  opad block + inner digest
 * ------------------------------------------------------------------------- */
FUNC(sbc_hmac_sha256)
    PUSH8
    sub     rsp, 392
    mov     r12, ARG1                               /* key */
    mov     r13, ARG2                               /* msg */
    mov     r14, ARG3                               /* msg length */
    mov     r15, ARG4                               /* out */
    lea     rbx, [rsp]
    lea     rbp, [rsp + 256]
    cld
    xor     ecx, ecx
.Lh_ipad:                                           /* first 32 key bytes xor 0x36 */
    movzx   eax, byte ptr [r12 + rcx]
    xor     al, 0x36
    mov     byte ptr [rbx + rcx], al
    inc     ecx
    cmp     ecx, 32
    jb      .Lh_ipad
    lea     rdi, [rbx + 32]                         /* key is zero padded to 64: 0 xor 0x36 */
    mov     eax, 0x36
    mov     ecx, 32
    rep stosb
    lea     rdi, [rbx + 64]
    mov     rsi, r13
    mov     rcx, r14
    rep movsb                                       /* append the message */
    mov     ARG1, rbx
    lea     ARG2, [r14 + 64]
    mov     ARG3, rbp
    CALL(sbc_sha256)                                /* inner digest */
    lea     r13, [rsp + 288]                        /* reuse r13 as buf2 */
    xor     ecx, ecx
.Lh_opad:
    movzx   eax, byte ptr [r12 + rcx]
    xor     al, 0x5c
    mov     byte ptr [r13 + rcx], al
    inc     ecx
    cmp     ecx, 32
    jb      .Lh_opad
    lea     rdi, [r13 + 32]
    mov     eax, 0x5c
    mov     ecx, 32
    rep stosb
    lea     rdi, [r13 + 64]
    mov     rsi, rbp
    mov     ecx, 32
    rep movsb                                       /* append the inner digest */
    mov     ARG1, r13
    mov     ARG2, 96
    mov     ARG3, r15
    CALL(sbc_sha256)
    add     rsp, 392
    POP8
    ret
ENDF(sbc_hmac_sha256)

/* ---------------------------------------------------------------------------
 * sbc_pcr_extend(pcr, meas) - TPM style extend: pcr = SHA-256(pcr || meas).
 * ------------------------------------------------------------------------- */
FUNC(sbc_pcr_extend)
    push    rbx
    push    r12
    push    rdi
    push    rsi
    sub     rsp, 72
    mov     r12, ARG1
    mov     rbx, ARG2
    cld
    lea     rdi, [rsp]
    mov     rsi, r12
    mov     ecx, 32
    rep movsb                                       /* old PCR value */
    mov     rsi, rbx
    mov     ecx, 32
    rep movsb                                       /* measurement (rdi continues) */
    lea     ARG1, [rsp]
    mov     ARG2, 64
    mov     ARG3, r12
    CALL(sbc_sha256)
    add     rsp, 72
    pop     rsi
    pop     rdi
    pop     r12
    pop     rbx
    ret
ENDF(sbc_pcr_extend)

/* ---------------------------------------------------------------------------
 * sbc_merkle_root(data, len, out) - dm-verity style Merkle tree.
 *   blocks of 1024 bytes (the last one may be shorter)
 *   leaf = SHA-256(0x00 || block)        node = SHA-256(0x01 || left || right)
 *   an odd level duplicates its last hash.  At most 1024 blocks.
 *   returns 0, or -1 when there are more than 1024 blocks.
 *   r12 data, r13 len, r14 out, r15 block count, rbx index, rbp helper
 * ------------------------------------------------------------------------- */
FUNC(sbc_merkle_root)
    PUSH8
    sub     rsp, 8
    mov     r12, ARG1
    mov     r13, ARG2
    mov     r14, ARG3
    lea     r15, [r13 + 1023]
    shr     r15, 10                                 /* number of blocks */
    test    r15, r15
    jnz     .Lm_some
    lea     ARG1, [rip + sbc_empty_str]             /* no blocks: hash of "empty" */
    mov     ARG2, 5
    mov     ARG3, r14
    CALL(sbc_sha256)
    xor     eax, eax
    jmp     .Lm_done
.Lm_some:
    cmp     r15, 1024
    jbe     .Lm_leaves
    mov     eax, -1
    jmp     .Lm_done
.Lm_leaves:
    cld
    xor     ebx, ebx
.Lm_leaf:
    mov     rax, rbx
    shl     rax, 10                                 /* byte offset of block rbx */
    mov     rbp, r13
    sub     rbp, rax                                /* bytes remaining */
    mov     ecx, 1024
    cmp     rbp, rcx
    cmova   rbp, rcx                                /* block length = min(remaining, 1024) */
    lea     rdi, [rip + sbc_merkle_buf]
    mov     byte ptr [rdi], 0x00                    /* leaf prefix */
    inc     rdi
    lea     rsi, [r12 + rax]
    mov     rcx, rbp
    rep movsb
    lea     ARG1, [rip + sbc_merkle_buf]
    lea     ARG2, [rbp + 1]
    lea     rax, [rip + sbc_merkle_lv]
    mov     rdx, rbx
    shl     rdx, 5
    add     rax, rdx
    mov     ARG3, rax
    CALL(sbc_sha256)
    inc     rbx
    cmp     rbx, r15
    jb      .Lm_leaf
    mov     rbx, r15                                /* rbx = hashes in the current level */
.Lm_level:
    cmp     rbx, 1
    jbe     .Lm_root
    test    bl, 1
    jz      .Lm_even
    lea     rsi, [rip + sbc_merkle_lv]
    mov     rax, rbx
    dec     rax
    shl     rax, 5
    add     rsi, rax                                /* last hash */
    lea     rdi, [rsi + 32]                         /* duplicate it */
    mov     ecx, 32
    rep movsb
    inc     rbx
.Lm_even:
    xor     ebp, ebp                                /* ebp = pair index j */
.Lm_node:
    lea     rdi, [rip + sbc_merkle_buf]
    mov     byte ptr [rdi], 0x01                    /* node prefix */
    inc     rdi
    lea     rsi, [rip + sbc_merkle_lv]
    mov     rax, rbp
    shl     rax, 6                                  /* 2*j hashes * 32 bytes */
    add     rsi, rax
    mov     ecx, 64
    rep movsb                                       /* left and right neighbours */
    lea     ARG1, [rip + sbc_merkle_buf]
    mov     ARG2, 65
    lea     rax, [rip + sbc_merkle_lv]
    mov     rdx, rbp
    shl     rdx, 5
    add     rax, rdx
    mov     ARG3, rax
    CALL(sbc_sha256)
    inc     rbp
    mov     rax, rbx
    shr     rax, 1
    cmp     rbp, rax
    jb      .Lm_node
    shr     rbx, 1
    jmp     .Lm_level
.Lm_root:
    lea     rsi, [rip + sbc_merkle_lv]
    mov     rdi, r14
    mov     ecx, 32
    rep movsb
    xor     eax, eax
.Lm_done:
    add     rsp, 8
    POP8
    ret
ENDF(sbc_merkle_root)

/* ---------------------------------------------------------------------------
 * sbc_time_ct / sbc_time_naive (a, b, n, iters) - CPU cycles (TSC) for `iters`
 * calls of the constant-time / early-exit comparison.  lfence keeps rdtsc from
 * being reordered with the surrounding loop.
 * ------------------------------------------------------------------------- */
.macro TIMEFN name, target
FUNC(\name)
    PUSH8
    sub     rsp, 8
    mov     r12, ARG1
    mov     r13, ARG2
    mov     r14, ARG3
    mov     r15, ARG4
    lfence
    rdtsc
    shl     rdx, 32
    or      rax, rdx
    mov     rbx, rax                                /* start time stamp */
    lfence
    test    r15, r15
    jz      2f
1:
    mov     ARG1, r12
    mov     ARG2, r13
    mov     ARG3, r14
    CALL(\target)
    dec     r15
    jnz     1b
2:
    lfence
    rdtsc
    shl     rdx, 32
    or      rax, rdx
    lfence
    sub     rax, rbx                                /* elapsed cycles */
    add     rsp, 8
    POP8
    ret
ENDF(\name)
.endm
TIMEFN sbc_time_ct, sbc_ct_compare
TIMEFN sbc_time_naive, sbc_naive_compare

/* ---------------------------------------------------------------------------
 * data
 * ------------------------------------------------------------------------- */
.data
.balign 4
sbc_mode_var:    .long 0        /* 0 auto, 1 portable, 2 SHA-NI (set by sbc_set_mode) */
sbc_shani_cache: .long 0        /* 0 unknown, 1 no SHA-NI, 2 SHA-NI present */

RODATA
sbc_empty_str: .ascii "empty"

.bss
.balign 32
sbc_merkle_lv:  .space 32 * 1032      /* hash levels of the Merkle tree */
sbc_merkle_buf: .space 1056           /* leaf / node message buffer */

NOEXEC
