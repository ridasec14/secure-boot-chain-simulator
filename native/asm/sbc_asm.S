/*
 * sbc_asm.S - x86-64 assembly backend for Secure Boot Chain Simulator v5.0
 *
 * GNU assembler, Intel syntax. Run through the C preprocessor (.S) so one
 * source builds for Windows x64 (MinGW-w64) and Linux System V.
 *
 * Exported functions:
 *   int      sbc_ct_compare(const uint8_t *a, const uint8_t *b, size_t n);
 *   size_t   sbc_naive_compare(const uint8_t *a, const uint8_t *b, size_t n);
 *   uint32_t sbc_fletcher16(const uint8_t *data, size_t len);
 *   uint32_t sbc_cpuid_features(void);
 *   void     sbc_sha256_compress(uint32_t state[8], const uint8_t block[64]);
 *   void     sbc_sha256_compress_shani(uint32_t state[8], const uint8_t block[64]);
 */
#include "sbc_common.h"
.intel_syntax noprefix

.text

/* int sbc_ct_compare(a, b, n): 0 if equal, 1 otherwise. No early exit and
 * no data-dependent branch: the loop runs exactly n times. */
FUNC(sbc_ct_compare)
    xor     eax, eax
    test    ARG3, ARG3
    jz      2f
1:
    mov     r10b, byte ptr [ARG1]
    xor     r10b, byte ptr [ARG2]
    or      al, r10b
    inc     ARG1
    inc     ARG2
    dec     ARG3
    jnz     1b
2:
    add     eax, 255            /* 0 -> 255, 1..255 -> 256..510 */
    shr     eax, 8              /* 0 -> 0, others -> 1 (branch free) */
    ret
ENDF(sbc_ct_compare)

/* size_t sbc_naive_compare(a, b, n): returns the number of leading bytes
 * that match. It exits at the first mismatch, so its running time (and its
 * return value) leaks the position of the first difference. It exists to be
 * attacked in the reverse engineering lab (level 3). */
FUNC(sbc_naive_compare)
    xor     eax, eax
1:
    cmp     rax, ARG3
    jae     2f
    mov     r10b, byte ptr [ARG1 + rax]
    cmp     r10b, byte ptr [ARG2 + rax]
    jne     2f
    inc     rax
    jmp     1b
2:
    ret
ENDF(sbc_naive_compare)

/* uint32_t sbc_fletcher16(data, len): Fletcher-16, (sum2 << 8) | sum1. */
FUNC(sbc_fletcher16)
    xor     eax, eax            /* sum1 */
    xor     r10d, r10d          /* sum2 */
    test    ARG2, ARG2
    jz      4f
1:
    movzx   r11d, byte ptr [ARG1]
    add     eax, r11d
    cmp     eax, 255
    jb      2f
    sub     eax, 255
2:
    add     r10d, eax
    cmp     r10d, 255
    jb      3f
    sub     r10d, 255
3:
    inc     ARG1
    dec     ARG2
    jnz     1b
4:
    shl     r10d, 8
    or      eax, r10d
    ret
ENDF(sbc_fletcher16)

/* uint32_t sbc_cpuid_features(void): bit0 SSE4.1, bit1 AVX2, bit2 SHA-NI,
 * bit3 SSSE3, as reported by CPUID. */
FUNC(sbc_cpuid_features)
    push    rbx
    xor     r10d, r10d
    xor     eax, eax
    xor     ecx, ecx
    cpuid
    mov     r11d, eax           /* highest basic leaf */
    mov     eax, 1
    xor     ecx, ecx
    cpuid
    bt      ecx, 19
    jnc     1f
    or      r10d, 1
1:
    bt      ecx, 9
    jnc     2f
    or      r10d, 8
2:
    cmp     r11d, 7
    jb      4f
    mov     eax, 7
    xor     ecx, ecx
    cpuid
    bt      ebx, 5
    jnc     3f
    or      r10d, 2
3:
    bt      ebx, 29
    jnc     4f
    or      r10d, 4
4:
    mov     eax, r10d
    pop     rbx
    ret
ENDF(sbc_cpuid_features)

/* void sbc_sha256_compress(uint32_t state[8], const uint8_t block[64])
 * One SHA-256 compression (FIPS 180-4). The message schedule lives on the
 * stack. rbx, rbp, rdi, rsi and r12-r15 are saved because they are
 * callee-saved on at least one of the two supported ABIs. */
FUNC(sbc_sha256_compress)
    push    rbx
    push    rbp
    push    rdi
    push    rsi
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 256
    mov     rbp, ARG1           /* state pointer */
    mov     r12, ARG2           /* block pointer */

    /* W[0..15] = big-endian words of the block */
    xor     esi, esi
1:
    mov     eax, dword ptr [r12 + rsi*4]
    bswap   eax
    mov     dword ptr [rsp + rsi*4], eax
    inc     esi
    cmp     esi, 16
    jb      1b

    /* W[16..63] */
    mov     esi, 16
2:
    mov     eax, dword ptr [rsp + rsi*4 - 60]
    mov     ebx, eax
    ror     eax, 7
    mov     ecx, ebx
    ror     ecx, 18
    xor     eax, ecx
    shr     ebx, 3
    xor     eax, ebx            /* sigma0 */
    mov     ecx, dword ptr [rsp + rsi*4 - 8]
    mov     edx, ecx
    ror     ecx, 17
    mov     ebx, edx
    ror     ebx, 19
    xor     ecx, ebx
    shr     edx, 10
    xor     ecx, edx            /* sigma1 */
    add     eax, ecx
    add     eax, dword ptr [rsp + rsi*4 - 64]
    add     eax, dword ptr [rsp + rsi*4 - 28]
    mov     dword ptr [rsp + rsi*4], eax
    inc     esi
    cmp     esi, 64
    jb      2b

    /* a..h = state */
    mov     eax,  dword ptr [rbp]
    mov     ebx,  dword ptr [rbp + 4]
    mov     ecx,  dword ptr [rbp + 8]
    mov     edx,  dword ptr [rbp + 12]
    mov     r8d,  dword ptr [rbp + 16]
    mov     r9d,  dword ptr [rbp + 20]
    mov     r10d, dword ptr [rbp + 24]
    mov     r11d, dword ptr [rbp + 28]
    lea     rdi, [rip + sbc_k256]
    xor     esi, esi

3:  /* 64 rounds */
    mov     r12d, r8d
    ror     r12d, 6
    mov     r13d, r8d
    ror     r13d, 11
    xor     r12d, r13d
    mov     r13d, r8d
    ror     r13d, 25
    xor     r12d, r13d          /* Sigma1(e) */
    mov     r13d, r8d
    and     r13d, r9d
    mov     r14d, r8d
    not     r14d
    and     r14d, r10d
    xor     r13d, r14d          /* Ch(e,f,g) */
    add     r12d, r13d
    add     r12d, r11d
    add     r12d, dword ptr [rdi + rsi*4]
    add     r12d, dword ptr [rsp + rsi*4]   /* t1 */
    mov     r13d, eax
    ror     r13d, 2
    mov     r14d, eax
    ror     r14d, 13
    xor     r13d, r14d
    mov     r14d, eax
    ror     r14d, 22
    xor     r13d, r14d          /* Sigma0(a) */
    mov     r14d, eax
    and     r14d, ebx
    mov     r15d, eax
    and     r15d, ecx
    xor     r14d, r15d
    mov     r15d, ebx
    and     r15d, ecx
    xor     r14d, r15d          /* Maj(a,b,c) */
    add     r13d, r14d          /* t2 */
    mov     r11d, r10d
    mov     r10d, r9d
    mov     r9d, r8d
    mov     r8d, edx
    add     r8d, r12d
    mov     edx, ecx
    mov     ecx, ebx
    mov     ebx, eax
    mov     eax, r12d
    add     eax, r13d
    inc     esi
    cmp     esi, 64
    jb      3b

    add     dword ptr [rbp],      eax
    add     dword ptr [rbp + 4],  ebx
    add     dword ptr [rbp + 8],  ecx
    add     dword ptr [rbp + 12], edx
    add     dword ptr [rbp + 16], r8d
    add     dword ptr [rbp + 20], r9d
    add     dword ptr [rbp + 24], r10d
    add     dword ptr [rbp + 28], r11d

    add     rsp, 256
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rsi
    pop     rdi
    pop     rbp
    pop     rbx
    ret
ENDF(sbc_sha256_compress)

/* void sbc_sha256_compress_shani(uint32_t state[8], const uint8_t block[64])
 * SHA-256 compression with the Intel SHA extensions (SHA-NI). Same contract as
 * sbc_sha256_compress. Only call it when sbc_cpuid_features() reports bit 2.
 * xmm6-xmm10 are callee-saved on Windows x64, so they are saved there. */
FUNC(sbc_sha256_compress_shani)
#ifdef _WIN32
    sub     rsp, 88
    movdqu  xmmword ptr [rsp + 0], xmm6
    movdqu  xmmword ptr [rsp + 16], xmm7
    movdqu  xmmword ptr [rsp + 32], xmm8
    movdqu  xmmword ptr [rsp + 48], xmm9
    movdqu  xmmword ptr [rsp + 64], xmm10
#endif
    movdqa  xmm8, xmmword ptr [rip + sbc_bswap_mask]
    movdqu  xmm3, xmmword ptr [ARG1]
    movdqu  xmm1, xmmword ptr [ARG1 + 16]
    pshufd  xmm3, xmm3, 0xb1
    pshufd  xmm1, xmm1, 0x1b
    movdqa  xmm2, xmm3
    palignr xmm2, xmm1, 8            /* xmm2 = ABEF */
    pblendw xmm1, xmm3, 0xf0         /* xmm1 = CDGH */
    movdqa  xmm9, xmm2
    movdqa  xmm10, xmm1
    movdqu  xmm4, xmmword ptr [ARG2 + 0]
    pshufb  xmm4, xmm8
    movdqu  xmm5, xmmword ptr [ARG2 + 16]
    pshufb  xmm5, xmm8
    movdqu  xmm6, xmmword ptr [ARG2 + 32]
    pshufb  xmm6, xmm8
    movdqu  xmm7, xmmword ptr [ARG2 + 48]
    pshufb  xmm7, xmm8
    /* rounds 0-3 */
    movdqa  xmm0, xmm4
    paddd   xmm0, xmmword ptr [rip + sbc_k256 + 0]
    sha256rnds2 xmm1, xmm2
    pshufd  xmm0, xmm0, 0x0e
    sha256rnds2 xmm2, xmm1
    /* rounds 4-7 */
    movdqa  xmm0, xmm5
    paddd   xmm0, xmmword ptr [rip + sbc_k256 + 16]
    sha256rnds2 xmm1, xmm2
    pshufd  xmm0, xmm0, 0x0e
    sha256rnds2 xmm2, xmm1
    sha256msg1 xmm4, xmm5
    /* rounds 8-11 */
    movdqa  xmm0, xmm6
    paddd   xmm0, xmmword ptr [rip + sbc_k256 + 32]
    sha256rnds2 xmm1, xmm2
    pshufd  xmm0, xmm0, 0x0e
    sha256rnds2 xmm2, xmm1
    sha256msg1 xmm5, xmm6
    /* rounds 12-15 */
    movdqa  xmm0, xmm7
    paddd   xmm0, xmmword ptr [rip + sbc_k256 + 48]
    sha256rnds2 xmm1, xmm2
    pshufd  xmm0, xmm0, 0x0e
    sha256rnds2 xmm2, xmm1
    movdqa  xmm3, xmm7
    palignr xmm3, xmm6, 4
    paddd   xmm4, xmm3
    sha256msg2 xmm4, xmm7
    sha256msg1 xmm6, xmm7
    /* rounds 16-19 */
    movdqa  xmm0, xmm4
    paddd   xmm0, xmmword ptr [rip + sbc_k256 + 64]
    sha256rnds2 xmm1, xmm2
    pshufd  xmm0, xmm0, 0x0e
    sha256rnds2 xmm2, xmm1
    movdqa  xmm3, xmm4
    palignr xmm3, xmm7, 4
    paddd   xmm5, xmm3
    sha256msg2 xmm5, xmm4
    sha256msg1 xmm7, xmm4
    /* rounds 20-23 */
    movdqa  xmm0, xmm5
    paddd   xmm0, xmmword ptr [rip + sbc_k256 + 80]
    sha256rnds2 xmm1, xmm2
    pshufd  xmm0, xmm0, 0x0e
    sha256rnds2 xmm2, xmm1
    movdqa  xmm3, xmm5
    palignr xmm3, xmm4, 4
    paddd   xmm6, xmm3
    sha256msg2 xmm6, xmm5
    sha256msg1 xmm4, xmm5
    /* rounds 24-27 */
    movdqa  xmm0, xmm6
    paddd   xmm0, xmmword ptr [rip + sbc_k256 + 96]
    sha256rnds2 xmm1, xmm2
    pshufd  xmm0, xmm0, 0x0e
    sha256rnds2 xmm2, xmm1
    movdqa  xmm3, xmm6
    palignr xmm3, xmm5, 4
    paddd   xmm7, xmm3
    sha256msg2 xmm7, xmm6
    sha256msg1 xmm5, xmm6
    /* rounds 28-31 */
    movdqa  xmm0, xmm7
    paddd   xmm0, xmmword ptr [rip + sbc_k256 + 112]
    sha256rnds2 xmm1, xmm2
    pshufd  xmm0, xmm0, 0x0e
    sha256rnds2 xmm2, xmm1
    movdqa  xmm3, xmm7
    palignr xmm3, xmm6, 4
    paddd   xmm4, xmm3
    sha256msg2 xmm4, xmm7
    sha256msg1 xmm6, xmm7
    /* rounds 32-35 */
    movdqa  xmm0, xmm4
    paddd   xmm0, xmmword ptr [rip + sbc_k256 + 128]
    sha256rnds2 xmm1, xmm2
    pshufd  xmm0, xmm0, 0x0e
    sha256rnds2 xmm2, xmm1
    movdqa  xmm3, xmm4
    palignr xmm3, xmm7, 4
    paddd   xmm5, xmm3
    sha256msg2 xmm5, xmm4
    sha256msg1 xmm7, xmm4
    /* rounds 36-39 */
    movdqa  xmm0, xmm5
    paddd   xmm0, xmmword ptr [rip + sbc_k256 + 144]
    sha256rnds2 xmm1, xmm2
    pshufd  xmm0, xmm0, 0x0e
    sha256rnds2 xmm2, xmm1
    movdqa  xmm3, xmm5
    palignr xmm3, xmm4, 4
    paddd   xmm6, xmm3
    sha256msg2 xmm6, xmm5
    sha256msg1 xmm4, xmm5
    /* rounds 40-43 */
    movdqa  xmm0, xmm6
    paddd   xmm0, xmmword ptr [rip + sbc_k256 + 160]
    sha256rnds2 xmm1, xmm2
    pshufd  xmm0, xmm0, 0x0e
    sha256rnds2 xmm2, xmm1
    movdqa  xmm3, xmm6
    palignr xmm3, xmm5, 4
    paddd   xmm7, xmm3
    sha256msg2 xmm7, xmm6
    sha256msg1 xmm5, xmm6
    /* rounds 44-47 */
    movdqa  xmm0, xmm7
    paddd   xmm0, xmmword ptr [rip + sbc_k256 + 176]
    sha256rnds2 xmm1, xmm2
    pshufd  xmm0, xmm0, 0x0e
    sha256rnds2 xmm2, xmm1
    movdqa  xmm3, xmm7
    palignr xmm3, xmm6, 4
    paddd   xmm4, xmm3
    sha256msg2 xmm4, xmm7
    sha256msg1 xmm6, xmm7
    /* rounds 48-51 */
    movdqa  xmm0, xmm4
    paddd   xmm0, xmmword ptr [rip + sbc_k256 + 192]
    sha256rnds2 xmm1, xmm2
    pshufd  xmm0, xmm0, 0x0e
    sha256rnds2 xmm2, xmm1
    movdqa  xmm3, xmm4
    palignr xmm3, xmm7, 4
    paddd   xmm5, xmm3
    sha256msg2 xmm5, xmm4
    sha256msg1 xmm7, xmm4
    /* rounds 52-55 */
    movdqa  xmm0, xmm5
    paddd   xmm0, xmmword ptr [rip + sbc_k256 + 208]
    sha256rnds2 xmm1, xmm2
    pshufd  xmm0, xmm0, 0x0e
    sha256rnds2 xmm2, xmm1
    movdqa  xmm3, xmm5
    palignr xmm3, xmm4, 4
    paddd   xmm6, xmm3
    sha256msg2 xmm6, xmm5
    /* rounds 56-59 */
    movdqa  xmm0, xmm6
    paddd   xmm0, xmmword ptr [rip + sbc_k256 + 224]
    sha256rnds2 xmm1, xmm2
    pshufd  xmm0, xmm0, 0x0e
    sha256rnds2 xmm2, xmm1
    movdqa  xmm3, xmm6
    palignr xmm3, xmm5, 4
    paddd   xmm7, xmm3
    sha256msg2 xmm7, xmm6
    /* rounds 60-63 */
    movdqa  xmm0, xmm7
    paddd   xmm0, xmmword ptr [rip + sbc_k256 + 240]
    sha256rnds2 xmm1, xmm2
    pshufd  xmm0, xmm0, 0x0e
    sha256rnds2 xmm2, xmm1
    paddd   xmm2, xmm9
    paddd   xmm1, xmm10
    pshufd  xmm3, xmm2, 0x1b
    pshufd  xmm1, xmm1, 0xb1
    movdqa  xmm2, xmm3
    pblendw xmm2, xmm1, 0xf0
    palignr xmm1, xmm3, 8
    movdqu  xmmword ptr [ARG1], xmm2
    movdqu  xmmword ptr [ARG1 + 16], xmm1
#ifdef _WIN32
    movdqu  xmm6, xmmword ptr [rsp + 0]
    movdqu  xmm7, xmmword ptr [rsp + 16]
    movdqu  xmm8, xmmword ptr [rsp + 32]
    movdqu  xmm9, xmmword ptr [rsp + 48]
    movdqu  xmm10, xmmword ptr [rsp + 64]
    add     rsp, 88
#endif
    ret
ENDF(sbc_sha256_compress_shani)


RODATA
.balign 16
sbc_bswap_mask:
    .byte 3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12
.balign 16
sbc_k256:
    .long 0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5
    .long 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174
    .long 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da
    .long 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967
    .long 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85
    .long 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070
    .long 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3
    .long 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2

NOEXEC
