# 9. Security analysis.md

This chapter explains the machine-level design of the assembly code in `native/asm/`: which registers carry
what, how memory is laid out, which instructions are used and why, how the stack is used, and which CPU
operations do the real work.

## 9.1 Target, syntax and calling conventions

* **CPU:** x86-64 (long mode). **Assembler:** GNU `as`, `.intel_syntax noprefix`. Files end in `.S`, so GCC runs
  the C preprocessor first; this allows `#include`, `#ifdef _WIN32` and macros.
* Two calling conventions are supported by one source, selected by macros in `sbc_common.h`:

| | System V AMD64 (Linux) | Microsoft x64 (Windows) |
|---|---|---|
| first four integer arguments | `rdi, rsi, rdx, rcx` | `rcx, rdx, r8, r9` |
| callee-saved registers | `rbx rbp r12-r15` | `rbx rbp rdi rsi r12-r15` (+ `xmm6-xmm15`) |
| caller must reserve | nothing | 32 bytes of *shadow space* before every `call` |
| return value | `rax` | `rax` |

The macros `ARG1..ARG4` name the argument registers and `CALL(fn)` adds the shadow space on Windows, so the
assembly text is written once. Every function pushes the union of the callee-saved registers (`PUSH8`), which
is correct on both systems.

## 9.2 Register usage

| Register | Role in this program |
|---|---|
| `rax` / `eax` | accumulator and return value; bytes being compared; result of `cpuid`, `rdtsc`; syscall number |
| `rbx` | in the engine: pointer to the current check *descriptor*; in `sbc_sha256`: pointer to the 8-word hash state |
| `rcx` | repeat count for `rep movsb` / `rep stosb`; loop counters; 4th argument on System V |
| `rdx` | file sizes, high half of `rdtsc`, remainder of `div`; 3rd argument |
| `rsi`, `rdi` | source / destination of the string instructions (`rep movsb`, `rep stosb`); arguments on System V (callee-saved on Windows, hence always saved) |
| `rbp` | pointer to the key-table entry in `mac_core`, tail buffer in `sbc_sha256`, record size |
| `rsp` | stack pointer; all locals are addressed as `[rsp + offset]` |
| `r8-r11` | scratch (caller-saved on both conventions); `r10/r11` also used by `syscall` / `cpuid` |
| `r12-r15` | long-lived values that must survive `call`s: data pointer, length, output pointer, loop counters |
| `rip` | position-independent data access: `lea rax, [rip + label]`, `mov eax, [rip + variable]` |
| `xmm0-xmm10` | SHA-NI routine: message words, the two state halves, byte-swap mask |
| `eflags` | ZF, CF, SF, OF, PF and DF: set by `cmp`/`test`/`add`, read by `jcc`, `setcc` and `cmovcc`; DF cleared with `cld` before string instructions |

In the SHA-256 compression function the eight working variables a..h live in `eax, ebx, ecx, edx, r8d, r9d,
r10d, r11d`; `r12d-r15d` are temporaries; `rdi` points to the constant table; `esi` is the round counter, so
**the whole 64-round loop runs without touching memory except the message schedule**.

## 9.3 Memory layout

**Program sections**

| Section | Contents |
|---|---|
| `.text` | all code and the position-independent **jump table** (32-bit offsets) |
| `.rodata` / `.rdata` | the 64 SHA-256 round constants (256 bytes), the byte-swap mask, the check-descriptor table (26 rows x 88 bytes), name strings, the oracle secret, report texts |
| `.data` | `sbc_mode_var`, `sbc_shani_cache` (engine selection) |
| `.bss` | engine state variables `v_*`, the Merkle level buffer (33,024 bytes), event-log digests (256 B); standalone program: 1 MiB image buffer, 64 KiB trust buffer, 1 KiB report |

**Data structures in memory** (see the figure in chapter 4): the boot image `SBIMG1` (boot sector, second
stage, header at offset `0x400`, directory of 64-byte entries `name[32] offset size`), the trust block (96-byte
header, key table of 64-byte entries, baseline table of 64-byte entries, nonce list) and the 1024-byte report
(14 stage records of 4 bytes, up to 200 check entries of 4 bytes). All integers are little endian; hash values
inside SHA-256 are big endian (hence `bswap`).

**Descriptor row (88 bytes)**: `stage, type, code, aux, pad[4], name[32], signer1[24], signer2[24]`. The engine
walks the table with `add rbx, 88` and stops at a row whose first byte is `0xFF`.

**Bounds safety.** `dir_info` validates the directory before use (`magic`, `count <= 4096`, `count*64+0x410 <=
image length`), and `find_file` rejects any file whose `offset+size` leaves the image. Every record length is
checked before it is read.

## 9.4 Stack usage

Every function that calls another one keeps the stack **16-byte aligned at each `call`** (required by the
ABIs and by `movdqa`). After the return address (8 bytes) and `PUSH8` (64 bytes) the stack is at 8 (mod 16),
so each frame subtracts a value that is 8 (mod 16): 168, 296, 392, 72, 40 ... bytes.

| Function | Frame | Layout (offsets from `rsp`) |
|---|---|---|
| `sbc_sha256` | 168 B | `0` state (8 words), `32` 128-byte tail buffer holding the padded last block(s) |
| `sbc_sha256_compress` | 256 B | `0..255` message schedule `W[0..63]` |
| `sbc_hmac_sha256` | 392 B | `0` ipad block + message, `256` inner digest, `288` opad block + inner digest |
| `sbc_pcr_extend` | 72 B | `0` old PCR (32) + measurement (32) |
| `mac_core` | 296 B | `0` digest, `32` message (128), `160` computed tag, `192` "name.mac", `224` signer name, `248..280` saved arguments |
| handlers `h_gold`, `h_merkle` ... | 40 B | digest buffers |

Other stack uses: `push/pop` of callee-saved registers in every function; `push ARG1; push ARG2` around the
engine-selection call in `sbc_compress`; the *return addresses* of nested calls (`sbc_verify_boot -> handler ->
mac_core -> sbc_hmac_sha256 -> sbc_sha256 -> sbc_compress`, six levels deep); the Windows shadow space inside
`CALL`. The standalone program starts at `_start` with `rsp` pointing at `argc`; it aligns the stack with
`and rsp, -16` before the first call.

## 9.5 Instructions used

| Group | Instructions | Where and why |
|---|---|---|
| data movement | `mov`, `movzx`, `movsxd`, `movabs`, `lea`, `push`, `pop` | everywhere; `movabs` loads 64-bit magic numbers ("SBIMG1", "SBKERNEL", "modules/"); `lea` does address arithmetic such as `[r14 + rax + 13]` |
| string | `rep movsb`, `rep stosb`, `cld` | copy files into buffers, build messages, clear the report |
| arithmetic | `add`, `sub`, `inc`, `dec`, `imul`, `div` | counters, offsets, `print_dec` |
| logic / bit | `and`, `or`, `xor`, `not`, `test`, `bt`, `shl`, `shr`, `ror`, `bswap` | SHA-256 (`ror`, `shr`, `xor`, `and`, `not`), CPUID feature bits (`bt`), endian conversion (`bswap`) |
| compare / branch | `cmp`, `jmp`, `je/jne`, `jb/jae/ja/jbe`, `js`, `jle`, `loop`-style `dec`+`jnz`, `setcc`, `cmovcc` | all control flow; `cmovae` chooses the 1- or 2-block tail without a branch |
| calls | `call`, `ret`, **indirect `call rax`** | dispatch of check handlers through the jump table |
| SIMD / SHA-NI | `movdqu`, `movdqa`, `pshufb`, `pshufd`, `palignr`, `pblendw`, `paddd`, `sha256rnds2`, `sha256msg1`, `sha256msg2` | hardware SHA-256 (64 rounds in 16 groups of 4) |
| system | `cpuid`, `rdtsc`, `lfence`, `syscall` | CPU features, cycle counting, Linux system calls |

**Jump-table dispatch** (position independent, no relocations):

```
    movzx   eax, byte ptr [rbx + 1]        ; check type of the current descriptor
    lea     rdx, [rip + .Ljt]              ; base of the table
    movsxd  rax, dword ptr [rdx + rax*4]   ; 32-bit signed offset of the handler
    add     rax, rdx                       ; absolute address
    call    rax                            ; run the handler
```

## 9.6 Relevant CPU operations

**SHA-256 round (portable code).** One round computes `T1 = h + Sigma1(e) + Ch(e,f,g) + K[i] + W[i]` and
`T2 = Sigma0(a) + Maj(a,b,c)`. The code does this with rotates (`ror r12d, 6/11/25` for Sigma1, `2/13/22` for
Sigma0), `and/not/xor` for Ch and Maj and 32-bit `add`s, then shifts the eight working registers by one
position with `mov`. The message schedule uses `ror`/`shr`/`xor` and `[rsp + rsi*4 - 60]` style addressing
(scaled index plus displacement). Words are read with `bswap` because the message is big endian.

**SHA-NI.** `sha256rnds2` performs two rounds per instruction; `sha256msg1/msg2` extend the schedule;
`pshufb` with a mask byte-swaps the input; `palignr/pblendw/pshufd` arrange the state as the instruction
expects. The result is about **6.6x faster** than the portable code. The choice is made once through
`cpuid` (leaf 7, EBX bit 29) and cached in `sbc_shani_cache`, because `cpuid` is slow inside virtual machines.

**Constant-time comparison.** `sbc_ct_compare` accumulates `acc |= a[i] ^ b[i]` over *all* bytes with no
data-dependent branch, then turns "zero or non-zero" into 0 or 1 without a branch:
`add eax, 255 ; shr eax, 8` (0 + 255 = 255 -> 0; 1..255 + 255 = 256..510 -> 1). The early-exit version
(`sbc_naive_compare`, used only as a victim) stops at the first different byte, so its running time and
return value leak how many bytes were right. `h_timing` really performs the attack on both functions: 8
positions x 256 candidate bytes, choosing the candidate with the highest return value.

**HMAC and padding.** `rep stosb` fills the key pads with `0x36` / `0x5c`; `rep movsb` appends the message.
SHA-256 padding stores the message length in bits big endian with `lea rax,[r15*8] ; bswap rax`.

**Merkle tree.** Leaf = SHA-256(`0x00` || block), node = SHA-256(`0x01` || left || right); an odd level
duplicates its last hash; levels are halved in place with `shr rbx, 1`.

**CPUID and RDTSC.** `cpuid` leaf 1 (ECX bits 9, 19) and leaf 7 (EBX bits 5, 29) report SSSE3, SSE4.1, AVX2
and SHA-NI. `lfence ; rdtsc` ... `lfence ; rdtsc` measures cycles of `iters` comparisons without reordering;
the measured early-exit time grows with the number of matching bytes while the constant-time time stays flat.

**System calls (standalone program).** `syscall` with the number in `rax` and arguments in `rdi, rsi, rdx`:
`open` (2), `read` (0), `close` (3), `write` (1), `exit` (60). The kernel destroys `rcx` and `r11`, so no live
value is kept there across a `syscall`.

**Endianness and addressing.** The image format is little endian, SHA-256 is big endian; `bswap` converts.
Addresses are formed as `[base + index*scale + displacement]` with scale 1, 4 or 8; larger multiplies use
`shl`.

## 9.7 Annotated example: authenticating one file (`mac_core`)

1. `find_file(name)` scans the 64-byte directory entries comparing four 8-byte words of the 32-byte name.
2. The name `<file>.mac` is built in a stack buffer with `rep stosb` / `rep movsb` and
   `mov dword ptr [rdi], 0x63616D2E` (the bytes ".mac").
3. The record is parsed: magic `MAC1` (`cmp dword ptr [r14], 0x3143414D`), key-name length, nonce, version, tag;
   every length is bounds-checked against the record size.
4. The signer must equal one of the two allowed signer names (`eq24` compares 3 quadwords).
5. The key table is searched; no entry means *no trust anchor* and the check fails.
6. `sbc_sha256(file)` -> digest; the message `"SBC-MAC1\0" || name || 0 || nonce || version || digest` is
   assembled; `sbc_hmac_sha256` computes the tag with the key's secret.
7. `cmpmem` compares the tags (constant time unless the configuration says otherwise).
8. The result is written with `emit`; then revocation, replay (scan of the nonce list with `cmp r8, [rcx]`)
   and rollback (`cmp r8d, [v_counter]`) are evaluated.
