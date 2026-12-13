/*
 * sbc_common.h - macros shared by all assembly sources.
 *
 * The code is written once and assembles for two calling conventions:
 *
 *   System V AMD64 (Linux, macOS)       Microsoft x64 (Windows, MinGW-w64)
 *   args : rdi, rsi, rdx, rcx           args : rcx, rdx, r8, r9
 *   callee-saved: rbx rbp r12-r15       callee-saved: rbx rbp rdi rsi r12-r15 (+xmm6-15)
 *   no shadow space                     caller reserves 32 bytes of shadow space
 *
 * Functions below follow the platform convention (so Python ctypes can call them),
 * and they keep all state in callee-saved registers because every call may clobber
 * rax, rcx, rdx, rsi, rdi, r8-r11.  Before every call rsp must be 16-byte aligned.
 */
#ifdef _WIN32
#define ARG1  rcx
#define ARG2  rdx
#define ARG3  r8
#define ARG4  r9
#define ARG1D ecx
#define ARG2D edx
#define CALL(fn) sub rsp, 32; call fn; add rsp, 32   /* shadow space */
#else
#define ARG1  rdi
#define ARG2  rsi
#define ARG3  rdx
#define ARG4  rcx
#define ARG1D edi
#define ARG2D esi
#define CALL(fn) call fn
#endif

#ifdef __ELF__
#define FUNC(name) .globl name; .type name, @function; name:
#define ENDF(name) .size name, .-name
#define RODATA     .section .rodata
#define NOEXEC     .section .note.GNU-stack,"",@progbits
#else
#define FUNC(name) .globl name; name:
#define ENDF(name)
#define RODATA     .section .rdata,"dr"
#define NOEXEC
#endif

/* Save / restore the eight registers that must survive a call on at least one ABI.
 * Eight pushes keep (return address + pushes) = 72 bytes, i.e. rsp = 8 (mod 16);
 * a following "sub rsp, N" with N = 8 (mod 16) re-aligns the stack to 16. */
#define PUSH8 push rbx; push rbp; push rdi; push rsi; push r12; push r13; push r14; push r15
#define POP8  pop r15; pop r14; pop r13; pop r12; pop rsi; pop rdi; pop rbp; pop rbx
