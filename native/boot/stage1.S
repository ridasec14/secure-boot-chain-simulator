/* stage1.S - 512-byte real-mode boot sector (MBR) used as a reverse
 * engineering target.  It loads stage2 (disk sector 2) to 0x7E00, adds up its
 * 512 bytes and halts if the 16-bit sum differs from EXPECTED.  This weak
 * checksum is intentional: level 2 of the lab patches the conditional jump
 * at label "check" so the test always passes. */
.intel_syntax noprefix
.code16
.globl _start
_start:
    cli
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov sp, 0x7c00
    sti
    mov si, offset msg_banner
    call print
    mov bx, 0x7e00
    mov ax, 0x0201
    mov cx, 0x0002
    xor dh, dh
    int 0x13
    jc fail
    mov si, 0x7e00
    mov cx, 512
    xor bx, bx
sum_loop:
    lodsb
    xor ah, ah
    add bx, ax
    loop sum_loop
    cmp bx, word ptr [expected_sum]
check:
    jne fail
    jmp 0x0:0x7e00
fail:
    mov si, offset msg_fail
    call print
halt:
    cli
    hlt
    jmp halt
print:
    lodsb
    or al, al
    jz print_done
    mov ah, 0x0e
    mov bx, 7
    int 0x10
    jmp print
print_done:
    ret
msg_banner: .asciz "SBC Stage1\r\n"
msg_fail:   .asciz "CHK FAIL - HALT\r\n"
expected_sum: .word EXPECTED
.org 510
.word 0xaa55
