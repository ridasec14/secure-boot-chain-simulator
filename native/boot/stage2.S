/* stage2.S - 512-byte second stage, loaded by stage1 at 0x7E00. */
.intel_syntax noprefix
.code16
.globl _start
_start:
    mov si, offset msg
p:
    lodsb
    or al, al
    jz done
    mov ah, 0x0e
    mov bx, 7
    int 0x10
    jmp p
done:
    cli
    hlt
    jmp done
msg: .asciz "SBC Stage2 OK\r\n"
.org 511
.byte 0
