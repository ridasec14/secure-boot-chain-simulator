# Reverse Engineering Lab guide

All targets are educational images produced by this project (stage1.bin / stage2.bin and the virtual
boot disk). Nothing is run on your real machine and no real malware is involved.

Open **Reverse Lab** in the application, or use the Python API in `sbc/reversing/labs.py`.

## Level 1 - Find the integrity check (static analysis)
Goal: find the offset of the conditional jump in `stage1.bin` that decides whether stage2 is trusted.
1. Strings tab: find "CHK FAIL - HALT" (the failure message).
2. Disassembly tab: follow the code that loads that message. Just before it you see `cmp bx, word ptr [0x7c74]`
   and `jne 0x7c3c`.
3. The answer is the offset of the `jne` inside the sector: `0x35`.
Real-world tools: Ghidra, IDA, `objdump -D -b binary -mi8086 -M intel --adjust-vma=0x7c00 stage1.bin`.
Lesson: hiding where a check is does not protect it.

## Level 2 - Patch the jump (binary patching)
Goal: change the check so it can no longer halt the boot, then see what secure boot does.
1. Challenges > Level 2: patch offset `0x35` with `90 90` (two NOP bytes).
2. The lab accepts the patch and boots the patched sector in the simulator.
3. Result: the boot halts at stage **s2**, because the boot-sector digest no longer matches the baseline, and the
   patch changes the measured PCR value.
Lesson: a weak self-check in the first stage is bypassable, so the next stage must verify it with a strong hash.

## Level 3 - Timing leak (side channel)
The oracle uses the early-exit comparison `sbc_naive_compare`, which tells you how many leading bytes matched.
1. Query guesses and watch the response grow when a byte is right.
2. Fix one byte at a time (at most 8 x 256 queries). "Auto-solve" shows the reference solver.
3. Tick "constant-time oracle": it uses `sbc_ct_compare` and only answers equal / not equal - nothing leaks.
Lesson: comparisons of secrets and signatures must be constant time (see `native/asm/sbc_asm.S`).

## Level 4 - Spot the implant (forensics)
1. Challenges > Level 4: generate images with a seed. The source selector switches to the tampered image.
2. Use Hex, Strings and **Entropy**. Encrypted or packed code looks like noise (about 7.5 bits per byte) in
   otherwise structured data, so it stands out in the entropy graph.
3. Enter the file name and an offset inside the modified region.
Lesson: signatures, baseline digests and the Merkle tree turn any such change into a failed check.

## Level 5 - Debug it live (dynamic analysis)
The built-in 16-bit emulator (Emulator page, or `python main.py --cli --emulate clean -v`) runs the real
stage1/stage2 sectors with BIOS int 10h (text) and int 13h (disk).
1. Emulator page > preset "Clean boot" > add breakpoint `0x7c31` > Run.
2. The CPU stops just before the `cmp`. BX holds the 16-bit sum of the 512 bytes of stage2 that stage1 read from disk.
3. Enter that value in Challenges > Level 5.
4. Try the other presets: with a tampered stage2 the checksum fails and "CHK FAIL - HALT" is printed; with the `jne`
   patched (NOP NOP) the tampered stage2 runs anyway - exactly what level 2 does statically.
To run the same image in QEMU instead: Disk Explorer > Save boot.img, then
`qemu-system-i386 -drive format=raw,file=boot.img -S -s` and attach GDB (not tested during development).
