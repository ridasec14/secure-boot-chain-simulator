"""Draws the figures used in the report (flowchart, architecture, memory layout) into docs/img/."""
import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, Polygon
from matplotlib import font_manager as fm

for f in fm.findSystemFonts():
    if "Carlito" in f:
        fm.fontManager.addfont(f)
plt.rcParams["font.family"] = ["Carlito", "DejaVu Sans"]
NAVY, TEAL, TEAL_L, GREY, EDGE = "#14304F", "#0E7C86", "#DDF1F2", "#EEF2F7", "#8793A5"
RED, RED_L, GREEN, GREEN_L, AMBER, AMBER_L = "#C73A3A", "#F8E3DE", "#1A8A52", "#DDF3E6", "#B97A00", "#FBEFD0"
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "docs", "img")
os.makedirs(OUT, exist_ok=True)


def box(ax, x, y, w, h, text, fc=GREY, ec=EDGE, size=10, bold=False, color=NAVY):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0,rounding_size=0.9", fc=fc, ec=ec, lw=1.4))
    if text:
        ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=size, color=color,
                fontweight="bold" if bold else "normal", linespacing=1.25)


def diamond(ax, cx, cy, w, h, text, size=9.5):
    ax.add_patch(Polygon([(cx, cy + h / 2), (cx + w / 2, cy), (cx, cy - h / 2), (cx - w / 2, cy)], closed=True,
                         fc=AMBER_L, ec=AMBER, lw=1.4))
    ax.text(cx, cy, text, ha="center", va="center", fontsize=size, color=NAVY, linespacing=1.2)


def arrow(ax, x1, y1, x2, y2, label=None, lx=0.0, ly=0.0, color=EDGE):
    ax.annotate("", xy=(x2, y2), xytext=(x1, y1), arrowprops=dict(arrowstyle="-|>", color=color, lw=1.5, shrinkA=0, shrinkB=0))
    if label:
        ax.text((x1 + x2) / 2 + lx, (y1 + y2) / 2 + ly, label, fontsize=9, color=color, ha="left", va="center")


def canvas(w, h, title, size=14):
    fig = plt.figure(figsize=(w / 10, h / 10), dpi=200)
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, w)
    ax.set_ylim(0, h)
    ax.axis("off")
    ax.text(w / 2, h - 3.2, title, ha="center", fontsize=size, fontweight="bold", color=NAVY)
    return fig, ax


# ---------------- Figure 1: flowchart
fig, ax = canvas(82, 102, "Flowchart of the assembly verifier  sbc_verify_boot()")
box(ax, 22, 89, 38, 5, "START   (ctx = image, trust block, report)", TEAL_L, TEAL, 10, True)
arrow(ax, 41, 89, 41, 85)
box(ax, 18, 80, 46, 5, "clear the report, load the pointers into the state variables", GREY, EDGE, 9.5)
arrow(ax, 41, 80, 41, 76.5)
diamond(ax, 41, 72, 40, 9, "trust block valid?\n(magic, counts, size fit)")
box(ax, 1, 68.5, 17, 7, "HALT at s0\nreason: input error\nreturn -1", RED_L, RED, 9)
arrow(ax, 21, 72, 18, 72)
ax.text(19.2, 74.3, "no", fontsize=9, color=RED)
arrow(ax, 41, 67.5, 41, 63.5)
ax.text(42.5, 65.5, "yes", fontsize=9, color=GREEN)
box(ax, 20, 58, 42, 5.5, "for stage s = 0 .. 13", NAVY, NAVY, 11, True, "white")
arrow(ax, 41, 58, 41, 54)
diamond(ax, 41, 49.5, 40, 9, "an earlier stage\nalready failed?")
box(ax, 63, 46.5, 17, 6, "mark stage SKIP\n(fail-closed)", GREY, EDGE, 9)
arrow(ax, 61, 49.5, 63, 49.5)
ax.text(61.2, 52.2, "yes", fontsize=9, color=RED)
arrow(ax, 41, 45, 41, 41)
ax.text(42.5, 43, "no", fontsize=9, color=GREEN)
box(ax, 8, 33, 66, 8, "for each check descriptor of stage s   (table sbc_desc_table, 88 bytes each)\nindirect call through the position independent jump table, selected by the check type", TEAL_L, TEAL, 9.5)
arrow(ax, 41, 33, 41, 29.5)
box(ax, 4, 17, 74, 12.5, "check handlers (all written in assembly)\nT_GOLD   digest against baseline          T_MAC   HMAC-SHA256 tag, signer, revocation, replay, rollback\nT_KHDR   kernel header                           T_PCR / T_LOG   PCR chain from artefacts and from the event log\nT_MERKLE   dm-verity tree                        T_MODS   every kernel module          T_ROOTFS   T_PASS\nT_RAM / T_IOMMU / T_TIMING   behavioural attacks (cold boot, DMA, timing oracle)", GREY, EDGE, 9)
arrow(ax, 41, 17, 41, 13.5)
box(ax, 8, 6, 66, 7.5, "stage status = worst check result   (PASS < WARN < FAIL)\nFAIL (or WARN when fail-on-warn is set)  ->  halted stage = s", AMBER_L, AMBER, 9.5)
arrow(ax, 74, 9.7, 80.5, 9.7)
arrow(ax, 80.5, 9.7, 80.5, 60.7)
arrow(ax, 80.5, 60.7, 62, 60.7)
ax.text(79.2, 33, "next stage", fontsize=9, color=EDGE, rotation=90, va="center")
box(ax, 8, 0.8, 50, 4, "after stage 13:  trusted = 1 - halted;  the report is complete;  return 0", GREEN_L, GREEN, 9)
arrow(ax, 41, 6, 33, 4.8)
fig.savefig(os.path.join(OUT, "flowchart.png"), facecolor="white")

# ---------------- Figure 2: architecture
fig, ax = canvas(84, 64, "Architecture of the project")
box(ax, 2, 46, 80, 10, "Presentation and tooling (Python):  PySide6 desktop UI,  command line,  reports,\ntest suite (125 tests),  reverse engineering lab,  16-bit emulator", GREY, EDGE, 9.5)
arrow(ax, 26, 46, 26, 41.5, "  ctypes calls", 1, 0)
box(ax, 2, 20, 50, 21.5, "", TEAL_L, TEAL)
ax.text(27, 38.4, "x86-64 assembly backend  (sbc_native.so / .dll)", ha="center", fontsize=10.5, fontweight="bold", color=TEAL)
box(ax, 4, 28.5, 46, 7, "sbc_verify.S   the engine: 14 stages, check table, jump table,\nHMAC tag check, replay / rollback / revocation, Merkle, PCR, report", "white", TEAL, 8.8)
box(ax, 4, 22, 22, 5.5, "sbc_crypto.S\nSHA-256, HMAC, Merkle, PCR, timing", "white", TEAL, 8.3)
box(ax, 28, 22, 22, 5.5, "sbc_asm.S   compress (portable\nand SHA-NI), compare, CPUID", "white", TEAL, 8.3)
box(ax, 55, 20, 27, 21.5, "", TEAL_L, TEAL)
ax.text(68.5, 38.4, "Standalone program (Linux)", ha="center", fontsize=10.5, fontweight="bold", color=TEAL)
box(ax, 57, 27.5, 23, 8, "sbc_main.S\n_start, argv, system calls\nread / write / exit, report text", "white", TEAL, 8.5)
ax.text(68.5, 23, "links the same three assembly files\n(no C library)", ha="center", fontsize=8.5, color=NAVY)
arrow(ax, 27, 20, 27, 15.5)
arrow(ax, 68.5, 20, 68.5, 15.5)
box(ax, 2, 7, 50, 8.5, "Inputs:  boot.img (SBIMG1 virtual disk),  trust.bin (trust block)\nOutput:  report of 1024 bytes (stage records + check entries)", GREY, EDGE, 9)
box(ax, 55, 7, 27, 8.5, "Linux kernel\n(system calls)", GREY, EDGE, 9.5)
ax.text(42, 2.8, "Python only prepares the inputs and shows the results; every verification decision is made by the assembly code.", ha="center", fontsize=9.3, color=NAVY, style="italic")
fig.savefig(os.path.join(OUT, "architecture.png"), facecolor="white")

# ---------------- Figure 3: memory layout
fig, ax = canvas(86, 68, "Memory layout of the data the assembly code works on")


def col(x, title, rows, w=27, top=58, h=5.4):
    ax.text(x + w / 2, top + 2.6, title, ha="center", fontsize=10.5, fontweight="bold", color=TEAL)
    y = top
    for lab, fc in rows:
        box(ax, x, y - h, w, h, lab, fc, EDGE, 8.2)
        y -= h


col(1.5, "boot.img  (SBIMG1)", [("0x000  stage1.bin  512 B  (55 AA)", AMBER_L), ("0x200  stage2.bin  512 B", AMBER_L),
                                ("0x400  SBIMG1  count  data offset", GREY), ("0x410  directory, 64 B entries:\nname[32]  offset  size", GREY),
                                ("data:  firmware.bin  shim.efi\ngrub.efi  grub.cfg  vmlinuz", TEAL_L),
                                ("data:  *.mac records (HMAC tags)\ntpm.eventlog  rootfs.img", TEAL_L),
                                ("modules/*.ko   ksyms.bin   ...", TEAL_L)])
col(30, "trust.bin  (trust block)", [("0   SBT1    config flags", GREY), ("8   version counter   attack flags", GREY),
                                     ("16  key / golden / nonce counts", GREY), ("32  Merkle root (32 B)", TEAL_L),
                                     ("64  sealed PCR (32 B)", TEAL_L), ("96  keys: name[24] secret[32] revoked", AMBER_L),
                                     ("...  golden: name[32] sha256[32]", AMBER_L), ("...  superseded nonces (8 B each)", GREY)])
col(58.5, "report  (1024 B, output)", [("0   RPT1    status", GREY), ("8   halted stage (-1 = none)\n12  trusted", GREY),
                                       ("16  entries     20  warnings", GREY), ("32  14 stage records, 4 B each:\nstatus nfail nwarn first-fail", TEAL_L),
                                       ("96  check entries, 4 B each:\nstage code status reason", TEAL_L)])
ax.text(43, 8.2, "Stack frames (the stack grows downwards):\nsbc_sha256 168 B = state[32] + tail[128]      sbc_hmac_sha256 392 B = ipad block[256] + inner digest[32] + opad block[96]\nmac_core 296 B = digest[32] message[128] tag[32] name[32] signer[24] + saved arguments      SHA-256 message schedule W[64] = 256 B",
        ha="center", fontsize=8.4, color=NAVY, linespacing=1.6)
fig.savefig(os.path.join(OUT, "memory.png"), facecolor="white")
print("figures written to", os.path.abspath(OUT))
