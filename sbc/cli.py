"""Command line interface (works without Qt):  python main.py --cli ..."""
import argparse
import sys

from . import catalog, config, __version__
from .crypto.native import NATIVE, rebuild
from .crypto import signing
from .reports import exporters
from .simulation.engine import Simulation

MARK = {"pass": "PASS", "warn": "WARN", "fail": "FAIL", "skip": "SKIP", "idle": "IDLE"}


def print_result(r, verbose=False, out=sys.stdout):
    info = catalog.ATTACKS[r.attack]
    where = f" at {r.halted_stage}" if r.halted_stage else ""
    out.write(f"[{r.outcome.upper():11s}] {info['title']}  (boot {r.status}{where}, {r.duration_ms:.1f} ms)\n")
    if verbose:
        for s in r.stages:
            out.write(f"    {s.sid:>3} {MARK.get(s.status, s.status)}  {s.name}\n")
            for c in s.checks:
                if verbose > 1 or c.status in ("fail", "warn"):
                    out.write(f"           {MARK.get(c.status, c.status)} {c.name}: {c.detail}\n")


def build_parser():
    p = argparse.ArgumentParser(prog="main.py --cli", description="Secure Boot Chain Simulator v5.0 (CLI)")
    p.add_argument("--attack", choices=list(catalog.ATTACKS), help="run one scenario")
    p.add_argument("--all", action="store_true", help="run every scenario")
    p.add_argument("-v", "--verbose", action="count", default=0, help="show stage / check details")
    p.add_argument("--sig-algo", choices=config.SIG_ALGOS, default=None)
    p.add_argument("--hash-algo", choices=config.HASH_ALGOS, default=None)
    p.add_argument("--no-native", action="store_true", help="use the Python fallback instead of assembly")
    p.add_argument("--weaken", action="append", default=[],
                   choices=["dbx", "rollback", "dm-verity", "tpm", "iommu", "constant-time"],
                   help="turn a defence off to see what happens")
    p.add_argument("--export", metavar="FMT:PATH", help="write a report, FMT is txt, json, csv or html")
    p.add_argument("--selftest", action="store_true", help="check the assembly backend")
    p.add_argument("--build-native", action="store_true", help="compile the assembly backend with GCC")
    p.add_argument("--list", action="store_true", help="list scenarios")
    p.add_argument("--make-testcases", metavar="DIR", help="write boot.img + trust.bin for every scenario (for sbc_verify)")
    p.add_argument("--whatif", action="store_true", help="what-if matrix: switch each defence off in turn")
    p.add_argument("--fuzz", type=int, metavar="N", help="flip N random bits on the disk and count detections")
    p.add_argument("--seed", type=int, default=1, help="seed for --fuzz")
    p.add_argument("--bench", action="store_true", help="SHA-256 throughput and timing side-channel measurement")
    p.add_argument("--emulate", choices=["clean", "tampered", "bypass"],
                   help="run the lab boot sector in the 16-bit emulator (-v prints every instruction)")
    return p


WEAKEN = {"dbx": ("dbx_enabled", False), "rollback": ("enforce_rollback", False), "dm-verity": ("dm_verity", False),
          "tpm": ("strict_tpm", False), "iommu": ("iommu_enabled", False), "constant-time": ("constant_time_compare", False)}


def main(argv=None, out=sys.stdout):
    args = build_parser().parse_args(argv)
    if args.build_native:
        ok, msg = rebuild()
        out.write(msg + "\n")
        return 0 if ok else 1
    if args.selftest:
        ok, msg = NATIVE.self_test()
        out.write(NATIVE.describe() + "\n")
        out.write(f"self-test: {'OK' if ok else 'FAILED - ' + msg}\n")
        out.write(f"CPU features: {NATIVE.cpu_features()}\nSignature mode: {signing.mode_name()}\n")
        return 0 if ok else 1
    if args.make_testcases:
        from .testcases import make_testcases
        made = make_testcases(args.make_testcases)
        out.write(f"{len(made)} test cases written to {args.make_testcases}\n")
        return 0
    if args.emulate:
        from .ui_free import emulate_preset
        res = emulate_preset(args.emulate, trace=bool(args.verbose))
        for line in res.trace:
            out.write(line + "\n")
        out.write(f"BIOS output: {res.output!r}\nstopped: {res.reason} after {res.steps} instructions\n")
        return 0
    if args.bench:
        from .reversing import labs
        for name, rate in NATIVE.benchmark_sha256(1 << 20, 3).items():
            out.write(f"{name:24s} {rate:8.0f} MiB/s\n")
        if NATIVE.available:
            prof = labs.timing_profile(iters=50000, repeats=5)
            out.write("matching bytes   early-exit cycles   constant-time cycles\n")
            for k, a, b in zip(prof["matching_bytes"], prof["naive"], prof["constant_time"]):
                out.write(f"{k:^14d} {a:>19,d} {b:>22,d}\n")
        return 0
    if args.whatif:
        from .analysis import whatif
        m = whatif.whatif_matrix(base=config.new_config(use_native=not args.no_native))
        cols = m["columns"]
        out.write(f"{'':34s}" + "".join(f"{c[:11]:>12s}" for c in cols) + "\n")
        for a in m["attacks"]:
            row = "".join(f"{(o if o != 'halted' else 'halt ' + st):>12s}" for o, st in (m["cells"][(a, c)] for c in cols))
            out.write(f"{catalog.ATTACKS[a]['title'][:33]:34s}{row}\n")
        out.write("\nattacks that get through when a setting is off: " +
                  ", ".join(f"{c}={n}" for c, n in whatif.blast_radius(m).items()) + "\n")
        for a, cols_ in whatif.single_points_of_failure(m).items():
            out.write(f"single point of failure: {a} needs {', '.join(cols_)}\n")
        return 0
    if args.fuzz:
        from .analysis import fuzz
        rep = fuzz.fuzz(args.fuzz, args.seed, config.new_config(use_native=not args.no_native))
        out.write(f"{rep.total} mutations: {rep.detected} detected, {rep.neutral} neutral, "
                  f"{len(rep.undetected)} not detected, detection rate {rep.detection_rate * 100:.2f}%\n")
        for name, (n, d) in sorted(rep.per_file.items()):
            out.write(f"  {name:24s} {d}/{n}\n")
        for item in rep.undetected[:10]:
            out.write(f"  NOT DETECTED: {item}\n")
        return 0 if not rep.undetected else 1
    if args.list:
        for a in catalog.ATTACKS.values():
            out.write(f"{a['id']:20s} {a['severity']:9s} {a['kind']:12s} {a['title']}\n")
        return 0
    if not (args.attack or args.all):
        build_parser().print_help(out)
        return 2
    cfg = config.new_config(use_native=not args.no_native)
    if args.sig_algo:
        cfg["sig_algo"] = args.sig_algo
    if args.hash_algo:
        cfg["hash_algo"] = args.hash_algo
    for w in args.weaken:
        k, v = WEAKEN[w]
        cfg[k] = v
    out.write(f"Secure Boot Chain Simulator v{__version__} - {NATIVE.describe() if cfg['use_native'] else 'Python fallback'}"
              f" - signatures: {signing.mode_name()}\n")
    sim = Simulation(cfg)
    results = sim.run_all() if args.all else [sim.run(args.attack)]
    for r in results:
        print_result(r, args.verbose, out)
    if args.export:
        fmt, _, path = args.export.partition(":")
        if fmt not in exporters.EXPORTERS or not path:
            out.write("--export needs FMT:PATH with FMT in txt, json, csv, html\n")
            return 2
        with open(path, "w", encoding="utf-8", newline="") as fh:
            fh.write(exporters.export(results, fmt))
        out.write(f"report written to {path}\n")
    bad = [r for r in results if r.outcome == "compromised"]
    return 1 if bad else 0
