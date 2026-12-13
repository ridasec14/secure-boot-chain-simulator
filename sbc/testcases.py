"""Generate demonstration test cases for the standalone assembly verifier:
one normal boot and every suspicious scenario, each as boot.img + trust.bin + expected.txt."""
import os

from . import catalog, config
from .attacks import mutators
from .crypto import asmverify
from .simulation.engine import Simulation


def make_testcases(outdir, cfg=None):
    """Returns a list of (name, directory, expected exit code, expected halted stage)."""
    sim = Simulation(cfg or config.new_config())
    made = []
    for aid in catalog.ATTACKS:
        ctx = sim.new_context(aid)
        mutators.apply(aid, ctx, "runtime")         # the verifier sees the final state of the disk
        d = os.path.join(outdir, aid)
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "boot.img"), "wb") as fh:
            fh.write(ctx.image.to_bytes())
        with open(os.path.join(d, "trust.bin"), "wb") as fh:
            fh.write(asmverify.build_trust_blob(ctx))
        stage = catalog.EXPECTED_FAIL_STAGE[aid]
        code = 0 if stage is None else 1
        with open(os.path.join(d, "expected.txt"), "w") as fh:
            fh.write(f"{code} {stage or '-'}\n")
        made.append((aid, d, code, stage))
    return made
