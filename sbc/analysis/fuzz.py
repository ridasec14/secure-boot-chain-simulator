"""Mutation fuzzing: flip random bits anywhere on the virtual disk and count what the chain detects."""
import dataclasses
import random
from dataclasses import dataclass, field

from .. import config as cfgmod
from ..crypto import tpm
from ..crypto.keystore import KeyStore
from ..disk import builder
from ..simulation.engine import Simulation


@dataclass
class FuzzReport:
    total: int = 0
    detected: int = 0
    neutral: int = 0
    undetected: list = field(default_factory=list)   # (file, offset, bit)
    per_file: dict = field(default_factory=dict)      # file -> [tests, detected]
    by_stage: dict = field(default_factory=dict)      # stage id -> count

    @property
    def effective(self):
        return self.total - self.neutral

    @property
    def detection_rate(self):
        return self.detected / self.effective if self.effective else 1.0


def _is_neutral(name, old, new):
    """A change that does not alter what the verifier sees. In the event log only the digests are
    covered by the PCR; the descriptive names and the letter case of hex digits are not."""
    if name == "tpm.eventlog":
        try:
            return [d for _, d in tpm.decode_eventlog(old)] == [d for _, d in tpm.decode_eventlog(new)]
        except ValueError:
            return False
    return False


def fuzz(iterations=300, seed=1, config=None, keystore=None, files=None):
    """Flip one random bit in a random file per iteration and boot the result."""
    cfg = dict(config or cfgmod.new_config())
    ks = keystore or KeyStore(cfg["sig_algo"])
    sim = Simulation(cfg)
    sim.keystore = ks
    base = sim.new_context("none")
    skip = ".sig" if sim.uses_assembly(cfg) else ".mac"        # the other engine's authenticators are not checked
    names = [n for n in (files or base.image.names()) if not n.endswith(skip)]
    rng = random.Random(seed)
    rep = FuzzReport()
    for _ in range(iterations):
        name = rng.choice(names)
        data = base.image.read(name)
        if not data:
            continue
        off, bit = rng.randrange(len(data)), rng.randrange(8)
        new = bytearray(data)
        new[off] ^= 1 << bit
        ctx = dataclasses.replace(base, image=base.image.copy(), flags=set())
        ctx.image.write(name, bytes(new))
        rep.total += 1
        stats = rep.per_file.setdefault(name, [0, 0])
        if _is_neutral(name, data, bytes(new)):
            rep.neutral += 1
            continue
        stats[0] += 1
        res = sim.run("none", ctx=ctx)
        if res.status == "halted":
            rep.detected += 1
            stats[1] += 1
            rep.by_stage[res.halted_stage] = rep.by_stage.get(res.halted_stage, 0) + 1
        else:
            rep.undetected.append((name, off, bit))
    return rep
