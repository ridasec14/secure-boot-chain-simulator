"""Runs the boot pipeline on a (possibly attacked) virtual disk."""
import copy
import dataclasses
import time
from dataclasses import dataclass, field

from .. import catalog, config as cfgmod
from ..attacks import mutators
from ..crypto import asmverify
from ..crypto.keystore import KeyStore
from ..crypto.native import NATIVE
from ..disk import builder
from ..stages import pipeline
from ..stages.pipeline import FAIL, SKIP, WARN, StageResult


@dataclass
class BootResult:
    attack: str
    status: str = "idle"          # trusted | halted
    halted_stage: str = ""
    outcome: str = ""             # clean | mitigated | halted | compromised
    stages: list = field(default_factory=list)
    engine: str = "python"
    duration_ms: float = 0.0
    warnings: int = 0

    @property
    def detected(self):
        return self.status == "halted"


# For behavioural attacks the verdict depends on the one check that models the defence.
BEHAVIOUR_MARKERS = {"timing": "timing information", "dma_attack": "IOMMU", "cold_boot": "RAM scrub"}


def classify(attack, status, stages, kind):
    if attack == "none":
        return "clean" if status == "trusted" else "halted"
    if status == "halted":
        return "halted"
    if kind == "behavioural":
        marker = BEHAVIOUR_MARKERS.get(attack)
        weak = any(c.status != "pass" for st in stages for c in st.checks if marker and marker in c.name)
        return "compromised" if weak else "mitigated"
    return "compromised"


def clone_context(ctx):
    """Independent copy of a built disk context (image, trust store, flags) for fast repeated runs."""
    return dataclasses.replace(ctx, image=ctx.image.copy(), trust=copy.deepcopy(ctx.trust), flags=set())


class Simulation:
    """Holds the key store (reused between boots) and runs boots."""

    def __init__(self, config=None):
        self.config = config or cfgmod.new_config()
        self.keystore = None

    def set_config(self, **kw):
        for k, v in kw.items():
            if k not in self.config:
                raise KeyError(k)
            self.config[k] = v

    def regenerate_keys(self):
        self.keystore = KeyStore(self.config["sig_algo"])
        return self.keystore

    def new_context(self, attack="none", apply_disk_phase=True):
        if self.keystore is None or self.keystore.algo != self.config["sig_algo"]:
            self.regenerate_keys()
        ctx = builder.build_clean(dict(self.config), self.keystore)
        if apply_disk_phase:
            mutators.apply(attack, ctx, "disk")
        return ctx

    def uses_assembly(self, cfg=None):
        """True when boots are verified by the assembly engine (needs the native library, SHA-256)."""
        cfg = cfg or self.config            # the engine choice always comes from this simulation
        return (self.config.get("engine") == "assembly" and cfg["use_native"] and NATIVE.available
                and cfg["hash_algo"] == "SHA-256")

    def _run_asm(self, attack, ctx, emit, delay, kind):
        """Verify the (already attacked) image with the assembly engine and replay its report as events."""
        cfg = ctx.config
        res = BootResult(attack=attack, engine="assembly")
        emit({"type": "boot_start", "attack": attack})
        mutators.apply(attack, ctx, "runtime")          # the assembly code sees the final state of the disk
        t0 = time.perf_counter()
        rep = asmverify.run(ctx.image.to_bytes(), asmverify.build_trust_blob(ctx))
        total = (time.perf_counter() - t0) * 1000
        res.stages = asmverify.to_stage_results(rep)
        ran = max(sum(1 for s in res.stages if s.status != "skip"), 1)
        for st in res.stages:
            if st.status == SKIP:
                emit({"type": "stage_skip", "stage": st})
                continue
            st.duration_ms = total / ran
            emit({"type": "stage_start", "stage": st})
            if delay:
                time.sleep(delay)
            for chk in st.checks:
                emit({"type": "check", "stage": st, "check": chk})
                if delay:
                    time.sleep(delay / 3)
            emit({"type": "stage_end", "stage": st})
            if st.status == WARN:
                res.warnings += 1
        res.duration_ms = total
        res.status = "trusted" if rep.trusted else "halted"
        res.halted_stage = f"s{rep.halted_stage}" if rep.halted_stage >= 0 else ""
        res.outcome = classify(attack, res.status, res.stages, kind)
        emit({"type": "boot_end", "result": res})
        return res

    def run(self, attack="none", on_event=None, ctx=None, delay=0.0):
        """Boot with `attack`. `on_event(dict)` receives progress events.
        `ctx` may be a prepared context (used by the lab to boot a custom image)."""
        emit = on_event or (lambda e: None)
        ctx = ctx or self.new_context(attack)
        cfg = ctx.config
        kind = catalog.ATTACKS[attack]["kind"] if attack in catalog.ATTACKS else "mutation"
        if self.uses_assembly(cfg):
            return self._run_asm(attack, ctx, emit, delay, kind)
        res = BootResult(attack=attack, engine="python")
        emit({"type": "boot_start", "attack": attack})
        t_boot = time.perf_counter()
        halted = False
        for sid, name, layer, _desc in catalog.STAGES:
            sr = StageResult(sid, name, layer)
            if halted:
                sr.status = SKIP
                res.stages.append(sr)
                emit({"type": "stage_skip", "stage": sr})
                continue
            emit({"type": "stage_start", "stage": sr})
            if delay:
                time.sleep(delay)
            if sid == "s11":
                mutators.apply(attack, ctx, "runtime")
            t0 = time.perf_counter()
            try:
                sr.checks = pipeline.CHECKS[sid](ctx)
            except Exception as exc:  # fail-closed: an error in a check is a failed check
                sr.checks = [pipeline.Check("check executed", FAIL, f"internal error: {exc!r}")]
            sr.duration_ms = (time.perf_counter() - t0) * 1000
            sr.status = pipeline.stage_status(sr.checks, cfg["fail_on_warn"])
            res.stages.append(sr)
            for chk in sr.checks:
                emit({"type": "check", "stage": sr, "check": chk})
                if delay:
                    time.sleep(delay / 3)
            emit({"type": "stage_end", "stage": sr})
            if sr.status == WARN:
                res.warnings += 1
            if sr.status == FAIL:
                halted = True
                res.halted_stage = sid
        res.duration_ms = (time.perf_counter() - t_boot) * 1000
        res.status = "halted" if halted else "trusted"
        res.outcome = classify(attack, res.status, res.stages, kind)
        emit({"type": "boot_end", "result": res})
        return res

    def run_on(self, base_ctx, attack="none", on_event=None):
        """Run `attack` on a copy of an already built context (much faster than rebuilding the disk)."""
        ctx = clone_context(base_ctx)
        mutators.apply(attack, ctx, "disk")
        return self.run(attack, on_event=on_event, ctx=ctx)

    def run_all(self, on_event=None, attacks=None):
        results = []
        for aid in (attacks or list(catalog.ATTACKS)):
            results.append(self.run(aid, on_event))
        return results
