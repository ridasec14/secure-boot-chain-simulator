"""What-if analysis: turn each defence off and see which attacks get through."""
from .. import catalog, config as cfgmod
from ..crypto.keystore import KeyStore
from ..simulation.engine import Simulation

# column id -> (config option, label)
DEFENCES = {
    "dbx": ("dbx_enabled", "Revocation list (dbx)"),
    "rollback": ("enforce_rollback", "Rollback protection"),
    "dm_verity": ("dm_verity", "dm-verity"),
    "strict_tpm": ("strict_tpm", "Strict TPM"),
    "iommu": ("iommu_enabled", "IOMMU"),
    "constant_time": ("constant_time_compare", "Constant-time compare"),
}


def whatif_matrix(attacks=None, base=None, keystore=None):
    """Run every attack with all defences on, with each single defence off, and with all off.

    Returns dict(columns=[ids], labels={id: text}, attacks=[ids], cells={(attack, column): (outcome, stage)}).
    """
    base = dict(base or cfgmod.new_config())
    ks = keystore or KeyStore(base["sig_algo"])
    attacks = list(attacks or catalog.ATTACKS)
    columns = ["all_on"] + list(DEFENCES) + ["all_off"]
    labels = {"all_on": "All defences on", "all_off": "All defences off"}
    labels.update({k: "No " + v[1] for k, v in DEFENCES.items()})
    cells = {}
    for col in columns:
        cfg = dict(base)
        if col == "all_off":
            for opt, _ in DEFENCES.values():
                cfg[opt] = False
        elif col != "all_on":
            cfg[DEFENCES[col][0]] = False
        sim = Simulation(cfg)
        sim.keystore = ks
        base_ctx = sim.new_context("none")
        for aid in attacks:
            r = sim.run_on(base_ctx, aid)
            cells[(aid, col)] = (r.outcome, r.halted_stage)
    return dict(columns=columns, labels=labels, attacks=attacks, cells=cells)


def blast_radius(matrix):
    """For each defence column: how many attacks succeed (outcome 'compromised') when it is off."""
    out = {}
    for col in matrix["columns"]:
        out[col] = sum(1 for a in matrix["attacks"] if a != "none" and matrix["cells"][(a, col)][0] == "compromised")
    return out


def single_points_of_failure(matrix):
    """Attacks that succeed when exactly one defence is off (that defence is the only thing stopping them)."""
    spof = {}
    for a in matrix["attacks"]:
        cols = [c for c in matrix["columns"] if c not in ("all_on", "all_off")
                and matrix["cells"][(a, c)][0] == "compromised"]
        if cols and matrix["cells"][(a, "all_on")][0] != "compromised":
            spof[a] = cols
    return spof
