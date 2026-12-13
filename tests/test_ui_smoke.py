"""Builds the whole window and drives every view.

With PySide6 installed this runs against real Qt (offscreen). Without it, a small
stand-in (tests/qt_stub.py) is used, which still catches Python-level mistakes.
"""
import importlib.util
import os
import sys
import time
import unittest

from tests import helpers  # noqa: F401

REAL_QT = importlib.util.find_spec("PySide6") is not None
if REAL_QT:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
else:
    from tests import qt_stub
    qt_stub.install()

from sbc.ui import theme  # noqa: E402
from sbc.ui.views.console_view import run_command  # noqa: E402


def _app():
    from PySide6.QtWidgets import QApplication
    return QApplication.instance() or QApplication(sys.argv[:1])


def _wait(win, app, seconds=15):
    end = time.time() + seconds
    while win.ctrl.running or not win.ctrl.keys_ready():
        app.processEvents()
        time.sleep(0.02)
        if time.time() > end:
            raise AssertionError("timed out waiting for the simulation")
    app.processEvents()


class UiSmokeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = _app()
        from sbc.ui.main_window import MainWindow
        cls.win = MainWindow()
        _wait(cls.win, cls.app)

    def test_00_window_has_all_pages(self):
        self.assertEqual([n for n, _ in self.win.pages],
                         ["Dashboard", "Boot Monitor", "Attack Simulator", "Keys & TPM", "Disk Explorer", "Reverse Lab",
                          "Emulator", "Analysis", "Metrics & Reports", "Console", "Settings"])
        self.assertTrue(self.win.ctrl.keys_ready())

    def test_10_boot_through_the_ui_controller(self):
        before = len(self.win.ctrl.history)
        self.win.attacks.run_requested.emit(["shim_tamper"])
        _wait(self.win, self.app)
        self.assertEqual(len(self.win.ctrl.history), before + 1)
        res = self.win.ctrl.history[-1]
        self.assertEqual((res.attack, res.halted_stage), ("shim_tamper", "s1"))
        from sbc.crypto.native import NATIVE
        self.assertEqual(res.engine, "assembly" if NATIVE.available else "python")
        self.assertEqual(self.win.boot.stage_table.item(1, 3).text(), "fail")
        self.assertEqual(self.win.boot.stage_table.item(5, 3).text(), "skip")
        self.assertIn("HALTED", self.win.boot.verdict.text().upper())

    def test_11_clean_and_batch_boot(self):
        self.win.ctrl.start(["none", "timing"])
        _wait(self.win, self.app)
        last = self.win.ctrl.history[-2:]
        self.assertEqual([r.outcome for r in last], ["clean", "mitigated"])
        self.win.metrics.refresh()
        self.win.attacks.refresh()

    def test_20_keys_and_disk_views(self):
        self.win.keys.refresh()
        self.assertEqual(self.win.keys.key_table.rowCount(), 10)
        self.assertGreaterEqual(self.win.keys.pcr_table.rowCount(), 6)
        self.win.disk.combo.setCurrentIndex(self.win.disk.combo.findData("bios_implant"))
        self.win.disk.rebuild()
        self.assertGreater(self.win.disk.table.rowCount(), 15)
        statuses = {self.win.disk.table.item(r, 4).text() for r in range(self.win.disk.table.rowCount())}
        self.assertIn("changed", statuses)
        self.win.disk._show_hex()

    def test_30_reverse_lab_tools(self):
        rv = self.win.reverse
        rv._show_hex()
        rv.hex_find.setText("75 05")
        rv._find_hex()
        self.assertIn("0x35", rv.hex_info.text())
        rv._run_diff()
        rv._show_entropy()
        rv._show_strings()
        rv._show_disasm()
        self.assertIn("jne", rv.dis_out.toPlainText())

    def test_31_challenges(self):
        rv = self.win.reverse
        rv.l1_in.setText("0x35")
        rv._check1()
        self.assertIn("Correct", rv.l1_out.text())
        rv.l2_off.setText("0x35")
        rv.l2_bytes.setText("90 90")
        rv._run2()
        out = rv.l2_out.toPlainText()
        self.assertIn("ACCEPTED", out)
        self.assertIn("halted at s2", out)
        self.assertIn("patched stage1 prints : SBC Stage1 | SBC Stage2 XX", out)
        rv._new3()
        rv.l3_guess.setText("00 11")
        rv._query3()
        rv._solve3()
        self.assertIn("correct: True", rv.l3_out.toPlainText())
        rv.l4_seed.setValue(3)
        rv._gen4()
        self.assertIsNotNone(rv.lab.l4_answer)
        name, off, _length = rv.lab.l4_answer
        rv.l4_file.setText(name)
        rv.l4_off.setText(str(off))
        rv._check4()
        self.assertIn("Correct", rv.l4_out.text())

    def test_32_level5_and_emulator_view(self):
        rv = self.win.reverse
        from sbc.reversing import labs
        rv.l5_in.setText(hex(labs.level5_answer()))
        rv._check5()
        self.assertIn("Correct", rv.l5_out.text())
        em = self.win.emulator
        em.preset.setCurrentIndex(0)
        em.reset()
        em.step(3)
        self.assertEqual(em.cpu.steps, 3)
        em.bp_edit.setText("0x7c31")
        em.add_breakpoint()
        em.run()
        self.assertEqual(em.cpu.reason, "breakpoint")
        self.assertEqual(em.cpu.r[3], labs.level5_answer())
        em.clear_breakpoints()
        em.run()
        self.assertEqual(em.cpu.reason, "hlt")
        self.assertIn("SBC Stage2 OK", em.out.toPlainText())
        em.preset.setCurrentIndex(em.preset.findData("tampered"))
        em.reset()
        em.run()
        self.assertIn("CHK FAIL", em.out.toPlainText())

    def test_33_dashboard_and_analysis(self):
        dash = self.win.dashboard
        dash.refresh()
        self.assertEqual(dash.cards["boots"].text(), str(len(self.win.ctrl.history)))
        got = []
        dash.goto.connect(got.append)
        dash.goto.emit("Analysis")
        self.assertEqual(got, ["Analysis"])
        an = self.win.analysis
        an.fz_n.setValue(60)
        an.run_fuzz()
        self._wait_analysis(an)
        self.assertIn("detection rate 100.00%", an.fz_status.text())
        an.run_whatif()
        self._wait_analysis(an)
        self.assertEqual(an.wi_status.text(), "Done.")
        self.assertIn("Single points of failure", an.wi_text.toPlainText())
        an.run_perf()
        self._wait_analysis(an)
        self.assertEqual(an.pf_status.text(), "Done.")

    def _wait_analysis(self, an):
        end = time.time() + 60
        while an.busy:
            self.app.processEvents()
            time.sleep(0.02)
            self.assertLess(time.time(), end, "analysis timed out")
        self.app.processEvents()

    def test_40_console(self):
        cfg = self.win.ctrl.config
        self.assertEqual(run_command("hash SHA-256 abc", cfg),
                         "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        self.assertIn("different", run_command("ct abc abd", cfg))
        self.assertIn("2 leading", run_command("naive abcd abxd", cfg))
        self.assertIn("PCR after", run_command("pcr a b", cfg))
        self.assertIn("unknown", run_command("bogus", cfg))
        self.assertEqual(run_command("", cfg), "")
        self.win.console.inp.setText("help")
        self.win.console._enter()

    def test_50_settings_and_theme(self):
        s = self.win.settings
        self.assertTrue(self.win.ctrl.set_config("dm_verity", False))
        self.assertFalse(self.win.ctrl.config["dm_verity"])
        s._reset()
        self.assertTrue(self.win.ctrl.config["dm_verity"])
        s.engine.setCurrentText("python")
        self.assertTrue(self.win.ctrl.set_config("engine", "python"))
        self.win.ctrl.start(["none"])
        _wait(self.win, self.app)
        self.assertEqual(self.win.ctrl.history[-1].engine, "python")
        self.assertEqual(self.win.dashboard.cards["engine"].text(), "python")
        s._reset()
        self.assertEqual(self.win.ctrl.config["engine"], "assembly")
        s._sha_changed("portable")
        s._sha_changed("auto")
        self.win._toggle_theme()
        self.assertEqual(theme.name(), "light")
        self.win._toggle_theme()
        self.assertEqual(theme.name(), "dark")
        self.assertIn("QPushButton", theme.stylesheet())

    def test_60_theme_palettes_are_complete(self):
        self.assertEqual(set(theme.DARK), set(theme.LIGHT))
        with self.assertRaises(ValueError):
            theme.set_theme("blue")


if __name__ == "__main__":
    unittest.main()
