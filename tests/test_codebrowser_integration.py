"""Run the GUI backend in an isolated CodeBrowser project."""

from pathlib import Path
import subprocess
import sys

import pytest

from integration_support import ROOT, checkout_env

pytestmark = [pytest.mark.ghidra, pytest.mark.ghidra_gui]


def test_codebrowser_review_stays_on_selected_tab_and_undoes_as_one_batch(tmp_path):
    probe = Path(__file__).with_name("gui_probe.py")
    for mode in ("prepare", "gui"):
        completed = subprocess.run(
            [sys.executable, str(probe), mode, str(tmp_path)],
            cwd=ROOT, env=checkout_env(GHIDRA_MCP_WRITE_POLICY="review"),
            capture_output=True, text=True, timeout=150,
        )
        assert completed.returncode == 0, completed.stdout + completed.stderr
    assert "one-step undo passed" in completed.stdout
