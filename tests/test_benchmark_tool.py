"""tools/benchmark.py: what it records of the machine, and runs that can be repeated."""

import importlib.util
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).parent.parent


def load():
    spec = importlib.util.spec_from_file_location("benchmark", ROOT / "tools" / "benchmark.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["benchmark"] = module  # dataclasses and annotations look it up
    spec.loader.exec_module(module)
    return module


def test_proc_fields_of_an_arm_machine(tmp_path):
    """ARM Linux has no "model name" line: the processor name falls back, the memory stays."""
    benchmark = load()
    cpuinfo = tmp_path / "cpuinfo"
    cpuinfo.write_text(
        "processor\t: 0\nBogoMIPS\t: 50.00\nCPU part\t: 0xd0c\n\nModel\t\t: Example Board\n",
        encoding="utf-8",
    )
    meminfo = tmp_path / "meminfo"
    meminfo.write_text("MemTotal:       16303932 kB\nMemFree:  1 kB\n", encoding="utf-8")
    names = ("model name", "Model", "Hardware")
    assert benchmark._proc_field(str(cpuinfo), names) == "Example Board"
    assert benchmark._proc_field(str(meminfo), ("MemTotal",)) == "16303932 kB"
    assert benchmark._proc_field(str(tmp_path / "none"), ("MemTotal",)) is None
    assert benchmark._proc_field(str(meminfo), ("model name",)) is None


def test_runs_into_a_kept_folder_again_with_medians(tmp_path, capsys):
    benchmark = load()
    keep, results = tmp_path / "keep", tmp_path / "results.json"
    sizes = ["--auth", "300", "--hammer", "0", "--agent", "0", "--windows", "0"]
    sizes += ["--hostile", "0", "--assess", "0", "--keep", str(keep)]
    assert benchmark.main([*sizes, "--src", str(ROOT / "src")]) == 0
    # The same folder again: the inputs are written over, and each runs twice.
    argv = [*sizes, "--src", str(ROOT / "src"), "--runs", "2", "--json", str(results)]
    assert benchmark.main(argv) == 0
    capsys.readouterr()
    data = json.loads(results.read_text(encoding="utf-8"))
    assert data["runs_per_input"] == 2 and data["machine"]["cores"]
    (row,) = data["runs"]
    assert row["exit"] == 0 and row["events"] >= 300
    assert len(row["cpu_s_runs"]) == 2
    if hasattr(os, "wait4"):
        assert min(row["cpu_s_runs"]) <= row["cpu_s"] <= max(row["cpu_s_runs"])
    else:  # Windows: no CPU time nor peak memory, only the wall time
        assert row["cpu_s"] is None and row["cpu_s_runs"] == [None, None]
    assert min(row["wall_s_runs"]) <= row["wall_s"] <= max(row["wall_s_runs"])
