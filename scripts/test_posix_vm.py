#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Run the native POSIX acceptance suite as the VM's unprivileged test user."""

import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile

import pytest


class RequiredLiveTests:
    def __init__(self):
        self.passed = set()

    def pytest_runtest_logreport(self, report):
        if report.when == "call" and report.passed:
            self.passed.add(report.nodeid)


def show_agent_startup_output():
    """Print the text ssh-agent writes when it starts, which keychain parses, then stop that agent."""
    with tempfile.TemporaryDirectory(prefix="kc-probe-") as directory:
        started = subprocess.run(["ssh-agent", "-s", "-a", os.path.join(directory, "agent.sock")],
                                 capture_output=True, text=True, check=False)
        print(f"ssh-agent -s: status={started.returncode} stdout={started.stdout!r} stderr={started.stderr!r}",
              flush=True)
        pid = re.search(r"SSH_AGENT_PID=([0-9]+)", started.stdout)
        if pid:
            os.kill(int(pid.group(1)), signal.SIGTERM)


def main():
    if not sys.platform.startswith(sys.argv[1]) or os.getuid() == 0:
        raise RuntimeError(f"Expected unprivileged {sys.argv[1]}, got {sys.platform} uid={os.getuid()}")
    print(sys.version, sys.platform, os.uname(), flush=True)
    for tool in ("ps", "ssh-agent", "ssh-add", "ssh-keygen"):
        location = shutil.which(tool)
        if location is None:
            raise RuntimeError(f"Required test tool missing: {tool}")
        print(f"{tool}: {location}", flush=True)
    subprocess.run(["ssh", "-V"], check=True)
    show_agent_startup_output()
    live = RequiredLiveTests()
    result = pytest.main([
        "-v", "--tb=short", "-rs",
        "tests/test_runtime.py", "tests/test_agent_visibility.py",
        "tests/test_cli_startup.py", "tests/test_agent_lifecycle_e2e.py",
    ], plugins=[live])
    required = {
        "tests/test_runtime.py::test_supported_process_list_returns_list",
        "tests/test_runtime.py::test_real_ps_discovers_agent_launched_from_long_path",
        *{f"tests/test_agent_lifecycle_e2e.py::test_agent_reuse_preserves_loaded_key[{value}]"
          for value in ("None", "20", "80")},
    }
    missing = required - live.passed
    if missing:
        print(f"Required live tests did not pass: {sorted(missing)}", file=sys.stderr)
    return int(result) or int(bool(missing))


if __name__ == "__main__":
    sys.exit(main())
