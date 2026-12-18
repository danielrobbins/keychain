# SPDX-License-Identifier: GPL-3.0-only
"""Build and exercise distribution artifacts outside the source checkout."""

import hashlib
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import venv
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def distribution_tree(tmp_path, monkeypatch):
    tree = tmp_path / "source"
    tree.mkdir()
    for name in ("src", "scripts", "man"):
        shutil.copytree(
            ROOT / name, tree / name, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo", "*.egg-info")
        )
    for name in ("Makefile", "VERSION", "pyproject.toml", "MANIFEST.in", "README.md", "LICENSE"):
        shutil.copy2(ROOT / name, tree / name)
    home = tmp_path / "home"
    home.mkdir()
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    for name in ("PYTHONPATH", "PYTHONHOME", "KEYCHAIN_CONFIG", "KEYCHAIN_BUILD_ACTIVATION"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("NO_COLOR", "1")
    return tree


def run(argv, cwd):
    result = subprocess.run(argv, cwd=cwd, text=True, capture_output=True, timeout=120)
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout + result.stderr


@pytest.mark.skipif(os.name == "nt" or not shutil.which("make"), reason="man-page Makefile requires POSIX tools")
def test_man_page_rebuilds_when_version_changes(distribution_tree, monkeypatch):
    tree = distribution_tree
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1700000000")
    run(["make", "keychain.1", f"PYTHON={sys.executable}"], tree)
    page = tree / "keychain.1"
    version = (tree / "VERSION").read_text().strip()
    assert f'"2023-11-14" "keychain {version}"' in page.read_text()

    (tree / "VERSION").write_text("9.9.9\n")
    run(["make", "--what-if=VERSION", "keychain.1", f"PYTHON={sys.executable}"], tree)
    assert '"2023-11-14" "keychain 9.9.9"' in page.read_text()


@pytest.mark.skipif(os.name == "nt" or not shutil.which("make"), reason="release Makefile requires POSIX tools")
def test_release_artifacts_include_matching_manual(distribution_tree, monkeypatch):
    tree = distribution_tree
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1700000000")
    run(["make", "-j2", "release-artifacts", f"PYTHON={sys.executable}"], tree)
    version = (tree / "VERSION").read_text().strip()
    dist = tree / "dist"
    page = dist / "keychain.1"
    artifact = dist / f"keychain-{version}.pyz"
    assert page.is_file()
    assert f'"2023-11-14" "keychain {version}"' in page.read_text(encoding="utf-8")
    assert run([sys.executable, "-I", str(artifact), "man", "--roff"], tree.parent) == page.read_text(encoding="utf-8")

    checksums = {name: digest for digest, name in (line.split() for line in (dist / "SHA256SUMS").read_text().splitlines())}
    assert set(checksums) == {artifact.name, page.name}
    for name, digest in checksums.items():
        assert digest == hashlib.sha256((dist / name).read_bytes()).hexdigest()

    run(["make", "clean"], tree)
    assert not page.exists()
    assert not (tree / "keychain.1").exists()


@pytest.mark.skipif(os.name == "nt" or not shutil.which("make"), reason="man-page installation requires POSIX tools")
@pytest.mark.parametrize("options, destination", [
    ([], "usr/local/share/man/man1/keychain.1"),
    (["PREFIX=/usr"], "usr/share/man/man1/keychain.1"),
    (["PREFIX=/opt/Keychain Suite"], "opt/Keychain Suite/share/man/man1/keychain.1"),
    (["PREFIX=/usr", "MANDIR=/opt/manual pages"], "opt/manual pages/man1/keychain.1"),
])
def test_install_man_stages_only_manual(distribution_tree, options, destination):
    tree = distribution_tree
    stage = tree.parent / "package staging"
    run(["make", "install-man", f"DESTDIR={stage}", f"PYTHON={sys.executable}", *options], tree)
    installed = stage / destination
    assert installed.read_bytes() == (tree / "keychain.1").read_bytes()
    assert stat.S_IMODE(installed.stat().st_mode) == 0o644
    assert [path for path in stage.rglob("*") if path.is_file()] == [installed]
    assert not (tree / "keychain.pyz").exists()


@pytest.mark.skipif(os.name == "nt" or not shutil.which("make"), reason="zipapp Makefile requires POSIX tools")
def test_portable_zipapp_excludes_bytecode_and_runs(distribution_tree):
    tree = distribution_tree
    package = tree / "src" / "keychain"
    for name in ("stale.pyc", "stale.pyo", "__pycache__/stale.cpython-39.pyc"):
        path = package / name
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(b"stale bytecode")

    run(["make", "keychain.pyz"], tree)
    artifact = tree / "keychain.pyz"
    with zipfile.ZipFile(artifact) as archive:
        names = archive.namelist()
        assert not [name for name in names if name.endswith((".pyc", ".pyo")) or "__pycache__" in name.split("/")]
        assert "keychain/main.py" in names
        assert "keychain/docs/_doc_texts.json" in names
        assert archive.read("keychain/VERSION").decode().strip() == (tree / "VERSION").read_text().strip()

    version = (tree / "VERSION").read_text().strip()
    assert f"keychain {version}" in run([sys.executable, "-I", str(artifact), "version"], tree.parent)
    assert "--confirm" in run([sys.executable, "-I", str(artifact), "man", "--list"], tree.parent)
    assert "if status is-interactive" in run(
        [sys.executable, "-I", str(artifact), "setup", "--shell", "fish"], tree.parent
    )


@pytest.mark.skipif(os.name == "nt" or not shutil.which("make"), reason="zipapp Makefile requires POSIX tools")
@pytest.mark.parametrize("override_shebang", [False, True])
def test_precompiled_zipapp_loads_bytecode(distribution_tree, override_shebang):
    tree = distribution_tree
    # A separate venv proves the build is using PYTHON, not python3 from PATH.
    builder = tree.parent / "builder"
    venv.EnvBuilder().create(builder)
    python = str(builder / "bin" / "python")
    options = [f"PYTHON={python}"]
    interpreter = sys.executable if override_shebang else python
    if override_shebang:
        options.append(f"PYZ_INTERPRETER={interpreter}")
    (tree / "src/keychain/docs/_doc_texts.json").unlink(missing_ok=True)
    run(["make", "precompiled-pyz", *options], tree)
    artifact = tree / "keychain-precompiled.pyz"
    assert artifact.read_bytes().splitlines()[0] == f"#!{interpreter}".encode()
    with zipfile.ZipFile(artifact) as archive:
        names = archive.namelist()
        sources = [name for name in names if name.endswith(".py")]
        assert "keychain/main.py" in sources
        assert all(f"{name}c" in names for name in sources)
        assert not any("__pycache__" in name for name in names)

    # Check every module, including the bootstrap, with the real ZIP importer.
    # Reject any attempt to compile source, even if the command still succeeds.
    probe = """
import sys, zipfile, zipimport
archive = sys.argv[1]
def reject_source_compilation(event, args):
    if event == 'compile' and str(args[1]).startswith(archive):
        raise RuntimeError('ZIP source compiled instead of loading bytecode: ' + str(args[1]))
sys.addaudithook(reject_source_compilation)
with zipfile.ZipFile(archive) as z:
    for name in z.namelist():
        if name.endswith('.py'):
            parent, _, leaf = name.rpartition('/')
            loader = zipimport.zipimporter(archive + '/' + parent)
            module = leaf[:-3]
            assert loader.get_filename(module).endswith('.pyc'), name
            assert loader.get_code(module) is not None, name
sys.path.insert(0, archive)
from keychain.main import main
main(['version'])
"""
    version = (tree / "VERSION").read_text().strip()
    assert f"keychain {version}" in run([python, "-I", "-c", probe, str(artifact)], tree.parent)
    assert f"keychain {version}" in run([str(artifact), "version"], tree.parent)
    assert "--confirm" in run([str(artifact), "man", "--list"], tree.parent)

    # Building the portable artifact afterwards must not inherit precompiled settings.
    run(["make", "keychain.pyz", f"PYTHON={python}"], tree)
    portable = tree / "keychain.pyz"
    assert portable.read_bytes().splitlines()[0] == b"#!/usr/bin/env python3"
    with zipfile.ZipFile(portable) as archive:
        assert not any(name.endswith(".pyc") for name in archive.namelist())


@pytest.mark.parametrize("activation", [None, "immediate"])
def test_standard_install_from_sdist(distribution_tree, monkeypatch, activation):
    tree = distribution_tree
    if activation:
        monkeypatch.setenv("KEYCHAIN_BUILD_ACTIVATION", activation)
    # The build frontend's default builds an sdist, then a wheel from that sdist.
    # Dependencies are installed with the dev extra; this test needs no network.
    run([sys.executable, "-m", "build", "--no-isolation"], tree)
    wheels = list((tree / "dist").glob("*.whl"))
    assert len(wheels) == 1
    sdists = list((tree / "dist").glob("*.tar.gz"))
    assert len(sdists) == 1
    with tarfile.open(sdists[0]) as archive:
        version_file = archive.extractfile(f"{sdists[0].name[:-7]}/VERSION")
        assert version_file is not None
        assert version_file.read() == (tree / "VERSION").read_bytes()
    with zipfile.ZipFile(wheels[0]) as archive:
        assert "keychain/docs/_doc_texts.json" in archive.namelist()
        assert (
            f'DEFAULT_ACTIVATION = "{activation or "prompt"}"' in archive.read("keychain/_build_defaults.py").decode()
        )
    assert 'DEFAULT_ACTIVATION = "prompt"' in (tree / "src/keychain/_build_defaults.py").read_text()

    installed = tree.parent / "installed"
    venv.EnvBuilder(with_pip=True).create(installed)
    bindir = installed / ("Scripts" if os.name == "nt" else "bin")
    python = bindir / ("python.exe" if os.name == "nt" else "python")
    command = bindir / ("keychain.exe" if os.name == "nt" else "keychain")
    run([str(python), "-m", "pip", "install", "--no-index", "--no-deps", str(wheels[0])], tree.parent)

    version = (tree / "VERSION").read_text().strip()
    assert f"keychain {version}" in run([str(command), "version"], tree.parent)
    assert f"keychain {version}" in run([str(python), "-I", "-m", "keychain", "version"], tree.parent)
    assert "--confirm" in run([str(command), "man", "--list"], tree.parent)
    assert "--confirm" in run([str(command), "add", "--help"], tree.parent)
    assert "[[ $- == *i* ]]" in run([str(command), "setup", "--shell", "bash"], tree.parent)
    probe = "from keychain.runtime.config import RuntimeConfig; print(RuntimeConfig.resolve(['add']).get_value('activation'))"
    assert run([str(python), "-I", "-c", probe], tree.parent).strip() == (activation or "prompt")
    (tree.parent / "home/.keychainrc").write_text("[agent]\nactivation = prompt\n")
    assert run([str(python), "-I", "-c", probe], tree.parent).strip() == "prompt"
    if activation:
        monkeypatch.delenv("KEYCHAIN_BUILD_ACTIVATION")
        run([sys.executable, "-m", "build", "--wheel", "--no-isolation"], tree)
        with zipfile.ZipFile(wheels[0]) as archive:
            assert 'DEFAULT_ACTIVATION = "prompt"' in archive.read("keychain/_build_defaults.py").decode()
        monkeypatch.setenv("KEYCHAIN_BUILD_ACTIVATION", "typo")
        result = subprocess.run(
            [sys.executable, "-m", "build", "--wheel", "--no-isolation"],
            cwd=tree,
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert result.returncode != 0
        assert "invalid choice" in result.stderr


@pytest.mark.skipif(os.name == "nt" or not shutil.which("make"), reason="zipapp Makefile requires POSIX tools")
@pytest.mark.parametrize("target", ["keychain.pyz", "keychain-precompiled.pyz"])
def test_zipapp_activation_build_default(distribution_tree, target):
    tree = distribution_tree
    artifact = tree / target
    probe = """
import sys
sys.path.insert(0, sys.argv[1])
from keychain.runtime.config import RuntimeConfig
print(RuntimeConfig.resolve(['add', *sys.argv[2:]]).get_value('activation'))
"""
    command = [sys.executable, "-I", "-c", probe, str(artifact)]
    run(["make", target, f"PYTHON={sys.executable}", "DEFAULT_ACTIVATION=immediate"], tree)
    assert run(command, tree.parent).strip() == "immediate"
    rc = tree.parent / "home/.keychainrc"
    for setting in ("activation = prompt", "immediate = false"):
        rc.write_text(f"[agent]\n{setting}\n")
        assert run(command, tree.parent).strip() == "prompt"
        assert run([*command, "--immediate"], tree.parent).strip() == "immediate"
    rc.unlink()
    assert 'DEFAULT_ACTIVATION = "prompt"' in (tree / "src/keychain/_build_defaults.py").read_text()
    run(["make", target, f"PYTHON={sys.executable}"], tree)
    assert run(command, tree.parent).strip() == "prompt"
    result = subprocess.run(
        ["make", target, "DEFAULT_ACTIVATION=typo"], cwd=tree, capture_output=True, text=True, timeout=120
    )
    assert result.returncode != 0
    assert "invalid choice" in result.stderr
