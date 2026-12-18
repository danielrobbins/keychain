# SPDX-License-Identifier: GPL-3.0-only
"""The startup recipe is plain shell code, shared with both manuals."""

import textwrap

import pytest

from keychain import docs, main


def run(capsys, *args):
    with pytest.raises(SystemExit) as ex:
        main.main(list(args))
    result = capsys.readouterr()
    assert ex.value.code == 0, result.err
    return result.out


@pytest.mark.parametrize(
    "shell, path", [("bash", ".bash_profile"), ("fish", ".config/fish/config.fish"), ("zsh", ".zshrc")]
)
def test_setup_prints_the_manual_recipe_without_touching_home(shell, path, monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("SHELL", f"/usr/local/bin/{shell}")
    monkeypatch.setattr(main.state.KeychainState, "build", lambda *a, **kw: pytest.fail("unexpected state probe"))
    recipe = run(capsys, "setup")
    assert recipe.startswith(f"# {shell.capitalize()}: ~/{path}\n")
    assert recipe.endswith("\n")
    assert "\x1b" not in recipe
    assert f"keychain add --eval --shell {shell}" in recipe
    monkeypatch.setenv("SHELL", "/bin/other")
    assert run(capsys, "setup", "--shell", shell, "--quiet") == recipe
    assert not list(tmp_path.iterdir())
    manual = run(capsys, "man", "--no-color", "--no-pager", "topic:env")
    assert textwrap.indent(recipe, "    ") in manual
    assert "setup:" not in manual
    assert "setup:" not in run(capsys, "man", "--roff")


@pytest.mark.parametrize("shell", [None, "/bin/unknown"])
def test_unknown_login_shell_gives_explicit_alternative(shell, capsys, monkeypatch):
    if shell is None:
        monkeypatch.delenv("SHELL", raising=False)
    else:
        monkeypatch.setenv("SHELL", shell)
    with pytest.raises(SystemExit) as ex:
        main.main(["setup"])
    assert ex.value.code != 0
    result = capsys.readouterr()
    assert not result.out
    assert "keychain setup --shell" in result.err
    assert run(capsys, "setup", "--shell=bash").startswith("# Bash:")


def test_stale_docs_explain_how_to_rebuild(monkeypatch, capsys):
    monkeypatch.setattr(docs, "_payload", lambda: {})
    with pytest.raises(SystemExit) as ex:
        main.main(["setup", "--shell", "bash"])
    assert ex.value.code == 1
    result = capsys.readouterr()
    assert not result.out
    assert "python3 scripts/build_doc_texts.py" in result.err


@pytest.mark.parametrize("shell", ["sh", "csh"])
def test_eval_formats_are_not_startup_recipes(shell, capsys):
    with pytest.raises(SystemExit) as ex:
        main.main(["setup", "--shell", shell])
    assert ex.value.code != 0
    result = capsys.readouterr()
    assert not result.out
    assert "choose from: bash, zsh, fish" in result.err


@pytest.mark.parametrize("args", [["setup", "--write"], ["setup", "--shell", "unknown"]])
def test_bad_invocations_fail_before_agent_setup(args, monkeypatch, capsys):
    monkeypatch.setattr(main.state.KeychainState, "build", lambda *a, **kw: pytest.fail("unexpected state probe"))
    with pytest.raises(SystemExit) as ex:
        main.main(args)
    assert ex.value.code != 0
    result = capsys.readouterr()
    assert not result.out
    assert args[1] in result.err
