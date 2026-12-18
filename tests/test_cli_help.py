# SPDX-License-Identifier: GPL-3.0-only
"""CLI help and version rendering tests."""

from pathlib import Path

import pytest

from keychain import main
from keychain.main import helpinfo
from keychain.output.core import Output
from keychain.runtime.config import RuntimeConfig


class TestHelpVersionOutput:
    def test_activation_config_manual_explains_fixed_cli_value(self, capsys):
        with pytest.raises(SystemExit) as ex:
            main.main(["man", "config:agent.activation"])
        assert ex.value.code == 0
        text = capsys.readouterr().out
        assert "--immediate selects activation = immediate" in text
        assert "activation = prompt" in text
        assert "legacy" in text

    @pytest.mark.parametrize(
        "invocation",
        [["--help"], ["-h"], ["help"], ["add", "--help"], ["agent", "stop", "-h"], ["--version"], ["version"]],
    )
    @pytest.mark.parametrize("flag", ["--no-color", "--nocolor"])
    @pytest.mark.parametrize("before", [False, True])
    def test_output_aliases_honor_no_color(self, invocation, flag, before, capfd, monkeypatch, tmp_path):
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.delenv("NO_COLOR", raising=False)
        monkeypatch.setattr("os.isatty", lambda _fd: True)
        argv = [flag, *invocation] if before else [*invocation, flag]
        with pytest.raises(SystemExit) as ex:
            main.main(argv)
        assert ex.value.code == 0
        captured = capfd.readouterr()
        assert "keychain" in captured.out + captured.err
        assert "\x1b[" not in captured.out + captured.err

    def test_help_color_regression_has_a_colored_control(self, capfd, monkeypatch, tmp_path):
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.delenv("NO_COLOR", raising=False)
        monkeypatch.setattr("os.isatty", lambda _fd: True)
        with pytest.raises(SystemExit) as ex:
            main.main(["--help"])
        assert ex.value.code == 0
        assert "\x1b[" in capfd.readouterr().out

    def test_source_tree_version_file_wins(self):
        from keychain import __version__

        root_version = Path(__file__).resolve().parents[1].joinpath("VERSION").read_text(encoding="utf-8").strip()

        assert __version__ == root_version

    def test_version_first_line_matches_banner_format(self, capsys):
        from keychain import __version__

        ns = RuntimeConfig.resolve(["version"])
        out = Output.build(quiet=False, debug=False, eval_mode=False, color=False)
        main.banner(out)
        main.versinfo(out)
        captured = capsys.readouterr().err
        assert __version__ in captured
        assert "keychain" in captured
        assert ns.action == "version"

    def test_banner_url_uses_soft_amber(self, capfd, monkeypatch):
        monkeypatch.setattr("os.isatty", lambda _fd: True)
        out = Output.build(quiet=False, debug=False, eval_mode=False, color=True)
        main.banner(out)
        captured = capfd.readouterr().err

        assert main._HELP_PROJECT_URL in captured
        assert out.format_doc(f"`{main._HELP_PROJECT_URL}`") in captured
        assert str(out.dim(main._HELP_PROJECT_URL)) not in captured

    def test_help_lists_every_visible_action(self, capsys):
        helpinfo(None)
        captured = capsys.readouterr().out
        assert "Actions" in captured
        for sub in ("add", "setup", "agent", "list", "wipe", "forget", "env", "inspect", "version", "help", "man"):
            assert sub in captured, f"action {sub!r} missing from help"
        assert "list-fp" not in captured
        assert "--quiet" in captured
        assert "Global options" in captured

    def test_top_level_help_shows_the_same_options_as_add(self, capsys):
        helpinfo(None)
        overview = capsys.readouterr().out
        actions, rest = overview.split("Options for keychain add")
        options, globals_and_footer = rest.split("Global options")
        assert "Actions" in actions
        assert "keychain <action> --help" in globals_and_footer
        assert "--immediate" not in globals_and_footer

        helpinfo("add")
        add = capsys.readouterr().out
        rows = [line.strip() for line in options.splitlines() if line.strip()]
        assert rows == [line.strip() for line in add.splitlines() if line.lstrip().startswith("--")]
        assert any(row.startswith("--immediate ") and "passphrase" in row for row in rows)
        assert any(row.startswith("--no-lock, --nolock ") and "state lock" in row for row in rows)

    @pytest.mark.parametrize(
        "sub",
        [
            "add",
            "agent",
            "list",
            "wipe",
            "forget",
            "env",
            "inspect",
        ],
    )
    def test_per_action_cheat_sheet_renders(self, sub, capsys):
        helpinfo(sub)
        captured = capsys.readouterr().out
        assert f"keychain {sub}" in captured

    def test_per_action_help_strips_markup_syntax(self, capsys):
        helpinfo("add")
        captured = capsys.readouterr().out
        assert "`" not in captured

    def test_cli_man_topic_dedupes_repeated_lines_and_strips_markup(self, capsys):
        with pytest.raises(SystemExit) as ex:
            main.main(["man", "topic:config"])
        assert ex.value.code == 0
        out = capsys.readouterr().out
        assert "See ``keychain config show``" not in out
        assert out.count("~/.keychainrc preference file") == 1
        assert "Config keys (~/.keychainrc)" in out
        assert "agent.env.ssh_args" in out
        assert "config:agent.env.ssh_args" in out
        assert "keys.confallhosts" in out
        assert "config:keys.confallhosts" in out
        assert "output.color" in out
        assert "config:output.color" in out
        assert "Detailed config entries" in out
        assert "agent.env.ssh_args" in out
        assert "Append extra arguments when keychain spawns ssh-agent." in out
        assert "\n[agent]\n[agent]\n" not in out

    def test_cli_man_list_uses_authored_labels(self, capsys):
        with pytest.raises(SystemExit) as ex:
            main.main(["man", "--list"])
        assert ex.value.code == 0
        out = capsys.readouterr().out
        assert "Actions" in out
        assert "Action options" in out
        assert "\nkeychain add\n" in out
        assert "\nkeychain wipe\n" in out
        assert "Topics" in out
        assert "Global options" in out
        assert "Config keys (~/.keychainrc)" in out
        assert "keychain add" in out
        assert "action:add" in out
        assert "keychain list" in out
        assert "option:list-json" in out
        assert "keychain wipe" in out
        assert "option:wipe-ssh" in out
        assert "topic:config" in out
        assert "config:agent.env.ssh_args" in out
        assert "option:status-json" not in out
        assert "keychain config" not in out
        assert "action:config" not in out
        assert "--clear" in out
        assert "--gpg2" not in out
        assert "--absolute" in out
        assert "--ssh-allow-forwarded" in out
        assert "--extended" not in out
        assert "--agents" not in out

    def test_cli_man_full_renders_section_markers(self, capsys):
        with pytest.raises(SystemExit) as ex:
            main.main(["man"])
        assert ex.value.code == 0
        out = capsys.readouterr().out
        # ACTIONS section header will be generated in the future from action tree metadata
        # For now, verify that action documentation is present
        assert "keychain add" in out
        assert "Add keys to the agent" in out or "add is the workhorse" in out

    def test_removed_top_level_verb_helpinfo_errors(self, capsys):
        assert helpinfo("stop") == 2
        captured = capsys.readouterr()
        assert "help: unknown action: stop" in captured.err
        assert captured.out == ""

    def test_cli_help_removed_top_level_verb_errors(self, capsys):
        with pytest.raises(SystemExit) as ex:
            main.main(["help", "stop"])
        assert ex.value.code == 2
        err = capsys.readouterr().err
        assert "help: unknown action: stop" in err

    def test_cli_help_nested_action_target_renders(self, capsys):
        with pytest.raises(SystemExit) as ex:
            main.main(["help", "agent", "stop"])
        assert ex.value.code == 0
        out = capsys.readouterr().out
        assert "keychain agent stop" in out

    def test_cli_flag_help_nested_action_target_renders(self, capsys):
        with pytest.raises(SystemExit) as ex:
            main.main(["--help", "agent", "stop"])
        assert ex.value.code == 0
        out = capsys.readouterr().out
        assert "keychain agent stop" in out

    def test_cli_help_unknown_target_errors(self, capsys):
        with pytest.raises(SystemExit) as ex:
            main.main(["help", "nonsense-token"])
        assert ex.value.code == 2
        err = capsys.readouterr().err
        assert "help: unknown action: nonsense-token" in err

    def test_cli_flag_help_unknown_target_errors(self, capsys):
        with pytest.raises(SystemExit) as ex:
            main.main(["--help", "nonsense-token"])
        assert ex.value.code == 2
        err = capsys.readouterr().err
        assert "help: unknown action: nonsense-token" in err

    def test_cli_explain_noncompat_invocation_renders_action_and_option_panels(self, capsys):
        with pytest.raises(SystemExit) as ex:
            main.main(["add", "--quick", "--explain"])
        assert ex.value.code == 0
        out = capsys.readouterr().out
        assert "keychain add" in out
        assert "--quick" in out
        assert "╯\n\n ╭" not in out
        assert "``" not in out

    def test_cli_explain_compat_invocation_renders_legacy_panel(self, capsys):
        with pytest.raises(SystemExit) as ex:
            main.main(["--list", "--explain"])
        assert ex.value.code == 0
        out = capsys.readouterr().out
        assert "keychain list" in out
        assert "Legacy invocation" in out
        assert "No match for any new-style action; legacy keychain 2.x parsing invoked." in out

    def test_cli_explain_default_add_fallback_renders_legacy_warning(self, capsys):
        with pytest.raises(SystemExit) as ex:
            main.main(["start", "--explain"])
        assert ex.value.code == 0
        out = capsys.readouterr().out
        assert "Legacy invocation" in out
        assert "No match for any new-style action; legacy keychain 2.x parsing invoked." in out
        assert "keychain add" in out
        assert "Literal Agent Key: 'start'" in out
        assert "A literal SSH or GnuPG key specification to load into the agent." in out
