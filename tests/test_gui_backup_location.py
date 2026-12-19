from __future__ import annotations

import shutil
import threading
import unittest
from pathlib import Path
from unittest import mock

from patcher import engine, patcher_gui
from tests.test_backup_location import BackupLocationTestCase
from tests.test_engine import archive_profile_for


class GuiBackupLocationTests(BackupLocationTestCase):
    def test_install_worker_gives_the_chosen_folder_to_the_engine(self) -> None:
        app = mock.Mock()
        app._diagnostic_lock = threading.Lock()
        app._validated_context.return_value = (Path("selected-game"), "25080141")
        app._require_backup_root.return_value = self.custom

        with (
            mock.patch.object(patcher_gui, "INSTALLATION_SUSPENDED", False),
            mock.patch.object(patcher_gui, "PatchEngine") as engine_class,
        ):
            engine_class.return_value.load_archives.side_effect = engine.PatcherError(
                "parar aqui"
            )
            patcher_gui.PatcherApp._install_worker(app, "selected-game")

        kwargs = engine_class.call_args.kwargs
        self.assertEqual(kwargs["backup_root"], self.custom)
        self.assertEqual(kwargs["lock_root"], self.default)

    def test_restore_worker_gives_the_chosen_folder_to_the_engine(self) -> None:
        app = mock.Mock()
        app._validated_context.return_value = (Path("selected-game"), "25080141")
        app._require_backup_root.return_value = self.custom
        app._ui.side_effect = lambda callback: callback()

        with (
            mock.patch.object(patcher_gui, "messagebox"),
            mock.patch.object(patcher_gui, "PatchEngine") as engine_class,
        ):
            patcher_gui.PatcherApp._restore_worker(app, "selected-game")

        app.backup_var.set.assert_called_once_with(str(self.custom))

        kwargs = engine_class.call_args.kwargs
        self.assertEqual(kwargs["backup_root"], self.custom)
        self.assertEqual(kwargs["lock_root"], self.default)

    def test_interrupted_installation_is_detected_in_the_chosen_folder(self) -> None:
        game = self.make_game()
        self.install(game, self.custom)
        manifest = next(self.custom.glob("*/*/manifest.json"))
        manifest.write_text("{truncado", encoding="utf-8")

        self.assertEqual(
            patcher_gui.PatcherApp._pending_transactions(game, self.custom),
            [manifest],
        )

    def test_folder_changed_during_the_download_aborts_the_install(self) -> None:
        game = self.make_game()
        original = (game / "sd" / "sd.bdt").read_bytes()
        payload = self.root / "payload"
        payload.mkdir()
        (payload / "voice.bnk").write_bytes(b"VOICE")

        def download_while_another_window_changes_the_folder(*_a, **_k) -> Path:
            engine.change_backup_root(str(self.disk))
            return payload

        app = mock.Mock()
        app._diagnostic_lock = threading.Lock()
        app._validated_context.return_value = (game, "ok")
        app._require_backup_root = engine.require_backup_root
        with (
            mock.patch.object(patcher_gui, "INSTALLATION_SUSPENDED", False),
            mock.patch.object(
                patcher_gui,
                "SUPPORTED_AUDIO_PROFILE",
                archive_profile_for(game / "sd"),
            ),
            mock.patch.object(
                patcher_gui,
                "ensure_patch_data",
                download_while_another_window_changes_the_folder,
            ),
            mock.patch.object(
                patcher_gui,
                "build_authenticated_plan",
                lambda patcher, directory, **_k: patcher.build_plan(directory),
            ),
            mock.patch.object(patcher_gui, "messagebox"),
        ):
            patcher_gui.PatcherApp._install_worker(app, str(game))

        self.assertEqual((game / "sd" / "sd.bdt").read_bytes(), original)
        self.assertEqual(list(self.default.glob("*/*/manifest.json")), [])
        error = app._report_failure.call_args.kwargs["exc"]
        self.assertIsInstance(error, engine.BackupLocationError)

    def test_choosing_a_folder_with_an_interrupted_install_warns(self) -> None:
        game = self.make_game()
        self.install(game, self.custom)
        next(self.custom.glob("*/*/manifest.json")).write_text(
            "{truncado", encoding="utf-8"
        )
        app = mock.Mock()
        app.path_var.get.return_value = str(game)

        with mock.patch.object(patcher_gui, "messagebox") as dialogs:
            patcher_gui.PatcherApp._apply_backup_choice(app, str(self.disk))

        dialogs.showwarning.assert_called_once()
        self.assertIn("Não abra o jogo", dialogs.showwarning.call_args.args[1])

    def test_accepted_choice_updates_the_field(self) -> None:
        app = mock.Mock()
        app.path_var.get.return_value = ""

        with mock.patch.object(patcher_gui, "messagebox") as dialogs:
            patcher_gui.PatcherApp._apply_backup_choice(app, str(self.disk))

        app.backup_var.set.assert_called_once_with(str(self.custom))
        dialogs.showerror.assert_not_called()

    def test_refused_choice_explains_and_keeps_the_field(self) -> None:
        app = mock.Mock()
        game = self.make_game()

        with mock.patch.object(patcher_gui, "messagebox") as dialogs:
            patcher_gui.PatcherApp._apply_backup_choice(app, str(game))

        app.backup_var.set.assert_not_called()
        dialogs.showerror.assert_called_once()

    def test_missing_folder_is_only_abandoned_when_the_user_confirms(self) -> None:
        engine.change_backup_root(str(self.disk))
        shutil.rmtree(self.disk)

        for answer, expected in ((False, self.custom), (True, self.default)):
            with self.subTest(answer=answer):
                app = mock.Mock()
                app.path_var.get.return_value = ""
                with mock.patch.object(patcher_gui, "messagebox") as dialogs:
                    dialogs.askyesno.return_value = answer
                    patcher_gui.PatcherApp._apply_backup_choice(app, str(self.default))

                dialogs.askyesno.assert_called_once()
                self.assertIn("nada se perde", dialogs.askyesno.call_args.args[1])
                self.assertEqual(engine.load_backup_root(), expected)
                self.assertEqual(app.backup_var.set.called, answer)


if __name__ == "__main__":
    unittest.main()
