from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest
from collections import namedtuple
from pathlib import Path
from unittest import mock

from patcher import engine
from tests.test_engine import archive_profile_for, write_archive


class BackupLocationTestCase(unittest.TestCase):
    """Cada teste usa um perfil local proprio e um jogo ficticio."""

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        environment = mock.patch.dict(
            os.environ,
            {
                "LOCALAPPDATA": str(self.root / "perfil"),
                "XDG_STATE_HOME": str(self.root / "perfil"),
            },
        )
        environment.start()
        self.addCleanup(environment.stop)
        self.default = self.root / "perfil" / "ERPT-BR" / "backups"
        self.disk = self.root / "outro-disco"
        self.disk.mkdir()
        self.custom = self.disk / "ERPT-BR-backups"

    def make_game(self, name: str = "ELDEN RING") -> Path:
        game = self.root / name / "Game"
        sd = game / "sd"
        sd.mkdir(parents=True)
        (game / "eldenring.exe").write_bytes(b"MZ")
        file_hash = engine.hash_path("voice.bnk")
        for stem, data in (("sd", b"A" * 16), ("sd_dlc02", b"B" * 16)):
            write_archive(sd, stem, [(file_hash, 8, 6, 4)], data)
        return game

    def install(self, game: Path, backup_root: Path) -> engine.PatchEngine:
        payload = self.root / "payload"
        payload.mkdir(exist_ok=True)
        (payload / "voice.bnk").write_bytes(b"VOICE")
        patcher = engine.PatchEngine(
            game,
            backup_root=backup_root,
            lock_root=self.default,
            archive_profile=archive_profile_for(game / "sd"),
        )
        patcher.load_archives()
        patcher.apply_plan(patcher.build_plan(payload))
        return patcher


class ChosenFolderTests(BackupLocationTestCase):
    def test_without_configuration_uses_the_previous_default(self) -> None:
        self.assertEqual(engine.load_backup_root(), self.default)

    def test_chosen_folder_receives_a_dedicated_subfolder_and_is_remembered(
        self,
    ) -> None:
        chosen = engine.change_backup_root(str(self.disk))

        self.assertEqual(chosen, self.custom)
        self.assertTrue(self.custom.is_dir())
        self.assertEqual(engine.load_backup_root(), self.custom)

    def test_choosing_the_subfolder_itself_does_not_nest_another_one(self) -> None:
        engine.change_backup_root(str(self.disk))

        self.assertEqual(engine.change_backup_root(str(self.custom)), self.custom)

    def test_can_go_back_to_the_default_folder(self) -> None:
        engine.change_backup_root(str(self.disk))

        self.assertEqual(engine.change_backup_root(str(self.default)), self.default)
        self.assertEqual(engine.load_backup_root(), self.default)

    def test_rejects_empty_and_relative_paths(self) -> None:
        for value in ("", "   ", "backups", os.path.join(".", "backups")):
            with self.subTest(value=value):
                with self.assertRaises(engine.BackupLocationError):
                    engine.change_backup_root(value)
        self.assertEqual(engine.load_backup_root(), self.default)

    def test_rejects_folders_inside_the_game_installation(self) -> None:
        game = self.make_game()
        for chosen in (game, game / "sd", game.parent, game.parent / "extra"):
            with self.subTest(chosen=chosen):
                with self.assertRaisesRegex(
                    engine.BackupLocationError, "pasta do jogo"
                ):
                    engine.change_backup_root(str(chosen))
        self.assertFalse((game.parent / "extra").exists())

    @unittest.skipUnless(os.name == "nt", "limite de caminho do Windows")
    def test_rejects_a_path_too_long_for_the_backup_files(self) -> None:
        deep = self.disk / ("p" * 60) / ("q" * 60)

        with self.assertRaisesRegex(engine.BackupLocationError, "longo"):
            engine.change_backup_root(str(deep))
        self.assertFalse(deep.exists())

    def test_rejects_a_folder_that_is_actually_a_file(self) -> None:
        blocker = self.root / "arquivo.txt"
        blocker.write_text("x", encoding="utf-8")

        with self.assertRaises(engine.BackupError):
            engine.change_backup_root(str(blocker))
        self.assertEqual(engine.load_backup_root(), self.default)


class UnavailableFolderTests(BackupLocationTestCase):
    def test_missing_chosen_folder_is_reported_instead_of_silently_replaced(
        self,
    ) -> None:
        engine.change_backup_root(str(self.disk))
        shutil.rmtree(self.disk)

        with self.assertRaisesRegex(engine.BackupLocationError, "não foi encontrada"):
            engine.require_backup_root()
        self.assertFalse(self.custom.exists())

    def test_leaving_a_missing_folder_requires_explicit_confirmation(self) -> None:
        engine.change_backup_root(str(self.disk))
        shutil.rmtree(self.disk)

        with self.assertRaises(engine.BackupUnverifiedError):
            engine.change_backup_root(str(self.default))

        self.assertEqual(
            engine.change_backup_root(str(self.default), allow_unverified=True),
            self.default,
        )

    def test_damaged_configuration_is_not_ignored(self) -> None:
        engine.change_backup_root(str(self.disk))
        engine.backup_config_path().write_text("{quebrado", encoding="utf-8")

        with self.assertRaises(engine.BackupLocationError):
            engine.load_backup_root()
        with self.assertRaises(engine.BackupUnverifiedError):
            engine.change_backup_root(str(self.disk))
        engine.change_backup_root(str(self.disk), allow_unverified=True)
        self.assertEqual(engine.load_backup_root(), self.custom)

    def test_default_folder_that_was_never_created_is_usable(self) -> None:
        self.assertEqual(engine.require_backup_root(), self.default)


class ActiveBackupTests(BackupLocationTestCase):
    def test_cannot_leave_the_folder_while_the_dubbing_is_installed(self) -> None:
        game = self.make_game()
        engine.change_backup_root(str(self.disk))
        self.install(game, self.custom)

        with self.assertRaisesRegex(engine.BackupLocationError, "Restaure"):
            engine.change_backup_root(str(self.default))
        self.assertEqual(engine.load_backup_root(), self.custom)

    def test_can_leave_the_folder_after_restoring(self) -> None:
        game = self.make_game()
        engine.change_backup_root(str(self.disk))
        patcher = self.install(game, self.custom)
        patcher.restore_current_backup()

        self.assertEqual(engine.change_backup_root(str(self.default)), self.default)

    def test_backup_of_an_updated_game_does_not_lock_the_folder(self) -> None:
        game = self.make_game()
        engine.change_backup_root(str(self.disk))
        self.install(game, self.custom)
        (game / "sd" / "sd.bdt").write_bytes(b"C" * 32)

        self.assertEqual(engine.change_backup_root(str(self.default)), self.default)

    def _installed_with_state(self, state: str | None = None) -> Path:
        game = self.make_game()
        engine.change_backup_root(str(self.disk))
        self.install(game, self.custom)
        if state:
            manifest = next(self.custom.glob("*/*/manifest.json"))
            value = json.loads(manifest.read_text(encoding="utf-8"))
            value["state"] = state
            manifest.write_text(json.dumps(value), encoding="utf-8")
        return game

    def _assert_needs_confirmation(self) -> None:
        with self.assertRaises(engine.BackupUnverifiedError):
            engine.change_backup_root(str(self.default))
        self.assertEqual(engine.load_backup_root(), self.custom)
        self.assertEqual(
            engine.change_backup_root(str(self.default), allow_unverified=True),
            self.default,
        )

    def test_absent_game_requires_confirmation(self) -> None:
        for state in (None, "recovery_required"):
            with self.subTest(state=state):
                shutil.rmtree(self.root / "ELDEN RING", ignore_errors=True)
                shutil.rmtree(self.custom, ignore_errors=True)
                engine.backup_config_path().unlink(missing_ok=True)
                game = self._installed_with_state(state)
                game.parent.rename(self.root / f"desconectado-{state}")

                self._assert_needs_confirmation()

    def test_game_folder_without_archives_requires_confirmation(self) -> None:
        game = self._installed_with_state()
        shutil.rmtree(game / "sd")

        self._assert_needs_confirmation()

    def test_unreadable_manifest_requires_confirmation(self) -> None:
        self._installed_with_state()
        next(self.custom.glob("*/*/manifest.json")).write_text(
            "{truncado", encoding="utf-8"
        )

        self._assert_needs_confirmation()

    def test_confirmation_never_overrides_a_restorable_installation(self) -> None:
        self._installed_with_state()

        with self.assertRaisesRegex(engine.BackupLocationError, "Steam") as raised:
            engine.change_backup_root(str(self.default), allow_unverified=True)
        self.assertNotIsInstance(raised.exception, engine.BackupUnverifiedError)

    def test_leftover_journal_of_an_updated_game_does_not_lock(self) -> None:
        game = self._installed_with_state()
        manifest = next(self.custom.glob("*/*/manifest.json"))
        value = json.loads(manifest.read_text(encoding="utf-8"))
        value["transaction"] = {"cleanup_only": True}
        manifest.write_text(json.dumps(value), encoding="utf-8")
        (game / "sd" / "sd.bdt").write_bytes(b"C" * 32)

        self.assertEqual(engine.change_backup_root(str(self.default)), self.default)

    def test_interrupted_installation_keeps_the_folder_locked(self) -> None:
        game = self.make_game()
        engine.change_backup_root(str(self.disk))
        self.install(game, self.custom)
        manifest = next(self.custom.glob("*/*/manifest.json"))
        value = json.loads(manifest.read_text(encoding="utf-8"))
        value["state"] = "committing"
        manifest.write_text(json.dumps(value), encoding="utf-8")

        with self.assertRaisesRegex(engine.BackupLocationError, "Restaure"):
            engine.change_backup_root(str(self.default))

    def test_cannot_change_the_folder_during_another_operation(self) -> None:
        with engine.GameOperationLock(self._prepared_lock()):
            with self.assertRaisesRegex(engine.PatcherError, "Outra instancia"):
                engine.change_backup_root(str(self.disk))

    def _prepared_lock(self) -> Path:
        self.default.mkdir(parents=True)
        return self.default / ".operation.lock"


class EngineWithChosenFolderTests(BackupLocationTestCase):
    def test_install_and_restore_use_only_the_chosen_folder(self) -> None:
        game = self.make_game()
        original = (game / "sd" / "sd.bdt").read_bytes()

        patcher = self.install(game, self.custom)

        self.assertNotEqual((game / "sd" / "sd.bdt").read_bytes(), original)
        self.assertEqual(len(list(self.custom.glob("*/*/manifest.json"))), 1)
        self.assertEqual(list(self.default.glob("*/*/manifest.json")), [])
        patcher.restore_current_backup()
        self.assertEqual((game / "sd" / "sd.bdt").read_bytes(), original)

    def test_installations_with_different_folders_still_exclude_each_other(
        self,
    ) -> None:
        game = self.make_game()
        self.default.mkdir(parents=True)

        with engine.GameOperationLock(self.default / ".operation.lock"):
            with self.assertRaisesRegex(engine.PatcherError, "Outra instancia"):
                self.install(game, self.custom)

    def test_operation_guard_stops_install_and_restore_before_any_write(
        self,
    ) -> None:
        game = self.make_game()
        original = (game / "sd" / "sd.bdt").read_bytes()
        installed = self.install(game, self.custom)
        dubbed = (game / "sd" / "sd.bdt").read_bytes()

        def refuse() -> None:
            raise engine.BackupLocationError("pasta alterada")

        installed.operation_guard = refuse
        with self.assertRaisesRegex(engine.BackupLocationError, "pasta alterada"):
            installed.restore_current_backup()
        self.assertEqual((game / "sd" / "sd.bdt").read_bytes(), dubbed)

        installed.operation_guard = lambda: None
        installed.restore_current_backup()
        shutil.rmtree(self.custom)
        fresh = engine.PatchEngine(
            game,
            backup_root=self.custom,
            lock_root=self.default,
            operation_guard=refuse,
            archive_profile=archive_profile_for(game / "sd"),
        )
        fresh.load_archives()
        with self.assertRaisesRegex(engine.BackupLocationError, "pasta alterada"):
            fresh.apply_plan(fresh.build_plan(self.root / "payload"))
        self.assertEqual((game / "sd" / "sd.bdt").read_bytes(), original)
        self.assertEqual(list(self.custom.glob("*/*/manifest.json")), [])

    def test_lack_of_space_names_the_folder_and_suggests_another(self) -> None:
        game = self.make_game()
        usage = namedtuple("usage", "total used free")(100, 100, 0)

        with mock.patch.object(engine.shutil, "disk_usage", return_value=usage):
            with self.assertRaises(engine.BackupError) as raised:
                self.install(game, self.custom)

        self.assertIn(str(self.custom), str(raised.exception))
        self.assertIn("Pasta do backup", str(raised.exception))


if __name__ == "__main__":
    unittest.main()
