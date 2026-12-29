# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise generation activation and rollback in a private filesystem fixture."""

import hashlib
import os
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from termrecall import lifecycle
from termrecall.installer_contract import (
    DesiredState,
    LifecycleExit,
    LockInfrastructurePlan,
    ProbePlan,
    ProbePrior,
    SetupMode,
    SetupRequest,
    manifest_from_bytes,
    resolve_lifecycle_paths,
)
from termrecall.lifecycle_fs import capture_before


class LifecycleRetentionTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        home = self.root / "home"
        home.mkdir(mode=0o700)
        self.paths = resolve_lifecycle_paths({}, home)
        self.uid = os.getuid()

        self.assertEqual(self._setup(SetupMode.FULL), LifecycleExit.OK)
        self.prior_manifest_bytes = self.paths.manifest.read_bytes()
        self.prior = self._read_manifest()
        self.prior_generation = self.paths.generations / self.prior.generation_id
        self.assert_activation(self.prior)

        self.resource = self.prior_generation / "venv/share/resource.txt"
        self.resource.parent.mkdir(mode=0o700)
        self.resource.write_bytes(b"resource from the original generation\n")
        self.prior_tree = self._prior_tree_snapshot()

        self.paths.state_root.mkdir(parents=True, mode=0o700)
        state_file = self.paths.state_root / "synthetic-state"
        state_file.write_bytes(b"synthetic state\n")
        self.preserved_files = (
            self.paths.bashrc, self.paths.bash_integration, self.paths.autostart,
            self.paths.chooser, state_file,
        )
        self.preserved_images = self._preserved_file_images()

    def _read_manifest(self):
        return manifest_from_bytes(self.paths.manifest.read_bytes(), self.paths, self.uid)

    def _prior_tree_snapshot(self):
        return {
            path.relative_to(self.prior_generation): (
                stat.S_IMODE(path.stat().st_mode), None if path.is_dir() else path.read_bytes(),
            )
            for path in (self.prior_generation, *self.prior_generation.rglob("*"))
        }

    def _preserved_file_images(self):
        return tuple(capture_before(path, self.uid) for path in self.preserved_files)

    def _setup(self, mode, prior=None, injector=lifecycle.NO_FAILURE):
        paths = self.paths
        desired = DesiredState.ENABLE if mode is SetupMode.FULL else DesiredState.PRESERVE
        request = SetupRequest(
            mode=mode, dry_run=False, bash=desired, autostart=desired,
            chooser=desired, layout=desired, source_root=self.root, wheel=None,
            probe_request=None, probe_plan=None, probe_plan_digest=None,
        )
        directory_absent = not paths.config_root.exists()
        lock_absent = not paths.lifecycle_lock.exists()
        plan = ProbePlan(
            probe_schema=1, plan_schema=2, request={}, prerequisites={}, source={},
            prior=ProbePrior(prior is not None, prior), effective={}, actions=(),
            lock_infrastructure=LockInfrastructurePlan(
                directory_path=str(paths.config_root), lock_path=str(paths.lifecycle_lock),
                directory_absent=directory_absent, lock_absent=lock_absent,
                may_create_directory=directory_absent, may_create_lock=lock_absent,
                directory_mode=0o700, lock_mode=0o600,
            ),
            state_fingerprint=lifecycle.semantic_state_fingerprint(request, paths, self.uid),
            rendered="", plan_digest="fixture",
        )

        def install_stub_commands(generation, _wheel, _uid):
            bin_dir = generation / "venv/bin"
            bin_dir.mkdir(mode=0o700)
            for link in paths.command_links:
                exe = bin_dir / link.name
                exe.write_bytes(b"#!/bin/sh\nprintf 'usage: termrecall\\n'\n")
                exe.chmod(0o755)

        # Stub the source probe and packaging only. Use real locking, filesystem
        # checks, activation, and rollback; the help check runs the inert stub.
        with (
            patch.object(lifecycle, "_run_source_probe", return_value=plan),
            patch.object(lifecycle, "_create_generation_venv"),
            patch.object(lifecycle, "_install_generation_wheel", side_effect=install_stub_commands),
        ):
            return lifecycle.execute_setup(plan, request, paths, self.uid, injector)

    def assert_activation(self, manifest):
        generation = self.paths.generations / manifest.generation_id
        self.assertEqual(manifest.schema_version, 2)
        self.assertEqual(os.readlink(self.paths.current), str(generation))
        owned = {obj.path: obj for obj in manifest.owned}
        self.assertEqual(owned[str(self.paths.current)].literal_target, str(generation))
        marker = generation / lifecycle.MARKER_NAME
        self.assertEqual(manifest.marker.path, str(marker))
        self.assertEqual(manifest.marker.content_sha256, hashlib.sha256(marker.read_bytes()).hexdigest())
        for link in self.paths.command_links:
            target = str(self.paths.current / "venv/bin" / link.name)
            self.assertEqual(owned[str(link)].literal_target, target)
            self.assertEqual(os.readlink(link), target)
            self.assertEqual(link.resolve(strict=True), generation / "venv/bin" / link.name)

    def assert_prior_files_preserved(self):
        # Reopen the original absolute path after the transaction, not through current.
        self.assertEqual(self.resource.read_bytes(), b"resource from the original generation\n")
        self.assertEqual(self._prior_tree_snapshot(), self.prior_tree)
        self.assertEqual(self._preserved_file_images(), self.preserved_images)

    def test_upgrade_retains_prior_generation_after_activation(self):
        self.assertEqual(self._setup(SetupMode.UPGRADE, self.prior), LifecycleExit.OK)
        manifest = self._read_manifest()
        self.assertNotEqual(manifest.generation_id, self.prior.generation_id)
        self.assertEqual(manifest.install_id, self.prior.install_id)
        self.assert_activation(manifest)
        self.assert_prior_files_preserved()
        self.assertEqual(manifest.bash_enabled, self.prior.bash_enabled)
        self.assertEqual(manifest.autostart_enabled, self.prior.autostart_enabled)
        self.assertEqual(manifest.chooser, self.prior.chooser)
        self.assertEqual(manifest.layout_enabled, self.prior.layout_enabled)

    def test_repeated_upgrade_does_not_nest_previous_manifests(self):
        manifest = self.prior
        expected_paths = {self.paths.current, *self.paths.command_links}
        for _ in range(4):
            previous = manifest
            self.assertEqual(self._setup(SetupMode.UPGRADE, previous), LifecycleExit.OK)
            manifest = self._read_manifest()
            self.assertEqual({Path(image.path) for image in manifest.rollback_images}, expected_paths)
            self.assert_activation(manifest)

    def test_upgrade_rollback_restores_prior_and_deletes_failed_generation(self):
        current = self.paths.current
        switched_targets = []

        class ObserveCurrentSwitch(lifecycle.FailureInjector):
            def __call__(self, point):
                if point is lifecycle.FailurePoint.AFTER_CURRENT_LINK:
                    switched_targets.append(Path(os.readlink(current)))
                super().__call__(point)

        injector = ObserveCurrentSwitch(lifecycle.FailurePoint.AFTER_CURRENT_LINK)
        self.assertEqual(self._setup(SetupMode.UPGRADE, self.prior, injector), LifecycleExit.ROLLED_BACK)
        self.assertEqual(len(switched_targets), 1)
        self.assertNotEqual(switched_targets[0], self.prior_generation)
        self.assertFalse(os.path.lexists(switched_targets[0]))
        self.assertEqual(set(self.paths.generations.iterdir()), {self.prior_generation})
        self.assertEqual(self.paths.manifest.read_bytes(), self.prior_manifest_bytes)
        self.assert_activation(self._read_manifest())
        self.assert_prior_files_preserved()
