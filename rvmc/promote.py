"""Stage 3 — promotion: export the finished work into ``<drive>/exhibition/``.

The research-side exporter of the promotion flow (research/29; the §8 handoff).
It assembles the bundle from the drive + registry — the five inputs all resolve
from one root now (research/68): the plugin dir (``work/plugin/<id>/``), the VM
instance + its catalog base, the ``ready`` snapshot, the conservation archive
(``work/archive/``), and provenance. The bundle format itself lives in
``vmctl_core.promotion`` so the exhibition importer agrees by construction.

Deliberate choices:
* **thin by default** — the overlay qcow2 is copied AS THE DELTA (no
  ``qemu-img convert`` flatten); the importer rebases it onto its own copy of
  the golden base, resolved by sha256. ``include_base=True`` ships the golden
  too (GBs) for an institute that doesn't have it.
* **a running VM refuses to export** — copying a live overlay yields a torn
  disk. Stop (or snapshot-quiesce) first; the error says so.
* **re-export overwrites** the same ``<plugin>-<version>/`` bundle — the drive
  holds the latest export per version; bump the plugin version for history.
* git save-points are not built yet (backlog #1) — ``PROVENANCE.yaml`` carries
  an empty ``git_commit`` until they land.
"""

from __future__ import annotations

import logging
import shutil
import time
from pathlib import Path

from vmctl_core import promotion
from vmctl_core.drive import InstanceRecipe
from vmctl_core.plugins.spec import MANIFEST_FILENAME, PluginManifest

log = logging.getLogger(__name__)

READY_SNAPSHOT = "ready"


class PromotionExporter:
    def __init__(self, ctl) -> None:
        self.ctl = ctl

    def bundles(self, pid: str, *, catalog_url: str = "") -> list[dict]:
        """The bundles already exported onto the drive (name + verify summary).

        When ``catalog_url`` is given (the evmc-catalog reading the same drives),
        a verified bundle also carries ``download_url`` — the catalog's baked,
        self-contained zip for a dedicated exhibition host."""
        exdir = self.ctl.drive(pid).exhibition_dir
        base = catalog_url.rstrip("/")
        out = []
        for d in sorted(p for p in exdir.iterdir() if p.is_dir()) if exdir.is_dir() else []:
            v = promotion.verify_bundle(d)
            entry = {"name": d.name, "ok": v["ok"], "files": v["files"]}
            if base:
                # the catalog keys on the drive dir name (== project id) + bundle name
                entry["download_url"] = (
                    f"{base}/api/v1/catalog/{pid}/{d.name}/download.zip" if v["ok"] else None
                )
            out.append(entry)
        return out

    def promote(
        self,
        pid: str,
        plugin_id: str,
        *,
        instance_id: str | None = None,
        include_base: bool = False,
        include_archive: bool = False,
        by: str = "system",
    ) -> dict:
        drive = self.ctl.drive(pid)
        if not drive.exists:
            raise KeyError(f"no drive for project {pid!r}")

        # 1) the plugin, verbatim
        pdir = self.ctl.spawner.plugins_dir(pid) / plugin_id
        mpath = pdir / MANIFEST_FILENAME
        if not mpath.is_file():
            raise KeyError(f"plugin {plugin_id!r} not found in the project workspace")
        manifest = PluginManifest(**promotion.read_yaml(mpath))

        # 2) the VM instance it was authored against
        inst = self._pick_instance(pid, instance_id, manifest)
        notes: list[str] = []
        if inst is None:
            notes.append("no VM instance — plugin-only bundle (no vm/ artifact)")

        dest = drive.exhibition_dir / f"{manifest.id}-{manifest.version}"
        if dest.exists():
            shutil.rmtree(dest)  # re-export supersedes
        dest.mkdir(parents=True)
        try:
            shutil.copytree(pdir, dest / "plugin")

            vm_section: dict = {}
            ready = ""
            if inst is not None:
                _, be = self.ctl._be(inst.id)
                if be.is_running():
                    raise RuntimeError(
                        f"instance {inst.id} is running — stop it before promoting "
                        "(a live overlay copy would be torn)"
                    )
                base = self.ctl.catalog().get(inst.base_id)
                base_path = base.resolved_path(Path(self.ctl.config.catalog_path).parent)
                vmdir = dest / "vm"
                vmdir.mkdir()
                shutil.copy2(inst.overlay_path, vmdir / "overlay.qcow2")
                shutil.copy2(inst.xml_path, vmdir / "domain.template.xml")
                try:
                    ready = READY_SNAPSHOT if READY_SNAPSHOT in be.snapshot_list() else ""
                except Exception:
                    ready = ""
                if not ready:
                    notes.append(
                        "no 'ready' snapshot on the instance — exhibition will create one on first boot"
                    )
                base_sha = ""
                if include_base:
                    base_sha = promotion.sha256_file(base_path)
                    shutil.copy2(base_path, vmdir / "base.qcow2")
                promotion.write_yaml(
                    vmdir / "base.ref.yaml",
                    {
                        **base.model_dump(),
                        "sha256": base_sha,
                    },
                )

                # macOS aux disks (OpenCore): each is a per-clone overlay on a shared
                # read-only base (clone.py names them <domain>-aux<i>.qcow2 next to the
                # main overlay). Copy each into the bundle + record its base so the
                # packer bakes a baked-multi package. Non-macOS bases have none.
                aux_disks_meta: list[dict] = []
                overlays_dir = Path(inst.overlay_path).parent
                catalog_dir = Path(self.ctl.config.catalog_path).parent
                for i, aux in enumerate(base.hw.aux_disks):
                    aux_overlay = overlays_dir / f"{inst.domain_name}-aux{i}.qcow2"
                    if not aux_overlay.is_file():
                        notes.append(f"aux overlay missing, skipped: {aux_overlay.name}")
                        continue
                    shutil.copy2(aux_overlay, vmdir / f"aux-{i}.qcow2")
                    aux_base = Path(aux.path)
                    if not aux_base.is_absolute():
                        aux_base = (catalog_dir / aux_base).resolve()
                    aux_disks_meta.append(
                        {
                            "overlay": f"vm/aux-{i}.qcow2",
                            "base_path": str(aux_base),
                            "base_sha": promotion.sha256_file(aux_base)
                            if aux_base.is_file()
                            else "",
                            "bus": aux.bus,
                            "boot": aux.boot,
                        }
                    )

                vm_section = {
                    "profile": "fat" if include_base else "thin",
                    "base": {
                        "id": base.id,
                        "os": base.os,
                        "sha256": base_sha,
                        "included": include_base,
                    },
                    "artifact": {
                        "kind": "overlay",
                        "path": "vm/overlay.qcow2",
                        "sha256": promotion.sha256_file(vmdir / "overlay.qcow2"),
                        "ready_snapshot": ready,
                    },
                    "domain_template": "vm/domain.template.xml",
                }
                if aux_disks_meta:
                    vm_section["aux_disks"] = aux_disks_meta
                    # host firmware the baked image can't carry (macOS: OVMF loader path)
                    vm_section["host_requires"] = [base.hw.loader] if base.hw.loader else []
                    notes.append(
                        f"macOS multi-disk: {len(aux_disks_meta)} aux disk(s) — packs as baked-multi"
                    )

            # 3) conservation archive (opt-in: WARCs can be GBs)
            conservation: dict[str, object] = {"included": False}
            archive = drive.archive_dir
            if include_archive and archive.is_dir() and any(archive.iterdir()):
                shutil.copytree(archive, dest / "conservation" / "archive")
                conservation = {"included": True, "archive_path": "conservation/archive"}

            # 4) config seed + provenance + index + checksums
            (dest / "config").mkdir()
            promotion.write_yaml(
                dest / "config" / "exhibition.config.yaml",
                {
                    "vm_name": inst.domain_name if inst else "",
                    "snapshot_name": ready or READY_SNAPSHOT,
                    "plugins": [manifest.id],
                },
            )
            # the promotion IS a save-point (research/29 §5): the bundle stays traceable
            # to an exact, reproducible workspace state.
            git_commit = ""
            try:
                git_commit = self.ctl.savepoints.create(
                    pid, f"promote {manifest.id}-{manifest.version}", by=by
                )["commit"]
            except Exception as e:
                notes.append(f"save-point failed: {e}")
            promotion.write_yaml(
                dest / promotion.PROVENANCE,
                {
                    "origin_project": pid,
                    "git_commit": git_commit,
                    "exported_by": by,
                    "exported_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                    "license": manifest.license,
                },
            )
            promotion.write_yaml(
                dest / promotion.BUNDLE_YAML,
                {
                    "bundle_format": promotion.BUNDLE_FORMAT,
                    "plugin": {
                        "id": manifest.id,
                        "version": manifest.version,
                        "name": manifest.name,
                        "capabilities": manifest.capabilities,
                        "target": manifest.target.model_dump(),
                    },
                    "vm": vm_section,
                    "conservation": conservation,
                    "requires": {"vmctl_core": ">=0.1,<0.2"},
                },
            )
            promotion.write_checksums(dest)

            # 5) the drive records the outcome
            m = drive.load()
            if dest.name not in m.exhibition.bundles:
                m.exhibition.bundles.append(dest.name)
            m.workbench.plugin_id = manifest.id
            if inst is not None and not any(
                r.base_id == inst.base_id for r in m.workbench.instances
            ):
                m.workbench.instances.append(
                    InstanceRecipe(base_id=inst.base_id, ready_snapshot=ready)
                )
            m.stage = "exhibition"
            drive.save(m)

            self.ctl._audit(
                by, "promote", pid, plugin=manifest.id, version=manifest.version, bundle=dest.name
            )
            return {
                "bundle": dest.name,
                "path": str(dest),
                "profile": vm_section.get("profile", "plugin-only"),
                "ready_snapshot": ready,
                "notes": notes,
            }
        except Exception:
            shutil.rmtree(dest, ignore_errors=True)  # no partial bundle dir on failure
            raise

    def _pick_instance(self, pid: str, instance_id: str | None, manifest):
        """Explicit id (must belong to the project), else the target-base match,
        else the project's single instance; None when the project has no VMs."""
        insts = self.ctl.registry.list_instances(pid)
        if instance_id:
            inst = self.ctl.registry.get_instance(instance_id)
            if inst.project_id != pid:
                raise KeyError(f"instance {instance_id!r} is not in project {pid!r}")
            return inst
        want = manifest.target.base_id
        matches = [i for i in insts if want and i.base_id == want]
        if matches:
            return matches[0]
        if len(insts) == 1:
            return insts[0]
        if not insts:
            return None
        raise RuntimeError(
            f"project has {len(insts)} VMs — pass instance_id to pick which one ships"
        )
