"""Stage 3 — promotion: export the finished work into ``<drive>/exhibition/``.

The research-side exporter of the promotion flow (research/29; the §8 handoff).
It assembles the bundle from the drive + registry — the five inputs all resolve
from one root now (research/68): the plugin dir (``work/plugin/<id>/``), the VM
instance + its actual backing image, the ``ready`` snapshot, the conservation archive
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

import json
import logging
import shutil
import subprocess
import time
import xml.etree.ElementTree as ET
from pathlib import Path

from vmctl_core import promotion
from vmctl_core.drive import InstanceRecipe
from vmctl_core.plugins.spec import MANIFEST_FILENAME, PluginManifest

log = logging.getLogger(__name__)

READY_SNAPSHOT = "ready"


def _backing_ref(overlay: Path, catalog_id: str) -> dict:
    """Pin the one standalone backing image supported by the bundle's rebase step."""
    try:
        result = subprocess.run(
            ["qemu-img", "info", "--output=json", "-U", "--backing-chain", str(overlay)],
            check=True,
            capture_output=True,
            text=True,
        )
    except subprocess.CalledProcessError as e:
        raise RuntimeError(f"cannot inspect backing chain for {overlay}: {e.stderr.strip()}") from e
    chain = json.loads(result.stdout)
    if len(chain) != 2:
        raise RuntimeError(
            f"unsupported backing chain for {overlay}: expected overlay + standalone base "
            f"(2 images), found {len(chain)}"
        )
    if any(image["format"] != "qcow2" for image in chain):
        raise RuntimeError(f"unsupported backing chain for {overlay}: expected qcow2 images")
    backing = Path(chain[0].get("full-backing-filename") or chain[0]["backing-filename"])
    if not backing.is_absolute():
        backing = overlay.parent / backing
    backing = backing.resolve()
    if not backing.is_file():
        raise RuntimeError(f"backing file missing for {overlay}: {backing}")
    return {
        "id": catalog_id,
        "filename": backing.name,
        "path": str(backing),
        "resolved_path": str(backing),
        "sha256": promotion.sha256_file(backing),
        "size": backing.stat().st_size,
    }


def _copy_overlay(overlay: Path, dest: Path, catalog_id: str) -> tuple[dict, str]:
    ref = _backing_ref(overlay, catalog_id)
    digest = promotion.sha256_file(overlay)
    shutil.copy2(overlay, dest)
    return ref, digest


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
            # A previous export of this id+version is sealed read-only (see the end of this
            # method), and rmtree cannot remove entries from a read-only directory — take the
            # seal off first. Superseding on purpose is exactly what the seal permits.
            promotion.unseal_bundle(dest)
            shutil.rmtree(dest)  # re-export supersedes
        process = inst is not None and getattr(self.ctl, "_is_process", lambda i: False)(inst)
        provenance = None
        try:
            vm_section: dict = {}
            disk_checks: list[tuple[Path, Path, dict, str]] = []
            ready = ""
            if process:
                _, be = self.ctl._be(inst.id)
                if be.is_running():
                    raise RuntimeError(f"instance {inst.id} is running — stop it before promoting")
                provenance = self._provenance(pid, manifest, by, notes)
                promotion.create_process_bundle(
                    self.ctl.process_dir(inst.domain_name), dest, provenance=provenance
                )
                promotion.unseal_bundle(dest)
                vm_section = promotion.read_yaml(dest / promotion.BUNDLE_YAML)["vm"]
                notes.append(
                    "process snapshots are cold copies — exhibition creates its own 'ready' snapshot"
                )
            else:
                dest.mkdir(parents=True)
            shutil.copytree(pdir, dest / "plugin")

            if inst is not None and not process:
                if getattr(self.ctl, "_is_q800", lambda i: False)(inst):
                    raise RuntimeError(
                        "q800 (process backend) promotion is not supported yet: the bundle "
                        "format and evmc import are libvirt-only (needs disk + PRAM + the ROM "
                        "host prerequisite; plan in research/70e)"
                    )
                _, be = self.ctl._be(inst.id)
                if be.is_running():
                    raise RuntimeError(
                        f"instance {inst.id} is running — stop it before promoting "
                        "(a live overlay copy would be torn)"
                    )
                vmdir = dest / "vm"
                vmdir.mkdir()
                overlay = Path(inst.overlay_path)
                base_ref, overlay_sha = _copy_overlay(
                    overlay, vmdir / "overlay.qcow2", inst.base_id
                )
                disk_checks.append((overlay, vmdir / "overlay.qcow2", base_ref, overlay_sha))
                shutil.copy2(inst.xml_path, vmdir / "domain.template.xml")
                try:
                    ready = READY_SNAPSHOT if READY_SNAPSHOT in be.snapshot_list() else ""
                except Exception:
                    ready = ""
                if not ready:
                    notes.append(
                        "no 'ready' snapshot on the instance — exhibition will create one on first boot"
                    )
                if include_base:
                    shutil.copy2(base_ref["path"], vmdir / "base.qcow2")
                promotion.write_yaml(
                    vmdir / "base.ref.yaml",
                    {
                        **base_ref,
                        "os": manifest.target.os or "",
                    },
                )

                # macOS aux disks (OpenCore): each is a per-clone overlay on a shared
                # read-only base (clone.py names them <domain>-aux<i>.qcow2 next to the
                # main overlay). Copy each into the bundle + record its base so the
                # packer bakes a baked-multi package. Non-macOS bases have none.
                aux_disks_meta: list[dict] = []
                domain = ET.parse(vmdir / "domain.template.xml").getroot()
                disk_sources = set()
                for disk in domain.findall("./devices/disk[@device='disk']"):
                    source_element = disk.find("source")
                    if source_element is None or not source_element.get("file"):
                        raise RuntimeError("cannot promote disk without a file source")
                    aux_overlay = Path(source_element.attrib["file"])
                    if not aux_overlay.is_absolute():
                        raise RuntimeError(f"disk source must be absolute: {aux_overlay}")
                    disk_sources.add(aux_overlay.resolve())
                    if aux_overlay.resolve() == overlay.resolve():
                        continue
                    i = len(aux_disks_meta)
                    aux_ref, aux_sha = _copy_overlay(
                        aux_overlay, vmdir / f"aux-{i}.qcow2", inst.base_id
                    )
                    disk_checks.append((aux_overlay, vmdir / f"aux-{i}.qcow2", aux_ref, aux_sha))
                    target = disk.find("target")
                    boot = disk.find("boot")
                    aux_disks_meta.append(
                        {
                            "overlay": f"vm/aux-{i}.qcow2",
                            "sha256": aux_sha,
                            "base": aux_ref,
                            "base_path": aux_ref["path"],
                            "base_sha": aux_ref["sha256"],
                            "bus": target.get("bus", "sata") if target is not None else "sata",
                            "boot": int(boot.attrib["order"]) if boot is not None else 1,
                        }
                    )
                expected = {overlay.resolve()} | {
                    p.resolve() for p in overlay.parent.glob(f"{inst.domain_name}-aux*.qcow2")
                }
                if not expected <= disk_sources:
                    raise RuntimeError("instance disk overlays do not match domain template")

                vm_section = {
                    "profile": "fat" if include_base else "thin",
                    "base": {
                        **base_ref,
                        "os": manifest.target.os or "",
                        "included": include_base,
                    },
                    "artifact": {
                        "kind": "overlay",
                        "path": "vm/overlay.qcow2",
                        "sha256": overlay_sha,
                        "ready_snapshot": ready,
                    },
                    "domain_template": "vm/domain.template.xml",
                }
                if aux_disks_meta:
                    vm_section["aux_disks"] = aux_disks_meta
                    # host firmware the baked image can't carry (macOS: OVMF loader path)
                    loader = domain.findtext("./os/loader")
                    vm_section["host_requires"] = [loader] if loader else []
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
            promotion.write_yaml(
                dest / promotion.PROVENANCE,
                provenance
                if provenance is not None
                else self._provenance(pid, manifest, by, notes),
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
            # Recheck after assembly: a changed source or torn copy must never get sealed.
            if disk_checks:
                if promotion.read_yaml(dest / promotion.BUNDLE_YAML)["vm"] != vm_section:
                    raise RuntimeError("bundle disk metadata mismatch")
                if promotion.read_yaml(dest / "vm/base.ref.yaml") != {
                    **base_ref,
                    "os": manifest.target.os or "",
                }:
                    raise RuntimeError("base.ref.yaml does not match the backing file")
            for source, copied, ref, digest in disk_checks:
                if _backing_ref(source, inst.base_id) != ref:
                    raise RuntimeError(f"backing file changed during promotion: {source}")
                if any(promotion.sha256_file(p) != digest for p in (source, copied)):
                    raise RuntimeError(f"overlay sha256 mismatch during promotion: {source}")
            if disk_checks and include_base:
                embedded = dest / "vm/base.qcow2"
                if (
                    promotion.sha256_file(embedded) != base_ref["sha256"]
                    or embedded.stat().st_size != base_ref["size"]
                ):
                    raise RuntimeError("included base does not match base.ref.yaml")
            promotion.write_checksums(dest)
            # Seal LAST: from here the bundle is what an exhibition machine will import, and the
            # checksums are what tells it the bundle is intact. Read-only modes keep the ordinary
            # accidents — a stray write from a plugin, a hand-edit, a re-promote that dies halfway
            # — from silently invalidating them years before anyone looks.
            promotion.seal_bundle(dest)
            if process:
                for name in vm_section.get("executables", []):
                    promotion.bundle_path(dest, name).chmod(0o555)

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
            # A failure after seal_bundle leaves a read-only tree that ignore_errors would
            # silently fail to remove, stranding a half-written bundle that the next promote
            # would then try to supersede. Unseal first so the cleanup actually cleans up.
            promotion.unseal_bundle(dest)
            shutil.rmtree(dest, ignore_errors=True)  # no partial bundle dir on failure
            raise

    def _provenance(self, pid, manifest, by, notes) -> dict:
        # the promotion IS a save-point (research/29 §5): the bundle stays traceable
        # to an exact, reproducible workspace state.
        git_commit = ""
        try:
            git_commit = self.ctl.savepoints.create(
                pid, f"promote {manifest.id}-{manifest.version}", by=by
            )["commit"]
        except Exception as e:
            notes.append(f"save-point failed: {e}")
        return {
            "origin_project": pid,
            "git_commit": git_commit,
            "exported_by": by,
            "exported_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "license": manifest.license,
        }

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
