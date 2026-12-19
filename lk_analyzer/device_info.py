from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional

from .models import AnalysisReport

_BUILD_VERSION_RE = re.compile(r"^[A-Za-z0-9_]+-[0-9A-Za-z]+-\d{14}-\d{14}$")
_MODEL_PROP_RE = re.compile(
    r"^(?:ro\.product\.(?:model|device|name)|androidboot\.(?:product|device|model)|"
    r"product\.(?:model|device|name)|model\.name)\s*[=:]\s*([^\r\n]{2,64})$",
    re.IGNORECASE,
)


@dataclass
class DeviceIdentity:
    display_name: str
    slug: str
    source: str
    project: Optional[str] = None
    project_code: Optional[str] = None
    build_version: Optional[str] = None
    config_filename: str = "lk.config"


def slugify_device_name(name: str) -> str:
    slug = re.sub(r"[^0-9A-Za-z]+", "_", name.strip()).strip("_").lower()
    slug = re.sub(r"_+", "_", slug)
    return slug or "lk_device"


def _find_build_version(report: AnalysisReport) -> Optional[str]:
    fastboot_addrs = {
        f.address for f in report.subsystem_findings if f.role == "fastboot_init" and f.address is not None
    }
    for se in report.strings:
        val = se.value.strip()
        if not _BUILD_VERSION_RE.match(val):
            continue
        if fastboot_addrs and any(f in fastboot_addrs for f in se.xref_functions):
            return val
    for se in report.strings:
        val = se.value.strip()
        if _BUILD_VERSION_RE.match(val) and se.xref_functions:
            return val
    for se in report.strings:
        val = se.value.strip()
        if _BUILD_VERSION_RE.match(val):
            return val
    return None


def _find_embedded_model(report: AnalysisReport) -> Optional[str]:
    generic = {
        "unknown",
        "default",
        "none",
        "null",
        "model",
        "device",
        "product",
        "android",
        "mtk",
        "mediatek",
        "oppo",
        "realme",
        "oplus",
    }
    for se in report.strings:
        m = _MODEL_PROP_RE.match(se.value.strip())
        if not m:
            continue
        value = m.group(1).strip().strip('"').strip("'")
        if not value or value.lower() in generic or "%" in value:
            continue
        if not all(32 <= ord(c) < 127 for c in value):
            continue
        return value
    return None


def detect_device_identity(report: AnalysisReport, device_override: Optional[str] = None) -> DeviceIdentity:
    build_version = _find_build_version(report)
    project: Optional[str] = None
    project_code: Optional[str] = None
    if build_version:
        parts = build_version.split("-")
        if parts:
            project = parts[0] or None
        if len(parts) > 1:
            project_code = parts[1] or None
    embedded = _find_embedded_model(report)

    if device_override and device_override.strip():
        display_name = device_override.strip()
        slug = slugify_device_name(display_name)
        source = "override"
    elif embedded:
        display_name = embedded
        slug = slugify_device_name(embedded)
        source = "embedded_model"
    elif project:
        display_name = f"{project}-{project_code}" if project_code else project
        slug = slugify_device_name(f"{project}_{project_code}" if project_code else project)
        source = "build_version"
    else:
        short = report.container.sha256[:8]
        display_name = f"LK-{short.upper()}"
        slug = f"lk_{short.lower()}"
        source = "binary_hash"

    return DeviceIdentity(
        display_name=display_name,
        slug=slug,
        source=source,
        project=project,
        project_code=project_code,
        build_version=build_version,
        config_filename=f"{slug}.config",
    )
