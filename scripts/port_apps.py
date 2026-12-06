#!/usr/bin/env python3
"""
Audit and port HyperOS Gallery, Weather, and File Manager from an unpacked ROM
into:
  1. A detailed forensic & dependency audit report (audit/)
  2. A KernelSU / Magisk flashable test module (ksu_module/)
  3. An AOSP / MistOS 17 device-tree prebuilt addon package (mistos_dt/)
"""

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

ANDROID_NS = "http://schemas.android.com/apk/res/android"
ET.register_namespace("android", ANDROID_NS)

TARGET_SPECS = {
    "gallery": {
        "packages": ["com.miui.gallery", "com.miui.mediaeditor"],
        "dir_hints": ["miuigallery", "gallery", "mimediaeditor", "mediaeditor"],
        "media_storage": True,
        "location": False,
    },
    "weather": {
        "packages": ["com.miui.weather2", "com.miui.weather"],
        "dir_hints": ["weather", "miuiweather"],
        "media_storage": False,
        "location": True,
    },
    "filemanager": {
        "packages": ["com.android.fileexplorer", "com.mi.android.globalfileexplorer"],
        "dir_hints": ["fileexplorer", "mifileexplorer", "globalfileexplorer"],
        "media_storage": True,
        "location": False,
    },
}

ALL_TARGET_PKGS = {
    p: category
    for category, spec in TARGET_SPECS.items()
    for p in spec["packages"]
}

REQUIRED_MEDIA_PERMS = [
    "android.permission.READ_MEDIA_IMAGES",
    "android.permission.READ_MEDIA_VIDEO",
    "android.permission.READ_MEDIA_AUDIO",
    "android.permission.READ_MEDIA_VISUAL_USER_SELECTED",
    "android.permission.ACCESS_MEDIA_LOCATION",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.MANAGE_EXTERNAL_STORAGE",
    "android.permission.MANAGE_MEDIA",
    "android.permission.WRITE_MEDIA_STORAGE",
    "android.permission.QUERY_ALL_PACKAGES",
]

RUNTIME_MEDIA_PERMS = [
    "android.permission.READ_MEDIA_IMAGES",
    "android.permission.READ_MEDIA_VIDEO",
    "android.permission.READ_MEDIA_AUDIO",
    "android.permission.READ_MEDIA_VISUAL_USER_SELECTED",
    "android.permission.ACCESS_MEDIA_LOCATION",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
]

RUNTIME_LOCATION_PERMS = [
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
]

# Standard AOSP/AndroidX uses-library names that exist in MistOS 17
AOSP_KNOWN_LIBS = {
    "org.apache.http.legacy",
    "android.test.base",
    "android.test.mock",
    "android.test.runner",
    "android.ext.adservices",
    "androidx.window.extensions",
    "androidx.window.sidecar",
    "androidx.camera.extensions.impl",
    "com.android.location.provider",
    "com.google.android.maps",
}

# System-level / non-runtime / privileged permissions typically allowlisted in privapp-permissions
PRIV_PERM_CANDIDATES = {
    "android.permission.WRITE_MEDIA_STORAGE",
    "android.permission.WRITE_SECURE_SETTINGS",
    "android.permission.MANAGE_MEDIA",
    "android.permission.MEDIA_CONTENT_CONTROL",
    "android.permission.INTERACT_ACROSS_USERS",
    "android.permission.INTERACT_ACROSS_USERS_FULL",
    "android.permission.MANAGE_USERS",
    "android.permission.START_ACTIVITIES_FROM_BACKGROUND",
    "android.permission.START_FOREGROUND_SERVICES_FROM_BACKGROUND",
    "android.permission.STOP_APP_SWITCHES",
    "android.permission.REAL_GET_TASKS",
    "android.permission.GET_TASKS",
    "android.permission.STATUS_BAR",
    "android.permission.READ_PRIVILEGED_PHONE_STATE",
    "android.permission.MODIFY_PHONE_STATE",
    "android.permission.MOUNT_UNMOUNT_FILESYSTEMS",
    "android.permission.ACCESS_MTP",
    "android.permission.PACKAGE_USAGE_STATS",
    "android.permission.DELETE_PACKAGES",
    "android.permission.INSTALL_PACKAGES",
    "android.permission.CLEAR_APP_CACHE",
    "android.permission.READ_LOGS",
    "android.permission.DUMP",
    "android.permission.SET_ACTIVITY_WATCHER",
    "android.permission.CONTROL_LOCATION_UPDATES",
    "android.permission.UPDATE_APP_OPS_STATS",
    "android.permission.SUBSTITUTE_NOTIFICATION_APP_NAME",
    "android.permission.LOCAL_MAC_ADDRESS",
    "android.permission.READ_WIFI_CREDENTIAL",
    "android.permission.SCHEDULE_EXACT_ALARM",
    "android.permission.ACCESS_CACHE_FILESYSTEM",
    "android.permission.LOADER_USAGE_STATS",
    "android.permission.READ_SEARCH_INDEXABLES",
}


def run_cmd(cmd, check=True, capture=True):
    return subprocess.run(
        cmd,
        check=check,
        text=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
    )


def aapt2_badging(apk_path: Path):
    res = run_cmd(["aapt2", "dump", "badging", str(apk_path)], check=False)
    info = {
        "package": "",
        "version_code": "",
        "version_name": "",
        "sdk_version": "",
        "target_sdk": "",
        "uses_permissions": [],
        "uses_libraries": [],
        "raw": res.stdout or res.stderr,
    }
    for line in res.stdout.splitlines():
        if line.startswith("package:"):
            m = re.search(r"name='([^']+)'", line)
            if m:
                info["package"] = m.group(1)
            m = re.search(r"versionCode='([^']+)'", line)
            if m:
                info["version_code"] = m.group(1)
            m = re.search(r"versionName='([^']+)'", line)
            if m:
                info["version_name"] = m.group(1)
        elif line.startswith("sdkVersion:"):
            info["sdk_version"] = line.split(":", 1)[1].strip().strip("'")
        elif line.startswith("targetSdkVersion:"):
            info["target_sdk"] = line.split(":", 1)[1].strip().strip("'")
        elif line.startswith("uses-permission:") or line.startswith("uses-permission-sdk-23:"):
            m = re.search(r"name='([^']+)'", line)
            if m and m.group(1) not in info["uses_permissions"]:
                info["uses_permissions"].append(m.group(1))
        elif line.startswith("uses-library:") or line.startswith("uses-library-not-required:"):
            m = re.search(r"'([^']+)'", line)
            if m:
                req = not line.startswith("uses-library-not-required:")
                info["uses_libraries"].append((m.group(1), req))
    return info


def readelf_needed(so_path: Path):
    res = run_cmd(["readelf", "-d", str(so_path)], check=False)
    needed = []
    for line in res.stdout.splitlines():
        if "(NEEDED)" in line:
            m = re.search(r"Shared library:\s*\[([^\]]+)\]", line)
            if m:
                needed.append(m.group(1))
    return needed


def collect_rom_libs(rom_tree: Path):
    """Map .so basename -> list of Paths or (apk_path, entry_name) tuples in extracted ROM partitions."""
    lib_map = {}
    for part in ["product", "product/pangu/system", "product/pangu", "system_ext", "system", "mi_ext", "vendor"]:
        part_dir = rom_tree / part
        if not part_dir.is_dir():
            continue
        for libdir_name in ["lib64", "lib"]:
            d = part_dir / libdir_name
            if not d.is_dir():
                continue
            for p in d.rglob("*.so"):
                if p.is_file():
                    lib_map.setdefault(p.name, []).append(p)
        for sub in ["priv-app", "app"]:
            sdir = part_dir / sub
            if not sdir.is_dir():
                continue
            for p in sdir.rglob("*.so"):
                if p.is_file():
                    lib_map.setdefault(p.name, []).append(p)
    # Also index arm64 .so libraries inside ROM APKs as a last-resort source (e.g. libmialgo_utils.so)
    for apk_path in sorted(rom_tree.rglob("*.apk")):
        if "overlay" in str(apk_path).lower():
            continue
        try:
            with zipfile.ZipFile(apk_path) as zf:
                for name in zf.namelist():
                    if name.startswith("lib/arm64-v8a/") and name.endswith(".so"):
                        lib_map.setdefault(os.path.basename(name), []).append((apk_path, name))
        except Exception:
            continue
    return lib_map


def collect_rom_privapp_xmls(rom_tree: Path, target_pkgs: set):
    """Extract existing privapp-permissions & default-permissions entries from ROM."""
    snippets = {pkg: [] for pkg in target_pkgs}
    for xml_path in rom_tree.rglob("*.xml"):
        if "permissions" not in str(xml_path):
            continue
        try:
            text = xml_path.read_text(errors="ignore")
        except OSError:
            continue
        for pkg in target_pkgs:
            if pkg in text:
                snippets[pkg].append((str(xml_path.relative_to(rom_tree)), text))
    return snippets


def discover_rom_inventory(rom_tree: Path):
    """Find all APKs matching weather/gallery/file/framework across the entire ROM tree."""
    all_interesting = []
    framework_apks = []
    for apk_path in sorted(rom_tree.rglob("*.apk")):
        s = str(apk_path.relative_to(rom_tree)).lower()
        if "overlay" in s:
            continue
        if any(k in s for k in ["framework", "miuisystem", "miui-res", "ext-res", "miuix", "com.miui.rom", "com.miui.core", "miui.system"]):
            framework_apks.append(apk_path)
        if any(k in s for k in ["weather", "gallery", "mediaeditor", "fileexplorer", "filemanager", "files"]):
            badge = aapt2_badging(apk_path)
            all_interesting.append((str(apk_path.relative_to(rom_tree)), badge["package"], badge["version_name"]))
    return framework_apks, all_interesting


def install_apktool_frameworks(rom_tree: Path, framework_apks: list):
    """Install framework APKs (including package 0x12 MIUI resource APK) into apktool."""
    installed = []
    seen = set()
    # Explicitly search for package id 18 (0x12) among framework/app APKs if not already obvious
    candidates = list(framework_apks)
    for extra_glob in ["framework/*.apk", "priv-app/*/*.apk", "app/*/*.apk"]:
        for part in ["system", "system_ext", "product", "product/pangu/system", "mi_ext"]:
            base = rom_tree / part
            if base.is_dir():
                for p in base.glob(extra_glob):
                    if p not in seen and any(k in str(p).lower() for k in ["miui", "hyper", "xiaomi", "framework", "ext"]):
                        candidates.append(p)

    # First ensure standard framework-res.apk is installed cleanly
    candidates.sort(key=lambda p: (
        "framework-res.apk" not in p.name,
        "framework" not in str(p).lower(),
        str(p),
    ))
    for p in candidates:
        if p in seen or not p.is_file():
            continue
        seen.add(p)
        res = run_cmd(["apktool", "if", str(p)], check=False)
        if res.returncode == 0:
            installed.append(f"{p.relative_to(rom_tree)} -> OK")
        else:
            installed.append(f"{p.relative_to(rom_tree)} -> FAIL")

    # Also locate which APK owns package id 18 (0x12) if still missing
    fw_home = Path.home() / ".local/share/apktool/framework"
    if not (fw_home / "18.apk").exists():
        for apk_path in sorted(rom_tree.rglob("*.apk")):
            if apk_path in seen or "overlay" in str(apk_path).lower():
                continue
            r = run_cmd(["aapt2", "dump", "packagename", str(apk_path)], check=False)
            # Quick check with aapt2 dump resources header
            r2 = subprocess.run(
                f"aapt2 dump resources '{apk_path}' 2>/dev/null | head -n 5",
                shell=True, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
            if "id=12 " in r2.stdout or "PackageGroup id=0x12" in r2.stdout or "id=18 " in r2.stdout:
                res = run_cmd(["apktool", "if", str(apk_path)], check=False)
                installed.append(f"[0x12 FOUND] {apk_path.relative_to(rom_tree)} -> {'OK' if res.returncode == 0 else 'FAIL'}")
                break
    return installed


def find_target_apks(rom_tree: Path):
    """Find target APKs across extracted partitions using folder hints + aapt2 badging."""
    candidates = []
    all_hints = {h for s in TARGET_SPECS.values() for h in s["dir_hints"]}

    for part in ["product", "product/pangu/system", "system_ext", "system", "mi_ext"]:
        part_dir = rom_tree / part
        if not part_dir.is_dir():
            continue
        for sub in ["priv-app", "app", "data-app"]:
            base = part_dir / sub
            if not base.is_dir():
                continue
            for app_dir in sorted(base.iterdir()):
                if not app_dir.is_dir():
                    continue
                dlow = app_dir.name.lower()
                apks = sorted(app_dir.glob("*.apk"))
                if not apks:
                    continue
                # Fast check: name hint or scan APK package name if plausible
                if any(h in dlow for h in all_hints) or "miui" in dlow or "mi" in dlow or "file" in dlow:
                    main_apk = apks[0]
                    badge = aapt2_badging(main_apk)
                    pkg = badge["package"].lower()
                    matched_cat = None
                    for tpkg, cat in ALL_TARGET_PKGS.items():
                        if pkg == tpkg.lower():
                            matched_cat = cat
                            break
                    if matched_cat:
                        candidates.append({
                            "category": matched_cat,
                            "package": badge["package"],
                            "partition": part,
                            "install_tier": sub,
                            "app_dir": app_dir,
                            "apk_path": main_apk,
                            "badge": badge,
                        })

    # Fallback full scan if any category wasn't found by dir hints
    found_pkgs = {c["package"].lower() for c in candidates}
    if len({c["category"] for c in candidates}) < len(TARGET_SPECS):
        for apk_path in rom_tree.rglob("*.apk"):
            if "framework" in apk_path.parts or "overlay" in apk_path.parts:
                continue
            badge = aapt2_badging(apk_path)
            pkg = badge["package"].lower()
            if pkg in {p.lower() for p in ALL_TARGET_PKGS} and pkg not in found_pkgs:
                rel = apk_path.relative_to(rom_tree)
                part = rel.parts[0] if len(rel.parts) > 1 else "product"
                tier = rel.parts[1] if len(rel.parts) > 2 else "priv-app"
                cat = next(c for p, c in ALL_TARGET_PKGS.items() if p.lower() == pkg)
                candidates.append({
                    "category": cat,
                    "package": badge["package"],
                    "partition": part,
                    "install_tier": tier,
                    "app_dir": apk_path.parent,
                    "apk_path": apk_path,
                    "badge": badge,
                })
                found_pkgs.add(pkg)

    return candidates


def list_rom_framework_jars(rom_tree: Path):
    """Catalog HyperOS/MIUI framework jars and extract class lists for audit."""
    fw_classes = {}
    fw_files = []
    for part in ["system", "system_ext", "product", "mi_ext"]:
        fw_dir = rom_tree / part / "framework"
        if not fw_dir.is_dir():
            continue
        for item in sorted(fw_dir.iterdir()):
            if item.suffix in {".jar", ".apk"} and any(
                k in item.name.lower() for k in ["miui", "xiaomi", "hyper", "ext", "miai", "sdk"]
            ):
                fw_files.append(item)
                # Try listing dex classes via baksmali or dexdump if present, or zip dex headers
                try:
                    with zipfile.ZipFile(item) as zf:
                        dexes = [n for n in zf.namelist() if n.endswith(".dex")]
                        fw_classes[str(item.relative_to(rom_tree))] = dexes
                except Exception:
                    fw_classes[str(item.relative_to(rom_tree))] = []
    return fw_files, fw_classes


def scan_smali_dependencies(decomp_dir: Path):
    """
    Scan decompiled smali directories for internal vs external HyperOS/MIUI references.
    Returns dict of referenced miui/miuix/xiaomi packages split by defined-in-apk vs missing.
    """
    defined_classes = set()
    ref_prefixes = ("Lmiui/", "Lmiuix/", "Lcom/miui/", "Landroid/os/Miui", "Landroid/provider/Miui", "Lcom/xiaomi/")
    referenced = {}
    exact_calls = set()

    smali_dirs = [d for d in decomp_dir.iterdir() if d.is_dir() and d.name.startswith("smali")]
    for sd in smali_dirs:
        for sf in sd.rglob("*.smali"):
            rel = sf.relative_to(sd).with_suffix("").as_posix()
            defined_classes.add(f"L{rel};")

    cls_re = re.compile(r"(L(?:miui|miuix|com/miui|com/xiaomi|android/os/Miui|android/provider/Miui)[^;\s\)]+;)")
    mem_re = re.compile(r"(L(?:miui|miuix|com/miui|com/xiaomi|android/os/Miui|android/provider/Miui)[^;\s\)]+;->[^\s]+)")
    for sd in smali_dirs:
        for sf in sd.rglob("*.smali"):
            try:
                txt = sf.read_text(errors="ignore")
            except OSError:
                continue
            for m in cls_re.findall(txt):
                if m not in defined_classes and m.startswith(ref_prefixes):
                    pkg_key = "/".join(m.split("/")[:3])
                    referenced.setdefault(pkg_key, set()).add(m)
            for mc in mem_re.findall(txt):
                cls_part = mc.split("->", 1)[0]
                if cls_part not in defined_classes:
                    exact_calls.add(mc)

    return {
        "defined_count": len(defined_classes),
        "external_missing_packages": {k: sorted(v)[:10] for k, v in sorted(referenced.items())},
        "external_missing_counts": {k: len(v) for k, v in sorted(referenced.items())},
        "exact_external_calls": sorted(exact_calls),
    }


def patch_manifest(manifest_path: Path, pkg: str, add_media_perms: bool):
    """
    Safely patch AndroidManifest.xml for MistOS AOSP compatibility:
      - Remove incompatible sharedUserId (e.g. android.uid.system)
      - Mark HyperOS/MIUI-only <uses-library> as android:required="false"
      - Ensure storage/media permissions and requestLegacyExternalStorage="true"
    Returns summary dict of changes and final declared permissions.
    """
    tree = ET.parse(manifest_path)
    root = tree.getroot()
    changes = []

    shared_uid_attr = f"{{{ANDROID_NS}}}sharedUserId"
    if shared_uid_attr in root.attrib:
        old_uid = root.attrib.pop(shared_uid_attr)
        changes.append(f"Removed sharedUserId={old_uid}")

    # Remove sharedUserLabel if sharedUserId was removed
    shared_lbl_attr = f"{{{ANDROID_NS}}}sharedUserLabel"
    if shared_lbl_attr in root.attrib:
        root.attrib.pop(shared_lbl_attr)

    existing_perms = set()
    for elem in root.findall("uses-permission") + root.findall("uses-permission-sdk-23"):
        name = elem.attrib.get(f"{{{ANDROID_NS}}}name")
        if name:
            existing_perms.add(name)

    if add_media_perms:
        for perm in REQUIRED_MEDIA_PERMS:
            if perm not in existing_perms:
                el = ET.Element("uses-permission")
                el.set(f"{{{ANDROID_NS}}}name", perm)
                root.insert(0, el)
                existing_perms.add(perm)
                changes.append(f"Added permission {perm}")

    app = root.find("application")
    if app is not None:
        req_legacy = f"{{{ANDROID_NS}}}requestLegacyExternalStorage"
        if add_media_perms and app.attrib.get(req_legacy) != "true":
            app.set(req_legacy, "true")
            changes.append("Set requestLegacyExternalStorage=true")

        # Handle <uses-library>
        for ul in list(app.findall("uses-library")):
            lib_name = ul.attrib.get(f"{{{ANDROID_NS}}}name", "")
            req_attr = f"{{{ANDROID_NS}}}required"
            if lib_name and lib_name not in AOSP_KNOWN_LIBS:
                if ul.attrib.get(req_attr) != "false":
                    ul.set(req_attr, "false")
                    changes.append(f"Set uses-library {lib_name} required=false")

        # Handle <uses-native-library> if required=true for missing HyperOS libs
        for unl in list(app.findall("uses-native-library")):
            lib_name = unl.attrib.get(f"{{{ANDROID_NS}}}name", "")
            req_attr = f"{{{ANDROID_NS}}}required"
            if lib_name and unl.attrib.get(req_attr) != "false":
                unl.set(req_attr, "false")
                changes.append(f"Set uses-native-library {lib_name} required=false")

    tree.write(manifest_path, encoding="utf-8", xml_declaration=True)
    return changes, sorted(existing_perms)


def ensure_signing_key(key_dir: Path):
    pk8 = key_dir / "portkey.pk8"
    x509 = key_dir / "portkey.x509.pem"
    if pk8.exists() and x509.exists():
        return pk8, x509
    key_dir.mkdir(parents=True, exist_ok=True)
    priv_pem = key_dir / "portkey_rsa.pem"
    run_cmd([
        "openssl", "req", "-x509", "-newkey", "rsa:2048",
        "-keyout", str(priv_pem), "-out", str(x509),
        "-days", "10000", "-nodes",
        "-subj", "/CN=MistOS HyperOS Apps Port/",
    ])
    run_cmd([
        "openssl", "pkcs8", "-topk8", "-outform", "DER",
        "-in", str(priv_pem), "-out", str(pk8), "-nocrypt",
    ])
    return pk8, x509


def find_sdk_tools():
    sdk_root = Path("/usr/local/lib/android/sdk")
    android_jar = None
    if (sdk_root / "platforms").is_dir():
        jars = sorted((sdk_root / "platforms").glob("android-*/android.jar"))
        if jars:
            android_jar = jars[-1]
    d8_bin = shutil.which("d8")
    if not d8_bin and (sdk_root / "build-tools").is_dir():
        d8s = sorted((sdk_root / "build-tools").glob("*/d8"))
        if d8s:
            d8_bin = str(d8s[-1])
    return android_jar, Path(d8_bin) if d8_bin else None


def inject_shims_dex(apk_file: Path, shims_dex: Path):
    with zipfile.ZipFile(apk_file, "r") as zf:
        dex_nums = []
        for n in zf.namelist():
            m = re.fullmatch(r"classes(\d*)\.dex", n)
            if m:
                dex_nums.append(int(m.group(1) or "1"))
    if not dex_nums:
        return None  # APK has hasCode=false / no dex files
    next_idx = max(dex_nums) + 1
    target_name = f"classes{next_idx}.dex"
    with zipfile.ZipFile(apk_file, "a") as zf:
        zf.write(shims_dex, target_name, compress_type=zipfile.ZIP_STORED)
    return target_name


def inject_extra_native_libs(apk_file: Path, extra_so_paths: list):
    if not extra_so_paths:
        return []
    injected = []
    with zipfile.ZipFile(apk_file, "r") as zf:
        existing = set(zf.namelist())
    with zipfile.ZipFile(apk_file, "a") as zf:
        for lp in extra_so_paths:
            if not lp or not Path(lp).is_file():
                continue
            target_name = f"lib/arm64-v8a/{Path(lp).name}"
            if target_name in existing:
                continue
            zf.write(lp, target_name, compress_type=zipfile.ZIP_STORED)
            existing.add(target_name)
            injected.append(target_name)
    return injected


def patch_smali_compat(decomp_dir: Path):
    """
    Patch known AOSP 17 runtime crashes in decompiled smali:
      1. MiMediaEditor ResGuardResourcesHooker calling missing ResourcesManager.getOrCreateActivityResourcesStructLocked(IBinder)
      2. MIUIFileExplorer calling MIUI-only miui.intent.action.APP_PERM_EDITOR instead of AOSP storage/app settings
    """
    changes = []
    smali_dirs = [d for d in decomp_dir.iterdir() if d.is_dir() and d.name.startswith("smali")]
    for sd in smali_dirs:
        for sf in sd.rglob("*.smali"):
            try:
                txt = sf.read_text(errors="ignore")
            except OSError:
                continue
            orig = txt

            if "getOrCreateActivityResourcesStructLocked" in txt:
                txt = txt.replace(
                    ".catch Ljava/lang/Exception; {:try_start_0 .. :try_end_0} :catch_0",
                    ".catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0",
                )
                new_txt, n = re.subn(
                    r":catch_0\s+move-exception\s+\w+\s+new-instance\s+\w+,\s+Ljava/lang/RuntimeException;\s+invoke-direct\s+\{[^}]+\},\s+Ljava/lang/RuntimeException;-><init>\(Ljava/lang/Throwable;\)V\s+throw\s+\w+",
                    ":catch_0\n    move-exception p0\n\n    return-void",
                    txt,
                )
                if n > 0:
                    txt = new_txt
                    changes.append(f"Patched getOrCreateActivityResourcesStructLocked crash in {sf.relative_to(decomp_dir)}")

            if "miui.intent.action.APP_PERM_EDITOR" in txt:
                for mname in ("startAppPermsEditor", "startNewAppPermsManager"):
                    new_txt, n = re.subn(
                        rf"\.method public static {mname}\(Landroid/content/Context;\)V.*?\.end method",
                        (
                            f".method public static {mname}(Landroid/content/Context;)V\n"
                            "    .locals 0\n\n"
                            "    invoke-static {p0}, Lmiui/cloud/app/ServiceAdapter;->openAppPermissions(Landroid/content/Context;)V\n\n"
                            "    return-void\n"
                            ".end method"
                        ),
                        txt,
                        flags=re.S,
                    )
                    if n > 0:
                        txt = new_txt
                        changes.append(f"Redirected {mname} to AOSP permissions in {sf.relative_to(decomp_dir)}")

            if txt != orig:
                sf.write_text(txt)
    return changes


def build_and_sign_apk(apk_path: Path, work_dir: Path, pkg: str, add_media_perms: bool, pk8: Path, x509: Path, shims_dex: Path = None, extra_so_paths: list = None):
    decomp_dir = work_dir / "decomp"
    if decomp_dir.exists():
        shutil.rmtree(decomp_dir)

    # Decompile with apktool (keep dex as smali to analyze, rebuild cleanly)
    res = run_cmd(["apktool", "d", "-f", "-o", str(decomp_dir), str(apk_path)], check=False)
    if res.returncode != 0:
        return None, {"error": f"apktool d failed: {res.stderr[:500]}"}

    smali_audit = scan_smali_dependencies(decomp_dir)

    manifest_path = decomp_dir / "AndroidManifest.xml"
    manifest_changes, declared_perms = patch_manifest(manifest_path, pkg, add_media_perms)
    manifest_changes.extend(patch_smali_compat(decomp_dir))

    unsigned_apk = work_dir / f"{apk_path.stem}-unsigned.apk"
    aligned_apk = work_dir / f"{apk_path.stem}-aligned.apk"
    signed_apk = work_dir / f"{apk_path.name}"

    res_b = run_cmd(["apktool", "b", str(decomp_dir), "-o", str(unsigned_apk)], check=False)
    if res_b.returncode != 0:
        # Fallback: rebuild using --use-aapt2 if needed, or copy original manifest-only patch
        return None, {
            "error": f"apktool b failed: {(res_b.stderr or res_b.stdout)[-1000:]}",
            "smali_audit": smali_audit,
            "manifest_changes": manifest_changes,
            "declared_perms": declared_perms,
        }

    injected_dex = None
    if shims_dex and shims_dex.is_file() and smali_audit.get("external_missing_counts"):
        injected_dex = inject_shims_dex(unsigned_apk, shims_dex)
        if injected_dex:
            manifest_changes.append(f"Injected AOSP compatibility shims as {injected_dex}")

    for lib_entry in inject_extra_native_libs(unsigned_apk, extra_so_paths):
        manifest_changes.append(f"Bundled native lib inside APK: {lib_entry}")

    run_cmd(["zipalign", "-f", "-p", "4", str(unsigned_apk), str(aligned_apk)])
    run_cmd([
        "apksigner", "sign",
        "--key", str(pk8), "--cert", str(x509),
        "--out", str(signed_apk), str(aligned_apk),
    ])
    run_cmd(["apksigner", "verify", str(signed_apk)])

    return signed_apk, {
        "smali_audit": smali_audit,
        "manifest_changes": manifest_changes,
        "declared_perms": declared_perms,
    }


def extract_apk_and_rom_libs(app_info, rom_lib_map: dict, out_lib_dir: Path):
    """
    Collect native .so libraries from inside the APK + APK folder lib/arm64*
    and audit NEEDED dependencies against ROM libs.
    """
    bundled_so = set()
    copied_extra = []
    missing_needed = set()

    # Check app_dir/lib/arm64*
    dir_libs = []
    for sub in ["lib/arm64", "lib/arm64-v8a"]:
        d = app_info["app_dir"] / sub
        if d.is_dir():
            for p in d.glob("*.so"):
                if p.is_file():
                    dir_libs.append(p)
                    bundled_so.add(p.name)

    # Check libs inside APK zip
    tmp_so_dir = out_lib_dir / "_tmp_inspect"
    tmp_so_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(app_info["apk_path"]) as zf:
        for name in zf.namelist():
            if name.startswith("lib/arm64-v8a/") and name.endswith(".so"):
                bn = os.path.basename(name)
                bundled_so.add(bn)
                target = tmp_so_dir / bn
                with zf.open(name) as src, open(target, "wb") as dst:
                    shutil.copyfileobj(src, dst)
                dir_libs.append(target)

    # Copy any dir libs from extracted app_dir/lib/arm64 into out_lib_dir
    out_lib_dir.mkdir(parents=True, exist_ok=True)
    for p in list(dir_libs):
        if p.parent.parent.name == "lib":  # came from app_dir/lib/arm64*
            dest = out_lib_dir / p.name
            if not dest.exists():
                shutil.copy2(p, dest)

    # Inspect NEEDED deps on arm64 libs and pull Xiaomi/HyperOS non-AOSP .so deps
    checked = set()
    queue = list(dir_libs)
    while queue:
        so_file = queue.pop(0)
        if so_file.name in checked:
            continue
        checked.add(so_file.name)
        for dep in readelf_needed(so_file):
            if dep in bundled_so or dep in checked:
                continue
            # Only copy vendor/xiaomi/hyperos/private libs that live in ROM product/system_ext/system
            # (skip bionic/standard AOSP ndk libs like libc.so, libm.so, liblog.so, libandroid.so, etc.)
            is_xiaomi_or_private = any(
                k in dep.lower()
                for k in ["miui", "xiaomi", "mialgo", "gallery", "mediaeditor", "ffmpeg", "opencv", "arcsoft", "heif", "skia_mi", "continuity"]
            )
            if dep in rom_lib_map:
                if is_xiaomi_or_private:
                    # Prefer 64-bit on-disk partition libs before APK-internal copies
                    def _lib_rank(cand):
                        s = f"{cand[0]}:{cand[1]}" if isinstance(cand, tuple) else str(cand)
                        is_arm64 = ("lib64" in s) or ("arm64" in s)
                        return (not is_arm64, isinstance(cand, tuple), s)
                    src_cand = sorted(rom_lib_map[dep], key=_lib_rank)[0]
                    dest = out_lib_dir / dep
                    if not dest.exists():
                        if isinstance(src_cand, tuple):
                            apk_src, zentry = src_cand
                            with zipfile.ZipFile(apk_src) as zf, zf.open(zentry) as zf_in, open(dest, "wb") as fout:
                                shutil.copyfileobj(zf_in, fout)
                            copied_extra.append(f"{dep} <- {apk_src}!{zentry}")
                        else:
                            shutil.copy2(src_cand, dest)
                            copied_extra.append(f"{dep} <- {src_cand}")
                        bundled_so.add(dep)
                        queue.append(dest)
            else:
                if is_xiaomi_or_private:
                    missing_needed.add(dep)

    # Clean up empty lib dirs if nothing was copied
    shutil.rmtree(tmp_so_dir, ignore_errors=True)
    if out_lib_dir.is_dir() and not any(out_lib_dir.iterdir()):
        out_lib_dir.rmdir()
        if out_lib_dir.parent.is_dir() and not any(out_lib_dir.parent.iterdir()):
            out_lib_dir.parent.rmdir()
    copied_paths = [out_lib_dir / ce.split(" <- ")[0] for ce in copied_extra if (out_lib_dir / ce.split(" <- ")[0]).exists()]
    return sorted(bundled_so), copied_extra, sorted(missing_needed), copied_paths


def generate_xmls(apps_meta: list, out_etc_dir: Path):
    perm_dir = out_etc_dir / "permissions"
    def_dir = out_etc_dir / "default-permissions"
    sys_dir = out_etc_dir / "sysconfig"
    perm_dir.mkdir(parents=True, exist_ok=True)
    def_dir.mkdir(parents=True, exist_ok=True)
    sys_dir.mkdir(parents=True, exist_ok=True)

    # 1. privapp-permissions-hyperos-apps.xml
    lines = ['<?xml version="1.0" encoding="utf-8"?>', "<permissions>"]
    for app in apps_meta:
        pkg = app["package"]
        perms = set(app.get("declared_perms", []))
        allow = sorted(p for p in perms if p in PRIV_PERM_CANDIDATES or "miui" in p.lower() or "xiaomi" in p.lower())
        if not allow:
            continue
        lines.append(f'    <privapp-permissions package="{pkg}">')
        for p in allow:
            lines.append(f'        <permission name="{p}"/>')
        lines.append("    </privapp-permissions>")
    lines.append("</permissions>")
    (perm_dir / "privapp-permissions-hyperos-apps.xml").write_text("\n".join(lines) + "\n")

    # 2. default-permissions-hyperos-apps.xml
    dlines = ['<?xml version="1.0" encoding="utf-8"?>', "<exceptions>"]
    for app in apps_meta:
        pkg = app["package"]
        cat = app["category"]
        spec = TARGET_SPECS[cat]
        dlines.append(f'    <exception package="{pkg}">')
        grants = set()
        if spec["media_storage"]:
            grants.update(RUNTIME_MEDIA_PERMS)
        if spec["location"]:
            grants.update(RUNTIME_LOCATION_PERMS)
        grants.add("android.permission.POST_NOTIFICATIONS")
        for g in sorted(grants):
            dlines.append(f'        <permission name="{g}" fixed="false"/>')
        dlines.append("    </exception>")
    dlines.append("</exceptions>")
    (def_dir / "default-permissions-hyperos-apps.xml").write_text("\n".join(dlines) + "\n")

    # 3. hiddenapi allowlist
    slines = ['<?xml version="1.0" encoding="utf-8"?>', "<config>"]
    for app in apps_meta:
        slines.append(f'    <hidden-api-whitelisted-app package="{app["package"]}"/>')
    slines.append("</config>")
    (sys_dir / "hyperos-apps-hiddenapi-allowlist.xml").write_text("\n".join(slines) + "\n")


def build_ksu_module(apps_meta: list, mod_root: Path, staged_apps_dir: Path, staged_etc_dir: Path, extra_libs: list, out_zip: Path):
    if mod_root.exists():
        shutil.rmtree(mod_root)
    mod_root.mkdir(parents=True)

    meta_inf = mod_root / "META-INF/com/google/android"
    meta_inf.mkdir(parents=True)
    (meta_inf / "update-binary").write_text(
        "#!/sbin/sh\n"
        "#################\n# Initialization\n#################\n"
        "umask 022\nui_print() { echo \"$1\"; }\n"
        "OUTFD=$2\nZIPFILE=$3\n"
        ". /data/adb/magisk/util_functions.sh 2>/dev/null || . /data/adb/ksu/bin/busybox 2>/dev/null || true\n"
        "exit 0\n"
    )
    (meta_inf / "updater-script").write_text("#MAGISK\n")

    pkg_list = ", ".join(app["package"] for app in apps_meta)
    (mod_root / "module.prop").write_text(
        "id=mistos_hyperos4_apps\n"
        "name=HyperOS 4 Apps (Gallery, Weather, File Manager) for MistOS 17\n"
        "version=v1.0-OS4.0.0.8\n"
        "versionCode=1\n"
        "author=Y4shXD\n"
        f"description=AOSP-ported HyperOS 4 Gallery, Weather & File Manager ({pkg_list}) with full photo/video/file access.\n"
    )

    # Copy system/priv-app & system/etc
    shutil.copytree(staged_apps_dir, mod_root / "system/priv-app")
    shutil.copytree(staged_etc_dir, mod_root / "system/etc")

    # Copy any extracted ROM lib64 dependencies
    if extra_libs:
        lib64_dir = mod_root / "system/lib64"
        lib64_dir.mkdir(parents=True, exist_ok=True)
        for lp in extra_libs:
            shutil.copy2(lp, lib64_dir / lp.name)

    media_pkgs = [a["package"] for a in apps_meta if TARGET_SPECS[a["category"]]["media_storage"]]
    loc_pkgs = [a["package"] for a in apps_meta if TARGET_SPECS[a["category"]]["location"]]
    all_pkgs = [a["package"] for a in apps_meta]

    (mod_root / "customize.sh").write_text(
        "#!/system/bin/sh\n"
        "ui_print \"***********************************************\"\n"
        "ui_print \" HyperOS 4 Apps (Gallery, Weather, FileManager)\"\n"
        "ui_print \" Target: MistOS 17 (Android 17 / AOSP)         \"\n"
        "ui_print \"***********************************************\"\n"
        "rm -rf /data/system/package_cache/*\n"
        "set_perm_recursive \"$MODPATH/system\" 0 0 0755 0644\n"
    )

    (mod_root / "post-fs-data.sh").write_text(
        "#!/system/bin/sh\n"
        "MODDIR=${0%/*}\n"
        "if [ ! -f \"$MODDIR/.cache_cleared\" ]; then\n"
        "  rm -rf /data/system/package_cache/*\n"
        "  touch \"$MODDIR/.cache_cleared\"\n"
        "fi\n"
    )

    service_lines = [
        "#!/system/bin/sh",
        "while [ \"$(getprop sys.boot_completed)\" != \"1\" ]; do sleep 2; done",
        "sleep 5",
    ]
    for pkg in media_pkgs:
        for p in RUNTIME_MEDIA_PERMS + ["android.permission.POST_NOTIFICATIONS"]:
            service_lines.append(f"pm grant {pkg} {p} 2>/dev/null || true")
        service_lines.append(f"cmd appops set {pkg} MANAGE_EXTERNAL_STORAGE allow 2>/dev/null || true")
        service_lines.append(f"cmd appops set {pkg} MANAGE_MEDIA allow 2>/dev/null || true")
    for pkg in loc_pkgs:
        for p in RUNTIME_LOCATION_PERMS + ["android.permission.POST_NOTIFICATIONS"]:
            service_lines.append(f"pm grant {pkg} {p} 2>/dev/null || true")

    # KernelSU app profile visibility note / automatic unmount disable if ksud supports profile
    service_lines.append("if command -v ksud >/dev/null 2>&1; then")
    for pkg in all_pkgs:
        service_lines.append(f"  ksud profile set-umount {pkg} false 2>/dev/null || true")
    service_lines.append("fi")

    (mod_root / "service.sh").write_text("\n".join(service_lines) + "\n")
    for sh in ["customize.sh", "post-fs-data.sh", "service.sh"]:
        os.chmod(mod_root / sh, 0o755)

    out_zip.parent.mkdir(parents=True, exist_ok=True)
    if out_zip.exists():
        out_zip.unlink()
    shutil.make_archive(str(out_zip.with_suffix("")), "zip", str(mod_root))


def build_mistos_dt_package(apps_meta: list, dt_root: Path, staged_apps_dir: Path, staged_etc_dir: Path, extra_libs: list):
    if dt_root.exists():
        shutil.rmtree(dt_root)
    (dt_root / "configs").mkdir(parents=True)
    (dt_root / "prebuilts").mkdir(parents=True)

    shutil.copytree(staged_etc_dir / "permissions", dt_root / "configs/permissions")
    shutil.copytree(staged_etc_dir / "default-permissions", dt_root / "configs/default-permissions")
    shutil.copytree(staged_etc_dir / "sysconfig", dt_root / "configs/sysconfig")

    bp_blocks = [
        "// Auto-generated MistOS / AOSP prebuilt definitions for ported HyperOS 4 apps",
        "soong_namespace {}",
        "",
    ]
    pkg_names = []

    for app in apps_meta:
        mod_name = app["module_name"]
        pkg_names.append(mod_name)
        app_sub = dt_root / "prebuilts" / mod_name
        shutil.copytree(staged_apps_dir / mod_name, app_sub)
        apk_filename = app["apk_name"]
        bp_blocks.extend([
            "android_app_import {",
            f'    name: "{mod_name}",',
            f'    apk: "prebuilts/{mod_name}/{apk_filename}",',
            '    certificate: "PRESIGNED",',
            "    privileged: true,",
            "    product_specific: true,",
            "    dex_preopt: {",
            "        enabled: false,",
            "    },",
            "}",
            "",
        ])

    (dt_root / "Android.bp").write_text("\n".join(bp_blocks))

    mk_lines = [
        "# Include this file from device/xiaomi/air/device.mk ONLY after testing on device",
        "LOCAL_PATH := $(call my-dir)",
        "",
        "PRODUCT_SOONG_NAMESPACES += \\",
        "    $(LOCAL_PATH)",
        "",
        "PRODUCT_PACKAGES += \\",
    ]
    for i, name in enumerate(pkg_names):
        sep = " \\" if i < len(pkg_names) - 1 else ""
        mk_lines.append(f"    {name}{sep}")

    mk_lines.extend([
        "",
        "PRODUCT_COPY_FILES += \\",
        "    $(LOCAL_PATH)/configs/permissions/privapp-permissions-hyperos-apps.xml:$(TARGET_COPY_OUT_PRODUCT)/etc/permissions/privapp-permissions-hyperos-apps.xml \\",
        "    $(LOCAL_PATH)/configs/default-permissions/default-permissions-hyperos-apps.xml:$(TARGET_COPY_OUT_PRODUCT)/etc/default-permissions/default-permissions-hyperos-apps.xml \\",
        "    $(LOCAL_PATH)/configs/sysconfig/hyperos-apps-hiddenapi-allowlist.xml:$(TARGET_COPY_OUT_PRODUCT)/etc/sysconfig/hyperos-apps-hiddenapi-allowlist.xml",
    ])

    for app in apps_meta:
        mod_name = app["module_name"]
        app_lib_dir = dt_root / "prebuilts" / mod_name / "lib/arm64"
        if app_lib_dir.is_dir():
            for lp in sorted(app_lib_dir.glob("*.so")):
                mk_lines[-1] += " \\"
                mk_lines.append(
                    f"    $(LOCAL_PATH)/prebuilts/{mod_name}/lib/arm64/{lp.name}:$(TARGET_COPY_OUT_PRODUCT)/priv-app/{mod_name}/lib/arm64/{lp.name}"
                )

    (dt_root / "hyperos_apps.mk").write_text("\n".join(mk_lines) + "\n")


def apk_has_dex(apk_path: Path) -> bool:
    try:
        with zipfile.ZipFile(apk_path) as zf:
            return any(n.endswith(".dex") for n in zf.namelist())
    except Exception:
        return False


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rom-tree", required=False, help="Directory with extracted primary ROM partitions")
    parser.add_argument("--fallback-tree", required=False, help="Optional fallback ROM tree for missing/DEX-less apps")
    parser.add_argument("--repack-release-dir", required=False, help="Fast-patch already ported APKs using smali+shim updates without full ROM download")
    parser.add_argument("--out-dir", required=True, help="Output directory for audit, KSU module, and MistOS DT addon")
    args = parser.parse_args()

    out_dir = Path(args.out_dir)
    audit_dir = out_dir / "audit"
    work_dir = out_dir / "_work"
    staged_apps = out_dir / "_staged/priv-app"
    staged_etc = out_dir / "_staged/etc"
    standalone_apks_dir = out_dir / "apks"
    for d in [audit_dir, work_dir, staged_apps, staged_etc, standalone_apks_dir]:
        d.mkdir(parents=True, exist_ok=True)

    pk8, x509 = ensure_signing_key(work_dir / "keys")
    shims_dex = None
    android_jar, d8_bin = find_sdk_tools()
    if android_jar and d8_bin:
        try:
            sys.path.insert(0, str(Path(__file__).resolve().parent))
            import gen_aosp_shims
            shims_dex = gen_aosp_shims.compile_shims_dex(work_dir / "shims_build", android_jar, d8_bin)
        except Exception as exc:
            print(f"::warning::Failed to compile AOSP shims dex: {exc}")

    if args.repack_release_dir:
        rel_dir = Path(args.repack_release_dir)
        ported_meta = []
        report = [
            "==========================================================",
            "HyperOS -> MistOS 17 Fast Release Repack Audit",
            "==========================================================",
        ]
        for apk_path in sorted(rel_dir.glob("*.apk")):
            badge = aapt2_badging(apk_path)
            pkg = badge["package"]
            cat = ALL_TARGET_PKGS.get(pkg) or ("gallery" if "gallery" in apk_path.name.lower() or "editor" in apk_path.name.lower() else "filemanager")
            mod_name = apk_path.stem
            app_work = work_dir / mod_name
            decomp_dir = app_work / "decomp"
            if decomp_dir.exists():
                shutil.rmtree(decomp_dir)
            run_cmd(["apktool", "d", "-r", "-f", "-o", str(decomp_dir), str(apk_path)])
            # Strip previously injected shim smali_classes dir if present so fresh shims replace cleanly
            for sd in sorted(decomp_dir.glob("smali_classes*")):
                if (sd / "com/xiaomi/mimotion/MimotionUtils.smali").is_file() or (sd / "miui/cloud/app/ServiceAdapter.smali").is_file():
                    shutil.rmtree(sd)
            sm_changes = patch_smali_compat(decomp_dir)
            unsigned_apk = app_work / f"{apk_path.stem}-unsigned.apk"
            aligned_apk = app_work / f"{apk_path.stem}-aligned.apk"
            signed_apk = app_work / apk_path.name
            run_cmd(["apktool", "b", str(decomp_dir), "-o", str(unsigned_apk)])
            if shims_dex and shims_dex.is_file():
                inj = inject_shims_dex(unsigned_apk, shims_dex)
                if inj:
                    sm_changes.append(f"Injected updated AOSP shims as {inj}")
            run_cmd(["zipalign", "-f", "-p", "4", str(unsigned_apk), str(aligned_apk)])
            run_cmd(["apksigner", "sign", "--key", str(pk8), "--cert", str(x509), "--out", str(signed_apk), str(aligned_apk)])
            run_cmd(["apksigner", "verify", str(signed_apk)])
            app_stage_dir = staged_apps / mod_name
            app_stage_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(signed_apk, app_stage_dir / apk_path.name)
            shutil.copy2(signed_apk, standalone_apks_dir / apk_path.name)
            report.append(f"[{mod_name}] {pkg} | PATCHED_AND_SIGNED | changes={sm_changes}")
            ported_meta.append({
                "category": cat,
                "package": pkg,
                "module_name": mod_name,
                "apk_name": apk_path.name,
                "declared_perms": badge["uses_permissions"],
                "status": "PATCHED_AND_SIGNED",
            })
        generate_xmls(ported_meta, staged_etc)
        ksu_zip = out_dir / "MistOS-HyperOS4-Apps-KSU-Module.zip"
        build_ksu_module(ported_meta, work_dir / "ksu_mod", staged_apps, staged_etc, [], ksu_zip)
        dt_dir = out_dir / "mistos_dt/hyperos_apps"
        build_mistos_dt_package(ported_meta, dt_dir, staged_apps, staged_etc, [])
        shutil.make_archive(str(out_dir / "MistOS-DT-hyperos_apps"), "gztar", str(out_dir / "mistos_dt"))
        (audit_dir / "audit_report.txt").write_text("\n".join(report) + "\n")
        print("\n".join(report))
        return

    if not args.rom_tree:
        parser.error("--rom-tree is required unless --repack-release-dir is used")

    rom_tree = Path(args.rom_tree)
    fb_tree = Path(args.fallback_tree) if args.fallback_tree else None

    framework_apks, interesting_apks = discover_rom_inventory(rom_tree)
    fw_if_results = install_apktool_frameworks(rom_tree, framework_apks)

    rom_lib_map = collect_rom_libs(rom_tree)
    fw_files, fw_classes = list_rom_framework_jars(rom_tree)
    primary_apps = find_target_apks(rom_tree)

    selected_apps = []
    skipped_notes = []
    selected_pkgs = set()
    for a in primary_apps:
        a["source_tree"] = rom_tree
        a["source_lib_map"] = rom_lib_map
        a["source_tag"] = "PRIMARY_ROM"
        if apk_has_dex(a["apk_path"]):
            selected_apps.append(a)
            selected_pkgs.add(a["package"].lower())
        else:
            skipped_notes.append(
                f"SKIPPED from primary ({a['package']} @ {a['apk_path'].relative_to(rom_tree)}): APK has 0 .dex files (hasCode=false)"
            )

    cross_lib_map = dict(rom_lib_map)
    if fb_tree and fb_tree.is_dir():
        needed_missing = (
            ("com.miui.gallery" not in selected_pkgs)
            or ("com.miui.weather2" not in selected_pkgs and "com.miui.weather" not in selected_pkgs)
            or ("com.android.fileexplorer" not in selected_pkgs and "com.mi.android.globalfileexplorer" not in selected_pkgs)
        )
        if needed_missing:
            fb_fw_apks, fb_interesting = discover_rom_inventory(fb_tree)
            install_apktool_frameworks(fb_tree, fb_fw_apks)
            fb_lib_map = collect_rom_libs(fb_tree)
            for k, v in fb_lib_map.items():
                cross_lib_map.setdefault(k, []).extend(v)
            fb_apps = find_target_apks(fb_tree)
            for a in fb_apps:
                pkg_l = a["package"].lower()
                if pkg_l in selected_pkgs:
                    continue
                if not apk_has_dex(a["apk_path"]):
                    continue
                # Avoid pulling duplicate FileManager/Gallery if same category already covered cleanly
                if a["category"] == "filemanager" and any(x["category"] == "filemanager" for x in selected_apps):
                    continue
                # Prefer app's own ROM libs first, then fall back to primary ROM libs
                merged = {}
                for k, v in fb_lib_map.items():
                    merged[k] = list(v)
                for k, v in rom_lib_map.items():
                    merged.setdefault(k, []).extend(v)
                a["source_tree"] = fb_tree
                a["source_lib_map"] = merged
                a["source_tag"] = "FALLBACK_ROM"
                selected_apps.append(a)
                selected_pkgs.add(pkg_l)

    for a in selected_apps:
        if a["source_tag"] == "PRIMARY_ROM":
            a["source_lib_map"] = cross_lib_map

    apps = selected_apps

    report = [
        "==========================================================",
        "HyperOS -> MistOS 17 App Porting & Compatibility Audit",
        "==========================================================",
        f"Primary ROM Tree : {rom_tree}",
        f"Fallback ROM Tree: {fb_tree if fb_tree else 'none'}",
        f"Selected APKs    : {len(apps)}",
        "",
        "--- Primary Skipped Notes ---",
        *([f"  ! {s}" for s in skipped_notes] or ["  (none)"]),
        "",
        "--- Apktool Framework Registration (Primary) ---",
    ]
    for r in fw_if_results:
        report.append(f"  * {r}")
    report.extend(["", "--- Interesting APKs Found (weather/gallery/file) ---"])
    for relp, ppkg, pver in interesting_apks:
        report.append(f"  * {relp} | pkg={ppkg} | ver={pver}")
    report.extend(["", "--- HyperOS Framework Jars Detected in Base ROM ---"])
    for fw in fw_files:
        report.append(f"  * {fw.relative_to(rom_tree)}")

    if not apps:
        report.append("\nERROR: No target APKs (Gallery/Weather/FileManager) found!")
        (audit_dir / "audit_report.txt").write_text("\n".join(report) + "\n")
        sys.exit(1)

    rom_perm_xmls = collect_rom_privapp_xmls(rom_tree, {a["package"] for a in apps})
    # Dump full app folder inventory + shared-library permission XMLs for rustruntime & micloud-sdk
    all_app_dirs = []
    for part in ["product", "product/pangu/system", "system_ext", "system", "mi_ext"]:
        for sub in ["app", "priv-app", "data-app"]:
            d = rom_tree / part / sub
            if d.is_dir():
                for x in sorted(d.iterdir()):
                    if x.is_dir():
                        all_app_dirs.append(f"{part}/{sub}/{x.name}")
    (audit_dir / "all_rom_apps.txt").write_text("\n".join(all_app_dirs) + "\n")

    shared_xml_dump = []
    for xp in sorted(rom_tree.rglob("*.xml")):
        if "permissions" in str(xp) and any(k in xp.name.lower() for k in ["rust", "micloud", "miui", "xiaomi"]):
            shared_xml_dump.append(f"=== {xp.relative_to(rom_tree)} ===\n{xp.read_text(errors='ignore')[:2000]}\n")
    (audit_dir / "shared_lib_xmls.txt").write_text("\n".join(shared_xml_dump))

    # Inspect hyperos.rustruntime.jar + rust libs so we know if MIUIGallery hasCode=false runs on AOSP
    rust_audit = []
    rust_jar = rom_tree / "system_ext/framework/hyperos.rustruntime.jar"
    if rust_jar.is_file():
        rust_audit.append(f"Found {rust_jar.relative_to(rom_tree)} ({rust_jar.stat().st_size} bytes)")
        with zipfile.ZipFile(rust_jar) as zf:
            rust_audit.append(f"Entries: {zf.namelist()}")
        dx = run_cmd(["dexdump", "-f", str(rust_jar)], check=False)
        classes = [l.strip() for l in (dx.stdout or "").splitlines() if "Class descriptor" in l]
        rust_audit.append(f"Total dex classes in hyperos.rustruntime.jar: {len(classes)}")
        rust_audit.extend(classes[:60])
        gal_cls = [c for c in classes if "gallery" in c.lower()]
        rust_audit.append(f"Gallery classes in rustruntime.jar: {gal_cls}")
    for p in sorted(rom_tree.rglob("*rust*")):
        if p.is_file():
            rust_audit.append(f"ROM rust file: {p.relative_to(rom_tree)} ({p.stat().st_size} bytes)")
    (audit_dir / "rustruntime_audit.txt").write_text("\n".join(rust_audit) + "\n")

    all_extra_rom_libs = []
    ported_meta = []

    for app in apps:
        cat = app["category"]
        pkg = app["package"]
        badge = app["badge"]
        mod_name = app["app_dir"].name
        spec = TARGET_SPECS[cat]

        app_tree = app["source_tree"]
        app_lib_map = app["source_lib_map"]

        report.extend([
            "",
            f"==========================================================",
            f"[{cat.upper()}] {pkg} ({mod_name}) [{app['source_tag']}]",
            f"==========================================================",
            f"Source Path  : {app['apk_path'].relative_to(app_tree)}",
            f"Size         : {app['apk_path'].stat().st_size / (1024*1024):.2f} MB",
            f"Version      : {badge['version_name']} ({badge['version_code']})",
            f"SDK          : min={badge['sdk_version']} target={badge['target_sdk']}",
            f"Uses-Libs    : {badge['uses_libraries']}",
        ])

        app_stage_dir = staged_apps / mod_name
        app_stage_dir.mkdir(parents=True, exist_ok=True)
        app_lib_out = app_stage_dir / "lib/arm64"

        # Log full directory contents and top zip entries (check for oat/vdex or compressed assets)
        dir_files = [str(p.relative_to(app["app_dir"])) for p in sorted(app["app_dir"].rglob("*")) if p.is_file()]
        report.append(f"App Dir Files: {dir_files[:20]}")
        with zipfile.ZipFile(app["apk_path"]) as zf:
            znames = zf.namelist()
            dex_entries = [n for n in znames if n.endswith(".dex")]
            rust_entries = [n for n in znames if "rust" in n.lower() or n.endswith(".so")]
            report.append(f"APK DEX files: {dex_entries} | total zip entries={len(znames)}")
            if not dex_entries:
                sample_entries = [n for n in znames if n.startswith("assets/") or n.startswith("lib/")][:25]
                report.append(f"APK Sample assets/lib: {sample_entries}")

        bundled_so, copied_extra, missing_needed, copied_paths = extract_apk_and_rom_libs(app, app_lib_map, app_lib_out)
        all_extra_rom_libs.extend(copied_paths)
        report.append(f"Native Libs  : {len(bundled_so)} arm64 .so present")
        if copied_extra:
            report.append("Extra ROM .so pulled:")
            for ce in copied_extra:
                report.append(f"  + {ce}")
        if missing_needed:
            report.append("MISSING NEEDED .so:")
            for mn in missing_needed:
                report.append(f"  ! {mn}")

        app_work = work_dir / mod_name
        app_work.mkdir(parents=True, exist_ok=True)
        signed_apk, patch_info = build_and_sign_apk(
            app["apk_path"], app_work, pkg, spec["media_storage"], pk8, x509, shims_dex=shims_dex, extra_so_paths=copied_paths
        )

        # Save raw decompiled AndroidManifest.xml to audit dir for inspection
        raw_manifest = app_work / "decomp/AndroidManifest.xml"
        if raw_manifest.exists():
            shutil.copy2(raw_manifest, audit_dir / f"{mod_name}_AndroidManifest.xml")

        if signed_apk and signed_apk.exists():
            shutil.copy2(signed_apk, app_stage_dir / app["apk_path"].name)
            shutil.copy2(signed_apk, standalone_apks_dir / app["apk_path"].name)
            status = "PATCHED_AND_SIGNED"
        else:
            # Keep audit error clearly visible and copy original only as fallback if rebuild failed
            shutil.copy2(app["apk_path"], app_stage_dir / app["apk_path"].name)
            shutil.copy2(app["apk_path"], standalone_apks_dir / app["apk_path"].name)
            status = f"REBUILD_FAILED_FALLBACK ({patch_info.get('error', 'unknown')})"

        report.append(f"Port Status  : {status}")
        report.append("Manifest Changes:")
        for ch in patch_info.get("manifest_changes", []):
            report.append(f"  - {ch}")

        sm = patch_info.get("smali_audit", {})
        if sm:
            if sm.get("exact_external_calls"):
                (audit_dir / f"{mod_name}_external_calls.txt").write_text("\n".join(sm["exact_external_calls"]) + "\n")
            report.append(f"Smali Classes Defined in APK: {sm.get('defined_count', 0)}")
            missing_counts = sm.get("external_missing_counts", {})
            if missing_counts:
                report.append("External MIUI/Xiaomi/HyperOS Framework References (NOT in APK classes):")
                for k, cnt in missing_counts.items():
                    samples = ", ".join(sm["external_missing_packages"].get(k, [])[:4])
                    report.append(f"  ! {k} ({cnt} refs) e.g. {samples}")
            else:
                report.append("External MIUI/Xiaomi Framework References: NONE (fully self-contained!)")

        if rom_perm_xmls.get(pkg):
            report.append("Stock ROM Permission XML matches:")
            for xp, _ in rom_perm_xmls[pkg][:5]:
                report.append(f"  * {xp}")

        ported_meta.append({
            "category": cat,
            "package": pkg,
            "module_name": mod_name,
            "apk_name": app["apk_path"].name,
            "declared_perms": patch_info.get("declared_perms", badge["uses_permissions"]),
            "status": status,
        })

    all_extra_map = {lp.name: lp for lp in all_extra_rom_libs}
    all_extra_rom_libs = list(all_extra_map.values())
    generate_xmls(ported_meta, staged_etc)

    ksu_zip = out_dir / "MistOS-HyperOS4-Apps-KSU-Module.zip"
    build_ksu_module(ported_meta, work_dir / "ksu_mod", staged_apps, staged_etc, all_extra_rom_libs, ksu_zip)

    dt_dir = out_dir / "mistos_dt/hyperos_apps"
    build_mistos_dt_package(ported_meta, dt_dir, staged_apps, staged_etc, all_extra_rom_libs)
    shutil.make_archive(str(out_dir / "MistOS-DT-hyperos_apps"), "gztar", str(out_dir / "mistos_dt"))

    (audit_dir / "audit_report.txt").write_text("\n".join(report) + "\n")
    print("\n".join(report))


if __name__ == "__main__":
    main()
