# MistOS HyperOS 4 Apps Port Workflow

GitHub Actions workflow to extract, audit, patch for AOSP/MistOS 17 compatibility, and package:
- **Gallery** (`com.miui.gallery` + `com.miui.mediaeditor` if present)
- **Weather** (`com.miui.weather2`)
- **File Manager** (`com.android.fileexplorer` / `com.mi.android.globalFileexplorer`)

from `AIR.OS4.0.0.8.XONCNXM.A17PORT.zip` with full photo/video/storage permissions (`privapp-permissions`, `default-permissions`, hiddenapi allowlist, and `MANAGE_EXTERNAL_STORAGE` / `MANAGE_MEDIA`).

## Outputs
1. `HyperOS4-Apps-Audit-Report` — manifest/library/smali/native `.so` compatibility report
2. `MistOS-HyperOS4-Apps-KSU-Module.zip` — KernelSU / Magisk test module
3. `MistOS-DT-hyperos_apps.tar.gz` — MistOS 17 device-tree Soong prebuilt package
