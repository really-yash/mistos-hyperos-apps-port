#!/usr/bin/env python3
"""
Generate & compile AOSP-compatible Java shims for HyperOS/MIUI framework APIs
referenced by ported apps (so they run cleanly on MistOS 17 without MIUI framework).
Produces a ready-to-inject classesN.dex file via javac + d8.
"""

import shutil
import subprocess
import sys
from pathlib import Path

SHIM_SOURCES = {
    "android/provider/MiuiSettings.java": """package android.provider;
import android.content.ContentResolver;
public final class MiuiSettings {
    public static final class System {
        public static boolean getBoolean(ContentResolver cr, String name, boolean def) {
            try {
                return Settings.System.getInt(cr, name, def ? 1 : 0) != 0;
            } catch (Throwable t) {
                return def;
            }
        }
    }
}
""",
    "com/xiaomi/mimotion/MimotionUtils.java": """package com.xiaomi.mimotion;
public final class MimotionUtils {
    public static boolean isEnabled() { return false; }
    public static void setEnable(boolean enable) {}
    public static boolean setPreferredRefreshRate(Object obj, int rate) { return false; }
}
""",
    "com/xiaomi/micloudsdk/provider/MiCloudSettings.java": """package com.xiaomi.micloudsdk.provider;
import android.content.ContentResolver;
public final class MiCloudSettings {
    public static int getInt(ContentResolver cr, String name, int def) { return def; }
    public static boolean putInt(ContentResolver cr, String name, int val) { return false; }
}
""",
    "com/xiaomi/micloudsdk/sync/utils/SyncContentUtils.java": """package com.xiaomi.micloudsdk.sync.utils;
import android.content.Context;
public final class SyncContentUtils {
    public static void deletePauseExceptAuthority(Context ctx) {}
    public static void insertPauseExceptAuthority(Context ctx, String auth) {}
    public static boolean isPauseExceptAuthority(Context ctx, String auth) { return false; }
    public static long loadResumeTime(Context ctx, String auth) { return 0L; }
    public static void recordSyncResult(Context ctx, String auth, int code) {}
    public static void savePauseTime(Context ctx, String auth, long time) {}
}
""",
    "com/xiaomi/micloudsdk/utils/IXiaomiAccountServiceProxy.java": """package com.xiaomi.micloudsdk.utils;
import android.accounts.Account;
import android.os.IBinder;
public final class IXiaomiAccountServiceProxy {
    public static String getEncryptedUserId(IBinder binder, Account account) { return null; }
}
""",
    "miui/accounts/ExtraAccountManager.java": """package miui.accounts;
import android.accounts.Account;
import android.content.Context;
public final class ExtraAccountManager {
    public static Account getXiaomiAccount(Context ctx) { return null; }
}
""",
    "miui/app/IFreeformCallback.java": """package miui.app;
public interface IFreeformCallback {}
""",
    "miui/app/MiuiFreeFormManager.java": """package miui.app;
public class MiuiFreeFormManager {
    public static class MiuiFreeFormStackInfo {
        public int stackId = -1;
        public String packageName = "";
    }
}
""",
    "miui/app/IMiuiFreeFormManager.java": """package miui.app;
import android.graphics.Rect;
import android.os.IBinder;
import java.util.Collections;
import java.util.List;
public interface IMiuiFreeFormManager {
    List<MiuiFreeFormManager.MiuiFreeFormStackInfo> getAllFreeFormStackInfosOnDisplay(int displayId);
    List<MiuiFreeFormManager.MiuiFreeFormStackInfo> getAllPinedFreeFormStackInfosOnDisplay(int displayId);
    MiuiFreeFormManager.MiuiFreeFormStackInfo getFreeFormStackInfoByActivity(IBinder token);
    MiuiFreeFormManager.MiuiFreeFormStackInfo getFreeFormStackInfoByStackId(int stackId);
    MiuiFreeFormManager.MiuiFreeFormStackInfo getFreeFormStackInfoByWindow(IBinder window);
    int getMaxMiuiFreeFormStackCountForFlashBack(String pkg, boolean flag);
    void hidePinFloatingWindow(int stackId);
    boolean isSupportPin();
    void registerFreeformCallback(IFreeformCallback cb);
    boolean unPinFloatingWindow(Rect rect, int a, float b, float c, boolean d);
    void unregisterFreeformCallback(IFreeformCallback cb);
    void updatePinFloatingWindowPos(Rect rect, int a);

    abstract class Stub implements IMiuiFreeFormManager {
        public static IMiuiFreeFormManager asInterface(IBinder binder) {
            return new IMiuiFreeFormManager() {
                public List<MiuiFreeFormManager.MiuiFreeFormStackInfo> getAllFreeFormStackInfosOnDisplay(int d) { return Collections.emptyList(); }
                public List<MiuiFreeFormManager.MiuiFreeFormStackInfo> getAllPinedFreeFormStackInfosOnDisplay(int d) { return Collections.emptyList(); }
                public MiuiFreeFormManager.MiuiFreeFormStackInfo getFreeFormStackInfoByActivity(IBinder t) { return null; }
                public MiuiFreeFormManager.MiuiFreeFormStackInfo getFreeFormStackInfoByStackId(int s) { return null; }
                public MiuiFreeFormManager.MiuiFreeFormStackInfo getFreeFormStackInfoByWindow(IBinder w) { return null; }
                public int getMaxMiuiFreeFormStackCountForFlashBack(String p, boolean f) { return 0; }
                public void hidePinFloatingWindow(int s) {}
                public boolean isSupportPin() { return false; }
                public void registerFreeformCallback(IFreeformCallback c) {}
                public boolean unPinFloatingWindow(Rect r, int a, float b, float c, boolean d) { return false; }
                public void unregisterFreeformCallback(IFreeformCallback c) {}
                public void updatePinFloatingWindowPos(Rect r, int a) {}
            };
        }
    }
}
""",
    "miui/cloud/app/NotificationChannelAdapter.java": """package miui.cloud.app;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.content.Context;
public final class NotificationChannelAdapter {
    public static void createNotificationChannel(Context ctx, String id, String name, String desc, int importance) {
        try {
            NotificationManager nm = ctx.getSystemService(NotificationManager.class);
            if (nm != null) {
                NotificationChannel ch = new NotificationChannel(id, name, importance);
                ch.setDescription(desc);
                nm.createNotificationChannel(ch);
            }
        } catch (Throwable ignored) {}
    }
    public static void setChannelId(Notification.Builder builder, String id) {
        try {
            if (builder != null) builder.setChannelId(id);
        } catch (Throwable ignored) {}
    }
}
""",
    "miui/cloud/app/ServiceAdapter.java": """package miui.cloud.app;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
public final class ServiceAdapter {
    public static ComponentName startForegroundService(Context ctx, Intent intent) {
        try {
            return ctx.startForegroundService(intent);
        } catch (Throwable t) {
            return null;
        }
    }
}
""",
    "miui/cloud/os/MultiuserUtils.java": """package miui.cloud.os;
public final class MultiuserUtils {
    public static int get_USER_OWNER() { return 0; }
    public static int myUserId() { return 0; }
}
""",
    "miui/cloud/os/SystemProperties.java": """package miui.cloud.os;
import java.lang.reflect.Method;
public final class SystemProperties {
    public static String get(String key) { return get(key, ""); }
    public static String get(String key, String def) {
        try {
            Class<?> c = Class.forName("android.os.SystemProperties");
            Method m = c.getMethod("get", String.class, String.class);
            return (String) m.invoke(null, key, def);
        } catch (Throwable t) {
            return def;
        }
    }
    public static int getInt(String key, int def) {
        try {
            Class<?> c = Class.forName("android.os.SystemProperties");
            Method m = c.getMethod("getInt", String.class, int.class);
            return (Integer) m.invoke(null, key, def);
        } catch (Throwable t) {
            return def;
        }
    }
}
""",
    "miui/cloud/sync/data/SyncSettingState.java": """package miui.cloud.sync.data;
public class SyncSettingState {
    public String authority;
    public boolean isOn;
    public String source;
}
""",
    "miui/cloud/sync/SyncInfoProvider.java": """package miui.cloud.sync;
import android.content.Context;
public interface SyncInfoProvider {
    int getSyncedCount(Context ctx);
    int getUnSyncedSecretCount(Context ctx);
    int getUnsyncedCount(Context ctx);
    int getWifiOnlyUnsyncedCount(Context ctx);
}
""",
    "miui/cloud/sync/SyncInfoProviderBase.java": """package miui.cloud.sync;
import android.content.Context;
public class SyncInfoProviderBase implements SyncInfoProvider {
    public int getSyncedCount(Context ctx) { return 0; }
    public int getUnSyncedSecretCount(Context ctx) { return 0; }
    public int getUnsyncedCount(Context ctx) { return 0; }
    public int getWifiOnlyUnsyncedCount(Context ctx) { return 0; }
}
""",
    "miui/cloud/sync/providers/SyncProviders.java": """package miui.cloud.sync.providers;
""",
    "miui/cloud/telephony/SubscriptionManager.java": """package miui.cloud.telephony;
public class SubscriptionManager {
    private static final SubscriptionManager INST = new SubscriptionManager();
    public static SubscriptionManager getDefault() { return INST; }
    public int getDefaultSlotId() { return 0; }
    public static String getSLOT_KEY() { return "slot_id"; }
    public int getSlotIdForSubscription(int subId) { return 0; }
    public int getSubscriptionIdForSlot(int slotId) { return -1; }
}
""",
    "miui/cloud/telephony/TelephonyManager.java": """package miui.cloud.telephony;
public class TelephonyManager {
    private static final TelephonyManager INST = new TelephonyManager();
    public static TelephonyManager getDefault() { return INST; }
    public static String getIccCardConstants_INTENT_KEY_ICC_STATE() { return "ss"; }
    public static String getIccCardConstants_INTENT_VALUE_ICC_IMSI() { return "IMSI"; }
    public int getIccCardCount() { return 0; }
    public String getLine1NumberForSlot(int slot) { return ""; }
    public String getMiuiDeviceId() { return ""; }
    public static int getPHONE_TYPE_CDMA() { return 2; }
    public static int getPHONE_TYPE_GSM() { return 1; }
    public int getPhoneCount() { return 1; }
    public int getPhoneTypeForSlot(int slot) { return 1; }
    public int getPhoneTypeForSubscription(int sub) { return 1; }
    public String getSimOperatorForSlot(int slot) { return ""; }
    public String getSimOperatorNameForSlot(int slot) { return ""; }
    public String getSimSerialNumberForSlot(int slot) { return ""; }
    public String getSimSerialNumberForSubscription(int sub) { return ""; }
    public String getSubscriberIdForSlot(int slot) { return ""; }
    public String getSubscriberIdForSubscription(int sub) { return ""; }
    public static String getTelephonyIntents_ACTION_SIM_STATE_CHANGED() { return "android.intent.action.SIM_STATE_CHANGED"; }
    public boolean hasIccCard(int slot) { return false; }
    public boolean isMultiSimEnabled() { return false; }
}
""",
    "miui/cloud/util/MiCloudSyncUtils.java": """package miui.cloud.util;
import android.accounts.Account;
import android.content.ContentResolver;
public final class MiCloudSyncUtils {
    public static boolean getAutoSyncForSim(ContentResolver cr, int slot, Account acc, String auth) { return false; }
    public static boolean needActivate(String auth) { return false; }
    public static void setAutoSyncForSim(ContentResolver cr, int slot, Account acc, String auth, boolean on) {}
}
""",
    "miui/cloud/util/SyncAlertRecordHelper.java": """package miui.cloud.util;
import android.content.Context;
public final class SyncAlertRecordHelper {
    public static void recordTime(Context ctx, String key) {}
    public static void recordTime(Context ctx, String key, long t) {}
    public static boolean within(long interval, Context ctx, String key) { return false; }
}
""",
    "miui/cloud/util/SyncStateChangedHelper.java": """package miui.cloud.util;
import android.accounts.Account;
import android.content.Context;
import java.util.HashMap;
public final class SyncStateChangedHelper {
    public static void clearAllSyncChangedLog(Context ctx) {}
    public static HashMap<String, Object> getCurrentSyncSettingState(Context ctx) { return new HashMap<>(); }
    public static void setMiCloudSync(Context ctx, Account acc, String a, String b, boolean on) {}
    public static void setSyncChanged(Context ctx, String a, String b, boolean on) {}
}
""",
    "miui/content/res/IconCustomizer.java": """package miui.content.res;
import android.content.pm.PackageItemInfo;
public final class IconCustomizer {
    public static String getAnimatingIconRelativePath(PackageItemInfo info, String a, String b) { return null; }
    public static String getFancyIconRelativePath(PackageItemInfo info, String a, String b) { return null; }
    public static String getMamlAdaptiveIconRelativePath(PackageItemInfo info, String a, String b) { return null; }
    public static boolean isModIconEnabledForPackageName(String pkg) { return false; }
}
""",
    "miui/content/res/ThemeNativeUtils.java": """package miui.content.res;
public final class ThemeNativeUtils {
    public static boolean copy(String src, String dst) { return false; }
    public static boolean remove(String path) { return false; }
    public static boolean updateFilePermissionWithThemeContext(String path) { return false; }
    public static void write(String path, String content) {}
}
""",
    "miui/content/res/ThemeResourcesSystem.java": """package miui.content.res;
import java.io.InputStream;
public class ThemeResourcesSystem {
    public InputStream getIconStream(String name, long[] size) { return null; }
    public boolean hasIcon(String name) { return false; }
}
""",
    "miui/content/res/ThemeResources.java": """package miui.content.res;
public class ThemeResources {
    public static final String THEME_MAGIC_PATH = "/data/system/theme_magic/";
    private static final ThemeResourcesSystem SYS = new ThemeResourcesSystem();
    public static ThemeResourcesSystem getSystem() { return SYS; }
}
""",
    "miui/os/Build.java": """package miui.os;
public final class Build {
    public static final String DEVICE = android.os.Build.DEVICE;
    public static final boolean IS_ALPHA_BUILD = false;
    public static final boolean IS_DEVELOPMENT_VERSION = false;
    public static final boolean IS_INTERNATIONAL_BUILD = false;
    public static final boolean IS_STABLE_VERSION = true;
    public static final boolean IS_TABLET = false;
    public static String getRegion() { return "CN"; }
}
""",
    "miui/os/UserHandle.java": """package miui.os;
public final class UserHandle {
    public static int myUserId() { return 0; }
}
""",
    "miui/securityspace/CrossUserUtils.java": """package miui.securityspace;
import android.content.Context;
public final class CrossUserUtils {
    public static boolean checkUidPermission(Context ctx, String pkg) { return false; }
}
""",
    "miui/telephony/exception/IllegalDeviceException.java": """package miui.telephony.exception;
public class IllegalDeviceException extends Exception {
    public IllegalDeviceException(String msg) { super(msg); }
}
""",
    "miui/telephony/TelephonyManager.java": """package miui.telephony;
import miui.telephony.exception.IllegalDeviceException;
public class TelephonyManager {
    private static final TelephonyManager INST = new TelephonyManager();
    public static TelephonyManager getDefault() { return INST; }
    public String getMiuiDeviceId() throws IllegalDeviceException { return ""; }
}
""",
    "miui/util/HapticFeedbackUtil.java": """package miui.util;
import android.content.Context;
import android.net.Uri;
import android.os.VibrationAttributes;
public class HapticFeedbackUtil {
    public HapticFeedbackUtil(Context ctx, boolean once) {}
    public boolean isSupportExtHapticFeedback(int type) { return false; }
    public boolean isSupportLinearMotorVibrate() { return false; }
    public boolean isSupportLinearMotorVibrate(int type) { return false; }
    public boolean performExtHapticFeedback(int type) { return false; }
    public boolean performExtHapticFeedback(int type, double d, String s) { return false; }
    public boolean performExtHapticFeedback(int type, int flags) { return false; }
    public boolean performExtHapticFeedback(int type, int flags, boolean b) { return false; }
    public boolean performExtHapticFeedback(int type, boolean b) { return false; }
    public boolean performExtHapticFeedback(Uri uri) { return false; }
    public boolean performExtHapticFeedback(Uri uri, boolean b) { return false; }
    public boolean performExtHapticFeedback(VibrationAttributes va, int type) { return false; }
    public boolean performExtHapticFeedback(VibrationAttributes va, int type, boolean b) { return false; }
    public boolean performHapticFeedback(int type, double d, String s) { return false; }
    public boolean performHapticFeedback(int type, boolean b) { return false; }
    public boolean performHapticFeedback(int type, boolean b, int i) { return false; }
    public boolean performHapticFeedback(VibrationAttributes va, int type, double d, String s) { return false; }
    public boolean performHapticFeedback(VibrationAttributes va, int type, boolean b) { return false; }
    public boolean performHapticFeedback(VibrationAttributes va, int type, boolean b, int i) { return false; }
    public void release() {}
    public void stop() {}
}
""",
    "miui/util/HashUtils.java": """package miui.util;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
public final class HashUtils {
    public static String getHash(String value, String algorithm) {
        try {
            MessageDigest md = MessageDigest.getInstance(algorithm);
            byte[] bytes = md.digest(value.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (byte b : bytes) sb.append(String.format("%02x", b & 0xff));
            return sb.toString();
        } catch (Throwable t) {
            return "";
        }
    }
}
""",
    "miuix/navigator/adapter/CategoryImpl.java": """package miuix.navigator.adapter;
public class CategoryImpl {
    public static class CategoryState {}
}
""",
    "com/xiaomi/pendant/PendantGroup.java": """package com.xiaomi.pendant;
public class PendantGroup {
}
""",
}

SYNC_PROVIDERS = [
    "AntispamSyncInfoProvider",
    "BrowserSyncInfoProvider",
    "CalendarSyncInfoProvider",
    "CalllogSyncInfoProvider",
    "ContactsSyncInfoProvider",
    "GallerySyncInfoProvider",
    "NotesSyncInfoProvider",
    "PersonalAssistantSyncInfoProvider",
    "QuickSearchBoxProvider",
    "SmsSyncInfoProvider",
    "SoundRecorderSyncInfoProvider",
    "WifiSyncInfoProvider",
]


def compile_shims_dex(work_dir: Path, android_jar: Path, d8_bin: Path) -> Path:
    src_dir = work_dir / "src"
    cls_dir = work_dir / "classes"
    out_dir = work_dir / "dex"
    for d in (src_dir, cls_dir, out_dir):
        shutil.rmtree(d, ignore_errors=True)
        d.mkdir(parents=True, exist_ok=True)

    for rel_path, code in SHIM_SOURCES.items():
        if rel_path.endswith("SyncProviders.java"):
            continue
        p = src_dir / rel_path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(code)

    prov_dir = src_dir / "miui/cloud/sync/providers"
    prov_dir.mkdir(parents=True, exist_ok=True)
    for sp in SYNC_PROVIDERS:
        (prov_dir / f"{sp}.java").write_text(
            f"package miui.cloud.sync.providers;\n"
            f"import miui.cloud.sync.SyncInfoProviderBase;\n"
            f"public class {sp} extends SyncInfoProviderBase {{}}\n"
        )

    java_files = [str(p) for p in sorted(src_dir.rglob("*.java"))]
    subprocess.run(
        [
            "javac", "--release", "11",
            "-cp", str(android_jar),
            "-d", str(cls_dir),
            *java_files,
        ],
        check=True,
    )

    class_files = [str(p) for p in sorted(cls_dir.rglob("*.class"))]
    subprocess.run(
        [
            str(d8_bin),
            "--min-api", "28",
            "--lib", str(android_jar),
            "--output", str(out_dir),
            *class_files,
        ],
        check=True,
    )

    dex = out_dir / "classes.dex"
    if not dex.is_file():
        raise RuntimeError("d8 did not produce classes.dex")
    return dex


if __name__ == "__main__":
    w = Path(sys.argv[1])
    ajar = Path(sys.argv[2])
    d8 = Path(sys.argv[3])
    print(compile_shims_dex(w, ajar, d8))
