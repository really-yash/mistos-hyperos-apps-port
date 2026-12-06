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
    "com/xiaomi/analytics/internal/util/SystemProperties.java": """package com.xiaomi.analytics.internal.util;
public final class SystemProperties {
    public static String get(String key) {
        return miui.cloud.os.SystemProperties.get(key);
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
    "com/xiaomi/onetrack/OneTrack.java": """package com.xiaomi.onetrack;
import android.content.Context;
import java.util.Map;
public class OneTrack {
    public enum Mode { APP, SDK }
    public static OneTrack createInstance(Context ctx, Configuration cfg) { return new OneTrack(); }
    public static void setAccessNetworkEnable(Context ctx, boolean enable) {}
    public void setCommonProperty(Map props) {}
    public static void setDebugMode(boolean debug) {}
    public static void setTestMode(boolean test) {}
    public void track(String event, Map params) {}
    public void trackServiceQualityEvent(ServiceQualityEvent event) {}
}
""",
    "com/xiaomi/onetrack/Configuration.java": """package com.xiaomi.onetrack;
public class Configuration {
    public static class Builder {
        public Configuration build() { return new Configuration(); }
        public Builder setAppId(String appId) { return this; }
        public Builder setAutoTrackActivityAction(boolean auto) { return this; }
        public Builder setChannel(String channel) { return this; }
        public Builder setExceptionCatcherEnable(boolean enable) { return this; }
        public Builder setInternational(boolean intl) { return this; }
        public Builder setMode(OneTrack.Mode mode) { return this; }
        public Builder setUseCustomPrivacyPolicy(boolean custom) { return this; }
    }
}
""",
    "com/xiaomi/onetrack/ServiceQualityEvent.java": """package com.xiaomi.onetrack;
import java.util.Map;
public class ServiceQualityEvent {
    public enum ResultType { FAILED, SUCCESS, TIMEOUT }
    public static class Builder {
        public ServiceQualityEvent build() { return new ServiceQualityEvent(); }
        public Builder setDuration(Long d) { return this; }
        public Builder setExceptionTag(String tag) { return this; }
        public Builder setExtraParams(Map params) { return this; }
        public Builder setHost(String host) { return this; }
        public Builder setPath(String path) { return this; }
        public Builder setRequestTimestamp(Long ts) { return this; }
        public Builder setResponseCode(Integer code) { return this; }
        public Builder setResultType(ResultType rt) { return this; }
        public Builder setRetryCount(Integer count) { return this; }
        public Builder setScheme(String scheme) { return this; }
    }
}
""",
    "com/xiaomi/settingsdk/backup/ICloudBackup.java": """package com.xiaomi.settingsdk.backup;
public interface ICloudBackup {}
""",
    "com/xiaomi/settingsdk/backup/CloudBackupServiceBase.java": """package com.xiaomi.settingsdk.backup;
import android.app.IntentService;
import android.content.Intent;
public abstract class CloudBackupServiceBase extends IntentService {
    public CloudBackupServiceBase() { super("CloudBackupServiceBase"); }
    @Override
    protected void onHandleIntent(Intent intent) {}
}
""",
    "com/xiaomi/settingsdk/backup/data/SettingItem.java": """package com.xiaomi.settingsdk.backup.data;
public class SettingItem<T> {
    public Object getValue() { return null; }
}
""",
    "com/xiaomi/settingsdk/backup/data/DataPackage.java": """package com.xiaomi.settingsdk.backup.data;
import org.json.JSONObject;
public class DataPackage {
    public void addKeyJson(String key, JSONObject json) {}
    public SettingItem get(String key) { return null; }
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
import java.util.Collections;
import java.util.List;
public class MiuiFreeFormManager {
    public static class MiuiFreeFormStackInfo {
        public int stackId = -1;
        public String packageName = "";
    }
    public static List<MiuiFreeFormStackInfo> getAllFreeFormStackInfosOnDisplay(int displayId) {
        return Collections.emptyList();
    }
}
""",
    "miui/app/backup/BackupManager.java": """package miui.app.backup;
import android.content.Context;
public class BackupManager {
    private static final BackupManager INST = new BackupManager();
    public static BackupManager getBackupManager(Context ctx) { return INST; }
    public void setIsNeedBeKilled(boolean kill) {}
}
""",
    "miui/app/backup/BackupMeta.java": """package miui.app.backup;
import android.os.Build;
public class BackupMeta {
    public int getAppVersionCode() { return 0; }
    public String getAppVersionName() { return ""; }
    public long getCreateTime() { return 0L; }
    public String getDeviceName() { return Build.DEVICE; }
    public int getFeature() { return 0; }
    public int getMetaVersion() { return 0; }
    public String getMiuiVersion() { return ""; }
    public String getPackageName() { return ""; }
    public int getVersion() { return 0; }
}
""",
    "miui/app/backup/FullBackupAgent.java": """package miui.app.backup;
import android.app.backup.BackupAgent;
import android.app.backup.BackupDataInput;
import android.app.backup.BackupDataOutput;
import android.app.backup.FullBackupDataOutput;
import android.content.Context;
import android.os.ParcelFileDescriptor;
import java.io.IOException;
public class FullBackupAgent extends BackupAgent {
    public void addAttachedFile(String path) {}
    @Override
    protected void attachBaseContext(Context base) { super.attachBaseContext(base); }
    protected int tarAttaches(String path, FullBackupDataOutput data, int flag) { return 0; }
    protected int onAttachRestore(BackupMeta meta, ParcelFileDescriptor fd, String path) { return 0; }
    protected int onRestoreEnd(BackupMeta meta) { return 0; }
    @Override
    public void onBackup(ParcelFileDescriptor oldState, BackupDataOutput data, ParcelFileDescriptor newState) throws IOException {}
    @Override
    public void onRestore(BackupDataInput data, int appVersionCode, ParcelFileDescriptor newState) throws IOException {}
}
""",
    "miui/cloud/content/MiSyncPolicyResolver.java": """package miui.cloud.content;
import android.accounts.Account;
public final class MiSyncPolicyResolver {
    public static long getMiSyncPauseToTime(Account account) { return 0L; }
    public static void setMiSyncPauseToTime(Account account, long time) {}
    public static void setMiSyncResume(Account account) {}
}
""",
    "miui/cloud/os/ServiceManager.java": """package miui.cloud.os;
import android.os.IBinder;
public final class ServiceManager {
    public static IBinder getService(String name) { return null; }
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
import android.app.Activity;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
public final class ServiceAdapter {
    public static ComponentName startForegroundService(Context ctx, Intent intent) {
        try {
            return ctx.startForegroundService(intent);
        } catch (Throwable t) {
            return null;
        }
    }
    public static void openAppPermissions(Context ctx) {
        if (ctx == null) return;
        try {
            Intent i = new Intent("android.settings.MANAGE_APP_ALL_FILES_ACCESS_PERMISSION",
                    Uri.parse("package:" + ctx.getPackageName()));
            if (!(ctx instanceof Activity)) i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            ctx.startActivity(i);
            return;
        } catch (Throwable ignored) {}
        try {
            Intent i = new Intent("android.settings.APPLICATION_DETAILS_SETTINGS",
                    Uri.parse("package:" + ctx.getPackageName()));
            if (!(ctx instanceof Activity)) i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            ctx.startActivity(i);
        } catch (Throwable ignored) {}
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
import android.net.Uri;
public class SyncInfoProviderBase implements SyncInfoProvider {
    public int getSyncedCount(Context ctx) { return 0; }
    public int getUnSyncedSecretCount(Context ctx) { return 0; }
    public int getUnsyncedCount(Context ctx) { return 0; }
    public int getWifiOnlyUnsyncedCount(Context ctx) { return 0; }
    public boolean isDebug() { return false; }
    public int queryCount(Context ctx, Uri uri, String sel, String[] args) { return 0; }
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
    "miui/content/pm/PreloadedAppPolicy.java": """package miui.content.pm;
import android.content.Context;
import android.content.pm.IPackageInstallObserver2;
public final class PreloadedAppPolicy {
    public static boolean installPreloadedDataApp(Context ctx, String pkg, IPackageInstallObserver2 obs, int flags) {
        return false;
    }
}
""",
    "miui/content/res/IconCustomizer.java": """package miui.content.res;
import android.content.pm.PackageItemInfo;
import android.graphics.drawable.BitmapDrawable;
import android.graphics.drawable.Drawable;
public final class IconCustomizer {
    public static BitmapDrawable generateIconStyleDrawable(Drawable d, boolean b) { return null; }
    public static String getAnimatingIconRelativePath(PackageItemInfo info, String a, String b) { return null; }
    public static String getFancyIconRelativePath(PackageItemInfo info, String a, String b) { return null; }
    public static String getMamlAdaptiveIconRelativePath(PackageItemInfo info, String a, String b) { return null; }
    public static boolean isModIconEnabledForPackageName(String pkg) { return false; }
}
""",
    "miui/hardware/display/DisplayFeatureManager.java": """package miui.hardware.display;
public class DisplayFeatureManager {
    private static final DisplayFeatureManager INST = new DisplayFeatureManager();
    public static DisplayFeatureManager getInstance() { return INST; }
    public void setScreenEffect(int mode, int value) {}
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
    public static final boolean IS_GLOBAL_BUILD = true;
    public static final boolean IS_INTERNATIONAL_BUILD = true;
    public static final boolean IS_MIPAD = false;
    public static final boolean IS_STABLE_VERSION = true;
    public static final boolean IS_TABLET = false;
    public static boolean checkRegion(String region) { return region != null && region.equalsIgnoreCase(getRegion()); }
    public static String getRegion() { return "IN"; }
}
""",
    "miui/provider/ExtraNetwork.java": """package miui.provider;
import android.content.Context;
public final class ExtraNetwork {
    public static boolean isMobileRestrict(Context ctx, String pkg) { return false; }
    public static boolean isWifiRestrict(Context ctx, String pkg) { return false; }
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
    public boolean performHapticFeedback(String effect, boolean b) { return false; }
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
    "miui/util/ReflectionUtils.java": """package miui.util;
public final class ReflectionUtils {
    public static Object getStaticObjectField(Class<?> clazz, String fieldName, Class<?> fieldClazz) { return null; }
}
""",
    "miui/util/FeatureParser.java": """package miui.util;
public final class FeatureParser {
    public static boolean getBoolean(String name, boolean def) { return def; }
    public static int getInteger(String name, int def) { return def; }
    public static String getString(String name) { return ""; }
    public static boolean hasFeature(String name, int type) { return false; }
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

PRIVACY_DATA_GETTERS = [
    ("android_id", "AndroidIdGetter"),
    ("bluetooth_address", "BluetoothAddressGetter"),
    ("bluetooth_name", "BluetoothNameGetter"),
    ("bssid", "BSSIDGetter"),
    ("configured_ssids", "ConfiguredSSIDsGetter"),
    ("device_id", "DeviceIdGetter"),
    ("iccid", "ICCIDGetter"),
    ("imsi", "IMSIGetter"),
    ("line_1_number", "Line1NumberGetter"),
    ("mac_address", "MacAddressGetter"),
    ("mccmnc", "MCCMNCGetter"),
    ("miui_device_id", "MiuiDeviceIdGetter"),
    ("mobile_data_enable", "MobileDataEnableGetter"),
    ("network_mccmnc", "NetworkMCCMNCGetter"),
    ("oaid", "OAIDGetter"),
    ("sim_in_service", "SimInServiceGetter"),
    ("ssid", "SSIDGetter"),
    ("sub_id", "SubIdGetter"),
]


def compile_shims_dex(work_dir: Path, android_jar: Path, d8_bin: Path) -> Path:
    src_dir = work_dir / "src"
    stub_src_dir = work_dir / "stub_src"
    stub_cls_dir = work_dir / "stub_classes"
    cls_dir = work_dir / "classes"
    out_dir = work_dir / "dex"
    for d in (src_dir, stub_src_dir, stub_cls_dir, cls_dir, out_dir):
        shutil.rmtree(d, ignore_errors=True)
        d.mkdir(parents=True, exist_ok=True)

    # Compile-time-only AOSP hidden interface stub (present in framework bootclasspath at runtime)
    pm_stub = stub_src_dir / "android/content/pm/IPackageInstallObserver2.java"
    pm_stub.parent.mkdir(parents=True, exist_ok=True)
    pm_stub.write_text("package android.content.pm;\npublic interface IPackageInstallObserver2 {}\n")
    subprocess.run(
        ["javac", "--release", "11", "-cp", str(android_jar), "-d", str(stub_cls_dir), str(pm_stub)],
        check=True,
    )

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

    for subpkg, cls_name in PRIVACY_DATA_GETTERS:
        gp = src_dir / "com/xiaomi/account/privacy_data" / subpkg / f"{cls_name}.java"
        gp.parent.mkdir(parents=True, exist_ok=True)
        gp.write_text(
            f"package com.xiaomi.account.privacy_data.{subpkg};\n"
            f"public class {cls_name} {{}}\n"
        )

    java_files = [str(p) for p in sorted(src_dir.rglob("*.java"))]
    subprocess.run(
        [
            "javac", "--release", "11",
            "-cp", f"{android_jar}:{stub_cls_dir}",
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
