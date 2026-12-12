package io.github.miron404.apksigner.rotationtest;

import android.app.admin.DevicePolicyManager;
import android.content.BroadcastReceiver;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Process;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Locale;
import java.util.StringJoiner;

public final class ProbeReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        SharedPreferences state = context.getSharedPreferences("rotation-test", Context.MODE_PRIVATE);
        String marker = intent.getStringExtra("marker");
        if (marker != null && !state.edit().putString("marker", marker).commit()) {
            throw new IllegalStateException("Could not save test marker");
        }
        try {
            String packageName = context.getPackageName();
            PackageInfo app = context.getPackageManager().getPackageInfo(
                    packageName, PackageManager.GET_SIGNING_CERTIFICATES);
            DevicePolicyManager manager = context.getSystemService(DevicePolicyManager.class);
            String profileName = intent.getStringExtra("profile_name");
            if (profileName != null) {
                manager.setProfileName(new ComponentName(context, TestAdmin.class), profileName);
            }
            byte[] fingerprint = MessageDigest.getInstance("SHA-256")
                    .digest(app.signingInfo.getApkContentsSigners()[0].toByteArray());
            StringJoiner digest = new StringJoiner(":");
            for (byte value : fingerprint) {
                digest.add(String.format(Locale.ROOT, "%02X", value & 0xff));
            }
            setResultData("uid=" + Process.myUid() + " version=" + app.getLongVersionCode()
                    + " profileOwner=" + manager.isProfileOwnerApp(packageName)
                    + " ownPermission=" + context.checkSelfPermission(packageName + ".CONTROL")
                    + " marker=" + state.getString("marker", "missing") + " currentSha256=" + digest);
        } catch (PackageManager.NameNotFoundException | NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
