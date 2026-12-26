package com.lumensu.magica;

import static com.lumensu.magica.xblvmqrmabmPreload.TAG;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.util.Log;

import androidx.annotation.RequiresApi;

import com.lumensu.ui.util.KsuCliKt;

public class BootCompletedReceiver extends BroadcastReceiver {

    @RequiresApi(api = Build.VERSION_CODES.Q)
    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null) {
            return;
        }
        var action = intent.getAction();
        if (!Intent.ACTION_LOCKED_BOOT_COMPLETED.equals(action)
                && !Intent.ACTION_BOOT_COMPLETED.equals(action)
                && !"com.lumensu.magica.LAUNCH".equals(action)) {
            return;
        }
        if (KsuCliKt.rootAvailable()) return;
        try {
            context.startService(new Intent(context, tbndrhohdgvService.class));
            Log.i(TAG, "tbndrhohdgvService started from boot action: " + action);
        } catch (Throwable e) {

            Log.e(TAG, "Failed to start tbndrhohdgvService from boot action: " + action, e);
        }
    }
}
