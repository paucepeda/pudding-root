package com.pudding;

import android.app.Notification;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;

import java.io.BufferedReader;
import java.io.FileReader;
import java.util.concurrent.atomic.AtomicBoolean;

import rikka.shizuku.Shizuku;

/**
 * Exported foreground service bridge for Termux Desktop Dock.
 * Accepts {@code com.pudding.action.REQUEST_TEMPORAL_ROOT} with a mutable
 * {@code PendingIntent} callback created by {@code com.paucepeda.termuxdesktop},
 * runs {@link RootRunner} if KernelSU is not already loaded, and reports
 * {@code KSU_LOADED}, {@code PARKED}, or {@code ERROR}.
 */
public final class TemporalRootService extends Service {

    static final String ACTION_REQUEST_TEMPORAL_ROOT = "com.pudding.action.REQUEST_TEMPORAL_ROOT";
    static final String ALLOWED_CALLER_PACKAGE = "com.paucepeda.termuxdesktop";
    static final String DEFAULT_KSU_PACKAGE = "me.weishu.kernelsu";
    static final String EXTRA_KSU_PACKAGE = "ksu_package";
    static final String EXTRA_CALLBACK = "callback";
    static final String EXTRA_STATUS = "status";
    static final String EXTRA_DETAIL = "detail";

    static final String STATUS_KSU_LOADED = "KSU_LOADED";
    static final String STATUS_PARKED = "PARKED";
    static final String STATUS_ERROR = "ERROR";

    private static final int FOREGROUND_ID = 1002;
    private static final AtomicBoolean RUNNING = new AtomicBoolean(false);

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        startForegroundCompat("Preparando root temporal…");

        if (intent == null || !ACTION_REQUEST_TEMPORAL_ROOT.equals(intent.getAction())) {
            finishWithoutRun(null, STATUS_ERROR, "Acción no válida para TemporalRootService.");
            return START_NOT_STICKY;
        }

        PendingIntent callback = extractCallback(intent);
        if (callback == null || !ALLOWED_CALLER_PACKAGE.equals(callback.getCreatorPackage())) {
            finishWithoutRun(null, STATUS_ERROR, "Llamador no autorizado.");
            return START_NOT_STICKY;
        }

        if (!RUNNING.compareAndSet(false, true)) {
            sendResult(callback, STATUS_ERROR, "PuddingRoot ya está ejecutando el exploit.");
            stopForegroundCompat();
            stopSelf();
            return START_NOT_STICKY;
        }

        String rawPkg = intent.getStringExtra(EXTRA_KSU_PACKAGE);
        String ksuPkg = (rawPkg == null || rawPkg.trim().isEmpty())
                ? DEFAULT_KSU_PACKAGE
                : rawPkg.trim();

        new Thread(() -> executeAndReport(callback, ksuPkg), "TemporalRootService").start();
        return START_NOT_STICKY;
    }

    private void executeAndReport(PendingIntent callback, String ksuPkg) {
        try {
            if (!Shizuku.pingBinder()) {
                sendResult(callback, STATUS_ERROR,
                        "Shizuku no está en ejecución. Inicia Shizuku y vuelve a intentarlo.");
                return;
            }
            if (Shizuku.checkSelfPermission() != PackageManager.PERMISSION_GRANTED) {
                sendResult(callback, STATUS_ERROR,
                        "PuddingRoot no tiene permiso de Shizuku. Ábrelo una vez y concede acceso a Shizuku.");
                return;
            }

            if (isKsuAlreadyLoaded()) {
                sendResult(callback, STATUS_KSU_LOADED, "KernelSU ya estaba cargado.");
                return;
            }

            startForegroundCompat("Ejecutando exploit de root temporal (1–3 min)…");
            final String[] resultStatus = {STATUS_ERROR};
            final String[] resultDetail = {"PuddingRoot no devolvió resultado."};

            RootRunner runner = new RootRunner(this, ksuPkg, new RootRunner.Sink() {
                @Override
                public void onLine(String line) {
                    // Progress is already tracked by /data/local/tmp/timer.log.
                }

                @Override
                public void onDone(boolean ok, String summary) {
                    resultStatus[0] = mapStatus(ok, summary);
                    resultDetail[0] = summary == null ? "" : summary;
                }
            });
            runner.run();

            sendResult(callback, resultStatus[0], resultDetail[0]);
        } catch (Throwable t) {
            sendResult(callback, STATUS_ERROR, "Error en TemporalRootService: " + t.getMessage());
        } finally {
            RUNNING.set(false);
            stopForegroundCompat();
            stopSelf();
        }
    }

    static String mapStatus(boolean ok, String summary) {
        if (ok) {
            return STATUS_KSU_LOADED;
        }
        if (summary != null && (summary.contains("reclaim missed") || summary.contains("parking"))) {
            return STATUS_PARKED;
        }
        return STATUS_ERROR;
    }

    private static boolean isKsuAlreadyLoaded() {
        try (BufferedReader r = new BufferedReader(new FileReader("/proc/modules"))) {
            String line;
            while ((line = r.readLine()) != null) {
                if (line.contains("kernelsu") || line.contains("sukisu")) {
                    return true;
                }
            }
        } catch (Throwable ignored) {
        }
        String out = RootRunner.runShizukuCommand("/system/bin/su -c id 2>&1");
        if (out != null && out.contains("uid=0")) {
            return true;
        }
        out = RootRunner.runShizukuCommand("/data/adb/ksu/bin/su -c id 2>&1");
        if (out != null && out.contains("uid=0")) {
            return true;
        }
        String mods = RootRunner.runShizukuCommand(
                "grep -i -E 'kernelsu|sukisu' /proc/modules 2>&1");
        return mods != null && (mods.contains("kernelsu") || mods.contains("sukisu"));
    }

    @SuppressWarnings("deprecation")
    private static PendingIntent extractCallback(Intent intent) {
        if (Build.VERSION.SDK_INT >= 33) {
            return intent.getParcelableExtra(EXTRA_CALLBACK, PendingIntent.class);
        }
        return intent.getParcelableExtra(EXTRA_CALLBACK);
    }

    private void finishWithoutRun(PendingIntent callback, String status, String detail) {
        if (callback != null) {
            sendResult(callback, status, detail);
        }
        stopForegroundCompat();
        stopSelf();
    }

    private void sendResult(PendingIntent callback, String status, String detail) {
        try {
            Intent fill = new Intent()
                    .putExtra(EXTRA_STATUS, status)
                    .putExtra(EXTRA_DETAIL, detail == null ? "" : detail);
            callback.send(this, 0, fill);
        } catch (PendingIntent.CanceledException ignored) {
        }
    }

    private void startForegroundCompat(String text) {
        Notifier.ensureChannel(this);
        Notification n = new Notification.Builder(this, Notifier.CHANNEL)
                .setSmallIcon(R.drawable.ic_launcher)
                .setContentTitle("PuddingRoot")
                .setContentText(text)
                .setOngoing(true)
                .build();
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(FOREGROUND_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(FOREGROUND_ID, n);
        }
    }

    private void stopForegroundCompat() {
        stopForeground(STOP_FOREGROUND_REMOVE);
    }
}
