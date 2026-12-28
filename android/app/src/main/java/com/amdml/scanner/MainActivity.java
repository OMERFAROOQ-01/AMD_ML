package com.amdml.scanner;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.graphics.Typeface;
import android.os.Bundle;
import android.view.Gravity;
import android.view.View;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.FileInputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class MainActivity extends Activity {
    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private final List<ApplicationInfo> installedApps = new ArrayList<>();
    private EditText apiUrl;
    private EditText apiToken;
    private Spinner modelPicker;
    private LinearLayout appList;
    private TextView status;
    private Button saveReport;
    private String pendingReport = "";
    private static final int CREATE_REPORT_REQUEST = 41;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        buildScreen();
    }

    private void buildScreen() {
        ScrollView scroll = new ScrollView(this);
        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setPadding(dp(20), dp(24), dp(20), dp(28));
        scroll.addView(page);

        TextView title = new TextView(this);
        title.setText("AMD Malware Scanner");
        title.setTextSize(26);
        title.setTypeface(null, Typeface.BOLD);
        page.addView(title);
        addText(page, "Choose an installed app to scan its base APK. The app list stays on this phone. Only the APK you select is sent to the scan server.");

        addText(page, "Scan API HTTPS address");
        apiUrl = new EditText(this);
        apiUrl.setSingleLine(true);
        apiUrl.setHint("https://your-api-host");
        apiUrl.setInputType(android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_VARIATION_URI);
        page.addView(apiUrl, matchWrap());
        apiToken = new EditText(this);
        apiToken.setSingleLine(true);
        apiToken.setHint("API token (if required)");
        apiToken.setInputType(android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD);
        page.addView(apiToken, matchWrap());

        modelPicker = new Spinner(this);
        String[] models = {"Random Forest", "Hybrid MLP-SVM", "Hybrid MLP-Decision Tree"};
        modelPicker.setAdapter(new ArrayAdapter<>(this, android.R.layout.simple_spinner_dropdown_item, models));
        page.addView(modelPicker, matchWrap());

        Button showApps = new Button(this);
        showApps.setText("Show installed apps");
        page.addView(showApps, matchWrap());
        addText(page, "Installed-app visibility is sensitive. The app list is used only to let you choose a scan target; no list is uploaded. Google Play may review the broad package visibility permission.");

        status = new TextView(this);
        status.setTextSize(15);
        status.setPadding(0, dp(12), 0, dp(12));
        page.addView(status);
        saveReport = new Button(this);
        saveReport.setText("Save scan report");
        saveReport.setVisibility(View.GONE);
        saveReport.setOnClickListener(v -> chooseReportLocation());
        page.addView(saveReport, matchWrap());
        appList = new LinearLayout(this);
        appList.setOrientation(LinearLayout.VERTICAL);
        page.addView(appList, matchWrap());

        showApps.setOnClickListener(v -> loadApps());
        setContentView(scroll);
    }

    private void loadApps() {
        status.setText("Loading apps visible to this scanner…");
        appList.removeAllViews();
        installedApps.clear();
        PackageManager pm = getPackageManager();
        for (ApplicationInfo info : pm.getInstalledApplications(0)) {
            if ((info.flags & ApplicationInfo.FLAG_SYSTEM) == 0 && !getPackageName().equals(info.packageName)) installedApps.add(info);
        }
        installedApps.sort(Comparator.comparing(info -> String.valueOf(pm.getApplicationLabel(info)), String.CASE_INSENSITIVE_ORDER));
        status.setText(installedApps.size() + " user-installed apps. Select one to upload its base APK for analysis.");
        for (ApplicationInfo info : installedApps) {
            Button item = new Button(this);
            item.setGravity(Gravity.START | Gravity.CENTER_VERTICAL);
            item.setText(pm.getApplicationLabel(info) + "\n" + info.packageName);
            item.setOnClickListener(v -> scan(info));
            appList.addView(item, matchWrap());
        }
    }

    private void scan(ApplicationInfo info) {
        String base = apiUrl.getText().toString().trim();
        if (!base.startsWith("https://")) { status.setText("Enter the HTTPS address of the scan API first."); return; }
        String apkPath = info.publicSourceDir != null ? info.publicSourceDir : info.sourceDir;
        String selectedModel = modelPicker.getSelectedItem().toString();
        String token = apiToken.getText().toString().trim();
        status.setText("Uploading selected APK…");
        executor.execute(() -> {
            HttpURLConnection connection = null;
            try {
                String boundary = "AMDML" + System.currentTimeMillis();
                String endpoint = base.replaceAll("/+$", "") + "/v1/scans";
                String fileName = info.packageName + ".apk";
                connection = (HttpURLConnection) new URL(endpoint).openConnection();
                connection.setRequestMethod("POST");
                connection.setConnectTimeout(15000);
                connection.setReadTimeout(600000);
                connection.setDoOutput(true);
                connection.setRequestProperty("Content-Type", "multipart/form-data; boundary=" + boundary);
                if (!token.isEmpty()) connection.setRequestProperty("Authorization", "Bearer " + token);
                try (OutputStream out = connection.getOutputStream()) {
                    writeField(out, boundary, "model_name", selectedModel);
                    out.write(("--" + boundary + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"" + fileName + "\"\r\nContent-Type: application/vnd.android.package-archive\r\n\r\n").getBytes(StandardCharsets.UTF_8));
                    try (FileInputStream in = new FileInputStream(apkPath)) {
                        byte[] buffer = new byte[1024 * 1024]; int read;
                        while ((read = in.read(buffer)) != -1) out.write(buffer, 0, read);
                    }
                    out.write(("\r\n--" + boundary + "--\r\n").getBytes(StandardCharsets.UTF_8));
                }
                int code = connection.getResponseCode();
                BufferedReader reader = new BufferedReader(new InputStreamReader(code < 400 ? connection.getInputStream() : connection.getErrorStream(), StandardCharsets.UTF_8));
                StringBuilder body = new StringBuilder(); String line; while ((line = reader.readLine()) != null) body.append(line); reader.close();
                String message;
                if (code >= 400) message = "Scan server error (" + code + "): " + body;
                else {
                    JSONObject result = new JSONObject(body.toString());
                    String prediction = result.getString("prediction");
                    String packageName = result.getString("package_name");
                    String modelName = result.getString("model_name");
                    double malwareProbability = result.getDouble("malware_probability");
                    org.json.JSONArray features = result.getJSONArray("detected_features");
                    StringBuilder report = new StringBuilder();
                    report.append("AMD Android Malware Scan Report\n");
                    report.append("File: ").append(fileName).append("\n");
                    report.append("Package: ").append(packageName).append("\n");
                    report.append("Result: ").append(prediction).append("\n");
                    report.append("Model: ").append(modelName).append("\n");
                    report.append("Malware probability: ").append(String.format("%.2f%%", malwareProbability * 100)).append("\n");
                    report.append("Benign probability: ").append(String.format("%.2f%%", result.getDouble("benign_probability") * 100)).append("\n");
                    report.append("APK size: ").append(String.format("%.2f MB", result.getDouble("apk_size_mb"))).append("\n");
                    report.append("Analysis time: ").append(String.format("%.2f seconds", result.getDouble("analysis_time_seconds"))).append("\n\nDetected indicators (with observed source):\n");
                    JSONObject sources = result.optJSONObject("feature_sources");
                    for (int i = 0; i < features.length(); i++) {
                        String feature = features.getString(i);
                        report.append("- ").append(feature).append(" — ");
                        Object sourceValue = sources == null ? null : sources.opt(feature);
                        if (sourceValue instanceof org.json.JSONArray) {
                            org.json.JSONArray sourceArray = (org.json.JSONArray) sourceValue;
                            for (int j = 0; j < sourceArray.length(); j++) {
                                if (j > 0) report.append(", ");
                                report.append(sourceArray.optString(j));
                            }
                        } else {
                            report.append(sourceValue == null ? "unknown" : sourceValue.toString());
                        }
                        report.append("\n");
                    }
                    report.append("\nStatic analysis is an estimate and does not prove that an app is safe.\n");
                    pendingReport = report.toString();
                    message = prediction + "\n" + packageName + "\nMalware probability: " + String.format("%.1f%%", malwareProbability * 100) + "\nModel: " + modelName + "\nDetected indicators: " + features.length();
                }
                String finalMessage = message; runOnUiThread(() -> { status.setText(finalMessage); saveReport.setVisibility(code < 400 && !pendingReport.isEmpty() ? View.VISIBLE : View.GONE); });
            } catch (Exception e) {
                String finalMessage = "Could not scan this app: " + e.getMessage(); runOnUiThread(() -> status.setText(finalMessage));
            } finally { if (connection != null) connection.disconnect(); }
        });
    }


    private void chooseReportLocation() {
        if (pendingReport.isEmpty()) return;
        Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("text/plain");
        intent.putExtra(Intent.EXTRA_TITLE, "amd_malware_scan_report.txt");
        startActivityForResult(intent, CREATE_REPORT_REQUEST);
    }

    @Override protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != CREATE_REPORT_REQUEST || resultCode != RESULT_OK || data == null) return;
        Uri uri = data.getData();
        if (uri == null) return;
        try (OutputStream out = getContentResolver().openOutputStream(uri)) {
            if (out == null) throw new IllegalStateException("Could not open selected location.");
            out.write(pendingReport.getBytes(StandardCharsets.UTF_8));
            status.setText("Report saved.");
        } catch (Exception e) {
            status.setText("Could not save report: " + e.getMessage());
        }
    }

    private void writeField(OutputStream out, String boundary, String name, String value) throws Exception {
        out.write(("--" + boundary + "\r\nContent-Disposition: form-data; name=\"" + name + "\"\r\n\r\n" + value + "\r\n").getBytes(StandardCharsets.UTF_8));
    }

    private void addText(LinearLayout parent, String value) {
        TextView text = new TextView(this); text.setText(value); text.setTextSize(15); text.setPadding(0, dp(12), 0, dp(12)); parent.addView(text, matchWrap());
    }
    private LinearLayout.LayoutParams matchWrap() { return new LinearLayout.LayoutParams(-1, -2); }
    private int dp(int value) { return (int) (value * getResources().getDisplayMetrics().density); }
    @Override protected void onDestroy() { super.onDestroy(); executor.shutdownNow(); }
}
