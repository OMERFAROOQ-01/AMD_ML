# AMD Malware Scanner for Android

This native companion lets the user choose one installed, non-system app and send its base APK to the AMD ML scan API. It does not upload the installed-app list. The app requires `QUERY_ALL_PACKAGES` to enumerate apps; Google Play can review/restrict this permission, and the project must document its security use case in a store submission. No runtime storage permission is requested.

Configure a reachable HTTPS API URL on the main screen. The backend must be deployed separately using `Dockerfile.api`. Only the selected app's base APK is uploaded; split APKs are not included yet.

Open this directory in Android Studio (JDK 17+, Android SDK 37, Gradle 9.6 / Android Gradle Plugin 9.4.1). The app has not been built on an Android SDK in this workspace.
