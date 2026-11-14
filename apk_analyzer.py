import os
import time
import joblib
import pandas as pd

from androguard.misc import AnalyzeAPK


# ============================================================
# CONFIGURATION
# ============================================================

MODEL_PATH = "model/malware_model.pkl"

DATASET_PATH = (
    "dataset/"
    "drebin-215-dataset-5560malware-9476-benign.csv"
)

# Maximum APK size accepted by this analyzer.
# 1024 MB = 1 GB
MAX_APK_SIZE_MB = 1024

# Warning threshold.
LARGE_APK_WARNING_MB = 300


# ============================================================
# LOAD MODEL
# ============================================================

print("Loading machine-learning model...")

model = joblib.load(
    MODEL_PATH
)

print("Model loaded.")


# ============================================================
# LOAD FEATURES
# ============================================================

print("Loading feature list...")

df = pd.read_csv(
    DATASET_PATH,
    low_memory=False
)

FEATURES = list(
    df.drop("class", axis=1).columns
)

print(
    f"{len(FEATURES)} features loaded."
)


# ============================================================
# CREATE FEATURE LOOKUPS
# ============================================================

# Exact feature lookup

FEATURE_SET = set(
    FEATURES
)


# Lowercase lookup

FEATURE_LOWER_LOOKUP = {

    feature.lower(): feature

    for feature in FEATURES

}


# Short-name lookup

SHORT_FEATURE_LOOKUP = {}

for feature in FEATURES:

    short_name = feature.split(".")[-1]

    short_name = short_name.lower()

    if short_name not in SHORT_FEATURE_LOOKUP:

        SHORT_FEATURE_LOOKUP[
            short_name
        ] = feature


# ============================================================
# APK SIZE CHECK
# ============================================================

def check_apk_size(
    apk_path
):

    if not os.path.exists(
        apk_path
    ):

        raise FileNotFoundError(
            "APK file does not exist."
        )

    size_bytes = os.path.getsize(
        apk_path
    )

    size_mb = (
        size_bytes
        /
        (1024 * 1024)
    )

    print(
        f"APK size: {size_mb:.2f} MB"
    )

    if size_mb > MAX_APK_SIZE_MB:

        raise ValueError(

            f"APK is too large "
            f"({size_mb:.2f} MB). "
            f"Maximum allowed size is "
            f"{MAX_APK_SIZE_MB} MB."

        )

    if size_mb > LARGE_APK_WARNING_MB:

        print(
            "WARNING: Large APK detected. "
            "Analysis may take several minutes."
        )

    return size_mb


# ============================================================
# PERMISSION EXTRACTION
# ============================================================

def extract_permission_features(
    permissions,
    feature_vector,
    detected_features
):

    for permission in permissions:

        permission_lower = (
            permission.lower()
        )

        # --------------------------------------------
        # Exact match
        # --------------------------------------------

        if permission_lower in FEATURE_LOWER_LOOKUP:

            feature = FEATURE_LOWER_LOOKUP[
                permission_lower
            ]

            feature_vector[
                feature
            ] = 1

            detected_features.add(
                feature
            )

            continue

        # --------------------------------------------
        # Short permission name
        # --------------------------------------------

        short_permission = (
            permission
            .split(".")[-1]
            .lower()
        )

        if (
            short_permission
            in SHORT_FEATURE_LOOKUP
        ):

            feature = SHORT_FEATURE_LOOKUP[
                short_permission
            ]

            feature_vector[
                feature
            ] = 1

            detected_features.add(
                feature
            )


# ============================================================
# METHOD FEATURE EXTRACTION
# ============================================================

def extract_method_features(
    dx,
    feature_vector,
    detected_features
):

    print(
        "Scanning DEX methods..."
    )

    start_time = time.time()

    methods_checked = 0

    # --------------------------------------------------------
    # Important optimization:
    #
    # Instead of:
    #
    # for every method:
    #     for every 215 feature:
    #
    # we create a searchable dictionary and only inspect
    # useful pieces of the method.
    # --------------------------------------------------------

    for method in dx.get_methods():

        methods_checked += 1

        try:

            # Method object information

            method_name = (
                method.get_name()
                or ""
            )

            class_name = (
                method.get_class_name()
                or ""
            )

            descriptor = (
                method.get_descriptor()
                or ""
            )

            # Combine only the useful identifiers

            searchable_text = (
                method_name
                + " "
                + class_name
                + " "
                + descriptor
            )

            # ------------------------------------------------
            # Exact / case-sensitive feature matching
            # ------------------------------------------------

            for feature in FEATURES:

                if (
                    feature
                    in searchable_text
                ):

                    feature_vector[
                        feature
                    ] = 1

                    detected_features.add(
                        feature
                    )

        except Exception:

            continue

        # ----------------------------------------------------
        # Progress display
        # ----------------------------------------------------

        if methods_checked % 5000 == 0:

            elapsed = (
                time.time()
                - start_time
            )

            print(
                f"Methods scanned: "
                f"{methods_checked:,} | "
                f"Time: {elapsed:.1f}s"
            )

    elapsed = (
        time.time()
        - start_time
    )

    print(
        f"DEX method scan completed."
    )

    print(
        f"Methods checked: "
        f"{methods_checked:,}"
    )

    print(
        f"Method scan time: "
        f"{elapsed:.2f} seconds"
    )


# ============================================================
# BUILD MODEL VECTOR
# ============================================================

def build_feature_dataframe(
    feature_vector
):

    values = [
        feature_vector[feature]
        for feature in FEATURES
    ]

    return pd.DataFrame(
        [values],
        columns=FEATURES
    )


# ============================================================
# MAIN APK ANALYSIS
# ============================================================

def analyze_apk(
    apk_path
):

    total_start = time.time()

    print()
    print("=" * 60)
    print("ANDROID APK MALWARE ANALYSIS")
    print("=" * 60)

    # ========================================================
    # STEP 1 - CHECK FILE
    # ========================================================

    print()
    print("[1/6] Checking APK...")

    apk_size = check_apk_size(
        apk_path
    )

    # ========================================================
    # STEP 2 - INITIALIZE FEATURES
    # ========================================================

    print()
    print("[2/6] Initializing 215 features...")

    feature_vector = {

        feature: 0

        for feature in FEATURES

    }

    detected_features = set()

    # ========================================================
    # STEP 3 - PARSE APK
    # ========================================================

    print()
    print("[3/6] Parsing APK / DEX files...")

    parse_start = time.time()

    try:

        # Androguard parses the APK and available DEX files.
        # No installation or execution takes place.

        a, d, dx = AnalyzeAPK(
            apk_path
        )

    except Exception as e:

        raise RuntimeError(
            f"Androguard could not parse "
            f"the APK: {e}"
        )

    parse_time = (
        time.time()
        - parse_start
    )

    print(
        f"APK parsing completed in "
        f"{parse_time:.2f} seconds."
    )

    # ========================================================
    # STEP 4 - BASIC APK INFORMATION
    # ========================================================

    print()
    print("[4/6] Extracting APK information...")

    try:

        package_name = a.get_package()

    except Exception:

        package_name = "Unknown"

    try:

        permissions = a.get_permissions()

    except Exception:

        permissions = []

    print(
        f"Package: {package_name}"
    )

    print(
        f"Permissions: {len(permissions)}"
    )

    # ========================================================
    # STEP 5 - PERMISSION + API ANALYSIS
    # ========================================================

    print()
    print("[5/6] Extracting static features...")

    # Permission features

    extract_permission_features(

        permissions,

        feature_vector,

        detected_features

    )

    # Method features

    extract_method_features(

        dx,

        feature_vector,

        detected_features

    )

    print(
        f"Detected features: "
        f"{len(detected_features)}"
    )

    # ========================================================
    # STEP 6 - MACHINE LEARNING
    # ========================================================

    print()
    print("[6/6] Running machine-learning model...")

    X = build_feature_dataframe(
        feature_vector
    )

    prediction = model.predict(
        X
    )[0]

    probabilities = (
        model.predict_proba(X)[0]
    )

    benign_probability = (
        float(probabilities[0])
    )

    malware_probability = (
        float(probabilities[1])
    )

    if prediction == 1:

        result = (
            "MALWARE / SUSPICIOUS"
        )

    else:

        result = "BENIGN"

    # ========================================================
    # FINAL RESULTS
    # ========================================================

    total_time = (
        time.time()
        - total_start
    )

    detected_features = list(
        detected_features
    )

    # Keep original dataset feature order

    feature_position = {
        feature: index
        for index, feature
        in enumerate(FEATURES)
    }

    detected_features.sort(
        key=lambda x:
        feature_position[x]
    )

    print()
    print("=" * 60)
    print("ANALYSIS COMPLETE")
    print("=" * 60)

    print(
        f"Package: {package_name}"
    )

    print(
        f"Result: {result}"
    )

    print(
        f"Benign probability: "
        f"{benign_probability * 100:.2f}%"
    )

    print(
        f"Malware probability: "
        f"{malware_probability * 100:.2f}%"
    )

    print(
        f"Detected features: "
        f"{len(detected_features)}"
    )

    print(
        f"Total analysis time: "
        f"{total_time:.2f} seconds"
    )

    print("=" * 60)

    return {

        "package_name":
            package_name,

        "apk_size_mb":
            apk_size,

        "permissions":
            permissions,

        "prediction":
            result,

        "benign_probability":
            benign_probability,

        "malware_probability":
            malware_probability,

        "detected_features":
            detected_features,

        "analysis_time":
            total_time

    }


# ============================================================
# COMMAND-LINE MODE
# ============================================================

if __name__ == "__main__":

    print()
    print(
        "Android Malware Detection"
    )

    print(
        "Static APK Analyzer"
    )

    print()

    apk_path = input(
        "Enter APK path: "
    ).strip()

    if not apk_path:

        print(
            "No APK path provided."
        )

        raise SystemExit

    try:

        result = analyze_apk(
            apk_path
        )

        print()
        print(
            "Detected Features:"
        )

        for feature in result[
            "detected_features"
        ]:

            print(
                "  -",
                feature
            )

    except KeyboardInterrupt:

        print()
        print(
            "Analysis stopped by user."
        )

    except Exception as e:

        print()
        print(
            "ERROR:",
            e
        )