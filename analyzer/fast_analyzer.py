import os
import time
import zipfile
from functools import lru_cache

import joblib
import pandas as pd

from androguard.core.apk import APK
from androguard.core.dex import DEX


# ============================================================
# CONFIGURATION
# ============================================================

MODEL_PATHS = {
    "Random Forest": "model/malware_model.pkl",
    "Hybrid MLP-SVM": "model/hybrid_mlp_svm.pkl",
    "Hybrid MLP-Decision Tree": "model/hybrid_mlp_decision_tree.pkl",
}

@lru_cache(maxsize=3)
def load_selected_model(model_name):
    """Load a selected, previously trained classifier once per process."""
    if model_name not in MODEL_PATHS:
        raise ValueError(f"Unknown model selection: {model_name}")
    path = MODEL_PATHS[model_name]
    if not os.path.exists(path):
        raise FileNotFoundError(
            f"Model file not found: {path}. Run `python train_model.py` first."
        )
    return joblib.load(path)

DATASET_PATH = (
    "dataset/"
    "drebin-215-dataset-5560malware-9476-benign.csv"
)

# Maximum APK size accepted
MAX_APK_SIZE_MB = 2048

# APKs larger than this use lightweight mode
LARGE_APK_THRESHOLD_MB = 20

# Maximum DEX data read from each DEX file
MAX_DEX_SCAN_MB = 50

# Maximum number of DEX files scanned
MAX_DEX_FILES = 20


# ============================================================
# LOAD MODEL
# ============================================================

model = load_selected_model("Random Forest")

df = pd.read_csv(
    DATASET_PATH,
    low_memory=False
)

FEATURES = list(
    df.drop("class", axis=1).columns
)


# ============================================================
# FEATURE LOOKUP
# ============================================================

FEATURE_LOOKUP = {
    feature.lower(): feature
    for feature in FEATURES
}

SHORT_FEATURE_LOOKUP = {}

for feature in FEATURES:

    short_name = feature.split(".")[-1].lower()

    if short_name not in SHORT_FEATURE_LOOKUP:

        SHORT_FEATURE_LOOKUP[short_name] = feature


# Build a reusable Aho-Corasick matcher. The previous detailed scanner tested
# every feature against every method (O(methods * features)). This matcher
# scans each method string in one pass while preserving substring matching.
def _build_feature_automaton(features):
    transitions = [{}]
    failures = [0]
    outputs = [[]]

    for feature in features:
        pattern = feature.lower()
        state = 0
        for char in pattern:
            next_state = transitions[state].get(char)
            if next_state is None:
                next_state = len(transitions)
                transitions[state][char] = next_state
                transitions.append({})
                failures.append(0)
                outputs.append([])
            state = next_state
        outputs[state].append(feature)

    from collections import deque
    queue = deque()
    for state in transitions[0].values():
        queue.append(state)

    while queue:
        state = queue.popleft()
        for char, next_state in transitions[state].items():
            queue.append(next_state)
            fallback = failures[state]
            while fallback and char not in transitions[fallback]:
                fallback = failures[fallback]
            failures[next_state] = transitions[fallback].get(char, 0)
            outputs[next_state].extend(outputs[failures[next_state]])

    return transitions, failures, outputs


FEATURE_AUTOMATON = _build_feature_automaton(FEATURES)


def _find_features_in_text(text):
    transitions, failures, outputs = FEATURE_AUTOMATON
    state = 0
    found = set()
    for char in text.lower():
        while state and char not in transitions[state]:
            state = failures[state]
        state = transitions[state].get(char, 0)
        if outputs[state]:
            found.update(outputs[state])
    return found


FEATURE_ORDER = {feature: index for index, feature in enumerate(FEATURES)}


# ============================================================
# CHECK APK
# ============================================================

def check_apk(apk_path):

    if not os.path.exists(apk_path):

        raise FileNotFoundError(
            "APK file was not found."
        )

    size_mb = (
        os.path.getsize(apk_path)
        / (1024 * 1024)
    )

    if size_mb > MAX_APK_SIZE_MB:

        raise ValueError(
            f"APK is {size_mb:.2f} MB. "
            f"Maximum supported size is "
            f"{MAX_APK_SIZE_MB} MB."
        )

    if not zipfile.is_zipfile(apk_path):

        raise ValueError(
            "The selected file is not a valid APK."
        )

    return size_mb


# ============================================================
# PROCESS PERMISSIONS
# ============================================================

def process_permissions(
    permissions,
    feature_vector,
    detected
):

    for permission in permissions:

        permission_lower = permission.lower()

        # Exact feature match
        if permission_lower in FEATURE_LOOKUP:

            feature = FEATURE_LOOKUP[
                permission_lower
            ]

            feature_vector[feature] = 1

            detected.add(feature)

            continue

        # Short name match
        short_name = (
            permission
            .split(".")[-1]
            .lower()
        )

        if short_name in SHORT_FEATURE_LOOKUP:

            feature = SHORT_FEATURE_LOOKUP[
                short_name
            ]

            feature_vector[feature] = 1

            detected.add(feature)


# ============================================================
# SCAN DEX DATA
# ============================================================

def scan_dex_data(
    dex_data,
    feature_vector,
    detected
):

    # Convert once to lowercase
    data = dex_data.lower()

    for feature in FEATURES:

        if feature in detected:
            continue

        feature_bytes = feature.lower().encode(
            "utf-8",
            errors="ignore"
        )

        if not feature_bytes:
            continue

        if feature_bytes in data:

            feature_vector[feature] = 1

            detected.add(feature)


# ============================================================
# GET BASIC APK INFORMATION
# ============================================================

def get_apk_information(apk_path):

    apk = APK(apk_path)

    try:

        package_name = apk.get_package()

    except Exception:

        package_name = "Unknown"

    try:

        permissions = apk.get_permissions()

    except Exception:

        permissions = []

    return (
        package_name,
        permissions
    )


# ============================================================
# LIGHTWEIGHT LARGE APK ANALYSIS
# ============================================================

def lightweight_analysis(
    apk_path,
    feature_vector,
    detected,
    progress_callback=None
):

    start_time = time.time()

    dex_files = []

    # --------------------------------------------------------
    # FIND DEX FILES
    # --------------------------------------------------------

    with zipfile.ZipFile(
        apk_path,
        "r"
    ) as apk_zip:

        for name in apk_zip.namelist():

            if name.endswith(".dex"):

                dex_files.append(name)

    # Limit DEX files
    dex_files = dex_files[
        :MAX_DEX_FILES
    ]

    # --------------------------------------------------------
    # SCAN DEX FILES
    # --------------------------------------------------------

    for index, dex_name in enumerate(
        dex_files
    ):

        try:

            with zipfile.ZipFile(
                apk_path,
                "r"
            ) as apk_zip:

                info = apk_zip.getinfo(
                    dex_name
                )

                max_bytes = (
                    MAX_DEX_SCAN_MB
                    * 1024
                    * 1024
                )

                bytes_to_read = min(
                    info.file_size,
                    max_bytes
                )

                with apk_zip.open(
                    dex_name
                ) as dex_file:

                    dex_data = dex_file.read(
                        bytes_to_read
                    )

            scan_dex_data(
                dex_data,
                feature_vector,
                detected
            )

        except Exception:

            pass

        if progress_callback:

            progress_callback(
                index + 1,
                len(dex_files)
            )

    elapsed = (
        time.time()
        - start_time
    )

    return (
        len(dex_files),
        elapsed
    )


# ============================================================
# DETAILED SMALL APK ANALYSIS
# ============================================================

def detailed_analysis(
    apk_path,
    feature_vector,
    detected,
    progress_callback=None
):
    """Parse DEX files directly, avoiding unnecessary cross-reference graphs.

    The previous AnalyzeAPK() call constructed a full Analysis graph although
    this project only needs method names, class names and descriptors. Direct
    DEX parsing keeps those same matching inputs while reducing overhead. If
    direct parsing is incompatible with a particular DEX, fall back to the
    original AnalyzeAPK path rather than silently losing its features.
    """
    start_time = time.time()
    methods_checked = 0
    direct_parse_failed = False

    with zipfile.ZipFile(apk_path, "r") as apk_zip:
        dex_names = [
            name for name in apk_zip.namelist()
            if name.endswith(".dex")
        ][:MAX_DEX_FILES]

        for dex_index, dex_name in enumerate(dex_names, start=1):
            try:
                dex_data = apk_zip.read(dex_name)
                dex = DEX(dex_data)
                methods = dex.get_methods()
            except Exception:
                direct_parse_failed = True
                break

            for method in methods:
                methods_checked += 1
                try:
                    method_text = "{} {} {}".format(
                        method.get_class_name() or "",
                        method.get_name() or "",
                        method.get_descriptor() or "",
                    )
                    matches = _find_features_in_text(method_text)
                    for feature in matches:
                        feature_vector[feature] = 1
                    detected.update(matches)
                except Exception:
                    continue

                if progress_callback and methods_checked % 1000 == 0:
                    progress_callback(methods_checked, None)

            if progress_callback:
                progress_callback(dex_index, len(dex_names))

    if direct_parse_failed:
        # Compatibility fallback: retain the original full-analysis route for
        # unusual DEX variants or Androguard versions that reject direct DEX.
        from androguard.misc import AnalyzeAPK
        _apk, _dex_objects, analysis = AnalyzeAPK(apk_path)
        fallback_methods = analysis.get_methods()
        for method in fallback_methods:
            methods_checked += 1
            try:
                method_text = "{} {} {}".format(
                    method.get_class_name() or "",
                    method.get_name() or "",
                    method.get_descriptor() or "",
                )
                matches = _find_features_in_text(method_text)
                for feature in matches:
                    feature_vector[feature] = 1
                detected.update(matches)
            except Exception:
                continue
            if progress_callback and methods_checked % 1000 == 0:
                progress_callback(methods_checked, None)

    return methods_checked, time.time() - start_time


# ============================================================
# MAIN ANALYSIS FUNCTION
# ============================================================

def analyze_apk(
    apk_path,
    progress_callback=None,
    model_name="Random Forest"
):

    total_start = time.time()

    # --------------------------------------------------------
    # CHECK APK
    # --------------------------------------------------------

    apk_size = check_apk(
        apk_path
    )

    # --------------------------------------------------------
    # CREATE FEATURE VECTOR
    # --------------------------------------------------------

    feature_vector = {
        feature: 0
        for feature in FEATURES
    }

    detected = set()

    # --------------------------------------------------------
    # BASIC APK INFORMATION
    # --------------------------------------------------------

    parse_start = time.time()

    package_name, permissions = (
        get_apk_information(
            apk_path
        )
    )

    parse_time = (
        time.time()
        - parse_start
    )

    # --------------------------------------------------------
    # PERMISSIONS
    # --------------------------------------------------------

    process_permissions(
        permissions,
        feature_vector,
        detected
    )

    # --------------------------------------------------------
    # SELECT ANALYSIS MODE
    # --------------------------------------------------------

    if apk_size >= LARGE_APK_THRESHOLD_MB:

        dex_count, analysis_time = (
            lightweight_analysis(
                apk_path,
                feature_vector,
                detected,
                progress_callback
            )
        )

        methods_checked = 0

        analysis_mode = (
            "LIGHTWEIGHT LARGE-APK MODE"
        )

    else:

        methods_checked, analysis_time = (
            detailed_analysis(
                apk_path,
                feature_vector,
                detected,
                progress_callback
            )
        )

        dex_count = 0

        analysis_mode = (
            "DETAILED APK MODE"
        )

    # --------------------------------------------------------
    # CREATE ML INPUT
    # --------------------------------------------------------

    values = [
        feature_vector[feature]
        for feature in FEATURES
    ]

    X = pd.DataFrame(
        [values],
        columns=FEATURES
    )

    # --------------------------------------------------------
    # PREDICTION
    # --------------------------------------------------------

    selected_model = load_selected_model(model_name)
    prediction = selected_model.predict(X)[0]

    if not hasattr(selected_model, "predict_proba"):
        raise RuntimeError(
            f"{model_name} does not provide probabilities; use a compatible trained model."
        )
    probabilities = selected_model.predict_proba(X)[0]
    class_positions = {label: index for index, label in enumerate(selected_model.classes_)}
    benign_probability = float(probabilities[class_positions[0]])
    malware_probability = float(probabilities[class_positions[1]])


    # --------------------------------------------------------
    # RESULT
    # --------------------------------------------------------

    if prediction == 1:

        result = (
            "MALWARE / SUSPICIOUS"
        )

    else:

        result = "BENIGN"

    # --------------------------------------------------------
    # SORT FEATURES
    # --------------------------------------------------------

    detected_features = sorted(
        detected,
        key=FEATURE_ORDER.__getitem__
    )

    # --------------------------------------------------------
    # TOTAL TIME
    # --------------------------------------------------------

    total_time = (
        time.time()
        - total_start
    )

    # --------------------------------------------------------
    # RETURN RESULTS
    # --------------------------------------------------------

    return {

        "package_name":
            package_name,

        "apk_size_mb":
            apk_size,

        "permissions":
            permissions,

        "prediction":
            result,

        "model_name":
            model_name,

        "benign_probability":
            benign_probability,

        "malware_probability":
            malware_probability,

        "detected_features":
            detected_features,

        "methods_checked":
            methods_checked,

        "parse_time":
            parse_time,

        "method_analysis_time":
            analysis_time,

        "total_analysis_time":
            total_time,

        "analysis_mode":
            analysis_mode,

        "dex_count":
            dex_count
    }