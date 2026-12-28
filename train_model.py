"""Train the production Random Forest and benchmark research-relevant classifiers.

The production APK scanner continues to use Random Forest so that its expected
feature schema and existing Streamlit workflow remain unchanged. Benchmark
results are written to reports/model_comparison.csv.
"""
from pathlib import Path
import json
import time

import joblib
import pandas as pd
from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    confusion_matrix, classification_report,
)
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.neural_network import MLPClassifier
from sklearn.svm import LinearSVC
from sklearn.tree import DecisionTreeClassifier

from hybrid_models import HybridMLPSVMClassifier, HybridMLPDecisionTreeClassifier

ROOT = Path(__file__).resolve().parent
DATASET_PATH = ROOT / "dataset" / "drebin-215-dataset-5560malware-9476-benign.csv"
MODEL_DIR = ROOT / "model"
REPORT_DIR = ROOT / "reports"
MODEL_PATH = MODEL_DIR / "malware_model.pkl"


def main():
    if not DATASET_PATH.exists():
        raise FileNotFoundError(
            f"Dataset not found: {DATASET_PATH}\n"
            "Place the DREBIN CSV inside the project's dataset folder."
        )

    MODEL_DIR.mkdir(exist_ok=True)
    REPORT_DIR.mkdir(exist_ok=True)

    print("Loading DREBIN dataset...")
    df = pd.read_csv(DATASET_PATH, low_memory=False)
    if "class" not in df.columns:
        raise ValueError("Dataset must contain a 'class' target column.")

    X = df.drop(columns=["class"]).apply(pd.to_numeric, errors="coerce").fillna(0)
    y = df["class"].map({"B": 0, "S": 1})
    if y.isna().any():
        raise ValueError("Unexpected target labels. Expected 'B' and 'S'.")

    # Keep identical feature vectors in one partition. A row-level random
    # split can otherwise place the same signature in both train and test.
    feature_signatures = pd.util.hash_pandas_object(X, index=False).astype(str)
    splitter = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)
    train_indices, test_indices = next(
        splitter.split(X, y, groups=feature_signatures)
    )
    X_train, X_test = X.iloc[train_indices], X.iloc[test_indices]
    y_train, y_test = y.iloc[train_indices], y.iloc[test_indices]
    print(f"Samples: {len(df):,} | Features: {X.shape[1]} | Train: {len(X_train):,} | Test: {len(X_test):,}")
    print("Labels: 0 = Benign (B), 1 = Malware/Suspicious (S)")

    # Models selected to represent approaches discussed in the supplied papers:
    # tree ensembles, SVM, decision tree and neural-network classification.
    models = {
        "Random Forest (production baseline)": RandomForestClassifier(
            n_estimators=100, random_state=42, n_jobs=-1
        ),
        "Extra Trees": ExtraTreesClassifier(n_estimators=100, random_state=42, n_jobs=-1),
        "Decision Tree": DecisionTreeClassifier(random_state=42),
        "Logistic Regression": LogisticRegression(max_iter=1500, random_state=42),
        "Linear SVM": LinearSVC(random_state=42),
        "MLP Neural Network": MLPClassifier(
            hidden_layer_sizes=(100,), max_iter=150, random_state=42,
            early_stopping=True
        ),
        "Hybrid MLP-SVM": HybridMLPSVMClassifier(
            hidden_layer_sizes=(128, 64), max_iter=150, random_state=42
        ),
        "Hybrid MLP-Decision Tree": HybridMLPDecisionTreeClassifier(
            hidden_layer_sizes=(128, 64), max_iter=150, random_state=42,
            max_depth=None, min_samples_leaf=2
        ),
    }

    rows = []
    model_evaluations = {}
    rf_model = None
    hybrid_models = {}
    for name, model in models.items():
        print(f"\nTraining {name}...")
        started = time.perf_counter()
        model.fit(X_train, y_train)
        predictions = model.predict(X_test)
        elapsed = time.perf_counter() - started
        metrics = {
            "Model": name,
            "Accuracy": accuracy_score(y_test, predictions),
            "Precision": precision_score(y_test, predictions, zero_division=0),
            "Recall": recall_score(y_test, predictions, zero_division=0),
            "F1_Score": f1_score(y_test, predictions, zero_division=0),
            "Training_and_Test_Time_Seconds": elapsed,
        }
        rows.append(metrics)
        model_evaluations[name] = {
            "metrics": {
                "accuracy": float(metrics["Accuracy"]),
                "precision_malware": float(metrics["Precision"]),
                "recall_malware": float(metrics["Recall"]),
                "f1_malware": float(metrics["F1_Score"]),
            },
            "confusion_matrix_labels_benign_malware": confusion_matrix(
                y_test, predictions, labels=[0, 1]
            ).tolist(),
            "classification_report": classification_report(
                y_test, predictions, labels=[0, 1],
                target_names=["Benign", "Malware/Suspicious"],
                output_dict=True, zero_division=0,
            ),
        }
        print(
            f"Accuracy={metrics['Accuracy']:.4f} | "
            f"Precision={metrics['Precision']:.4f} | "
            f"Recall={metrics['Recall']:.4f} | F1={metrics['F1_Score']:.4f} | "
            f"Time={elapsed:.2f}s"
        )
        if name.startswith("Random Forest"):
            rf_model = model
            rf_predictions = predictions
        elif name == "Hybrid MLP-SVM":
            hybrid_models["hybrid_mlp_svm.pkl"] = model
        elif name == "Hybrid MLP-Decision Tree":
            hybrid_models["hybrid_mlp_decision_tree.pkl"] = model

    results = pd.DataFrame(rows).sort_values("F1_Score", ascending=False)
    results.to_csv(REPORT_DIR / "model_comparison.csv", index=False)

    # Keep the existing production model type and filename for compatibility.
    joblib.dump(rf_model, MODEL_PATH)
    for filename, hybrid_model in hybrid_models.items():
        joblib.dump(hybrid_model, MODEL_DIR / filename)
    signatures = pd.util.hash_pandas_object(X, index=False).astype(str)
    split_signatures = pd.DataFrame({
        "signature": signatures,
        "label": y.to_numpy(),
        "split": ["train" if index in X_train.index else "test" for index in X.index],
    })
    signature_labels = split_signatures.groupby("signature")["label"].nunique()
    train_signatures = set(split_signatures.loc[split_signatures["split"] == "train", "signature"])
    test_signatures = set(split_signatures.loc[split_signatures["split"] == "test", "signature"])
    duplicate_overlap = train_signatures.intersection(test_signatures)
    rf_evaluation = model_evaluations["Random Forest (production baseline)"]
    rf_metrics = rf_evaluation["metrics"]
    metadata = {
        "dataset": DATASET_PATH.name,
        "rows": int(len(df)),
        "features": int(X.shape[1]),
        "test_size": 0.20,
        "test_rows": int(len(X_test)),
        "train_rows": int(len(X_train)),
        "test_class_counts_benign_malware": {
            "benign": int((y_test == 0).sum()),
            "malware_suspicious": int((y_test == 1).sum()),
        },
        "test_size": float(len(X_test) / len(X)),
        "random_state": 42,
        "evaluation_protocol": "One stratified group holdout from the DREBIN table; identical feature signatures are kept in one partition and all listed models use the same split.",
        "validation_scope": "DREBIN dataset only. No independent labeled APK validation set is available.",
        "exact_duplicate_audit": {
            "repeated_feature_rows": int(signatures.duplicated(keep=False).sum()),
            "feature_signatures_with_conflicting_labels": int((signature_labels > 1).sum()),
            "identical_feature_signatures_in_both_splits": int(len(duplicate_overlap)),
            "potential_exact_duplicate_split_leakage": bool(duplicate_overlap),
        },
        "production_model": "RandomForestClassifier(n_estimators=100, random_state=42)",
        "production_metrics": {
            **rf_metrics,
            "confusion_matrix_labels_benign_malware": rf_evaluation[
                "confusion_matrix_labels_benign_malware"
            ],
        },
        "classification_report": rf_evaluation["classification_report"],
        "model_evaluations": model_evaluations,
        "note": "Held-out DREBIN metrics only. They do not establish detection performance on real-world APK files.",
    }
    (REPORT_DIR / "model_evaluation.json").write_text(json.dumps(metadata, indent=2))

    print("\nMODEL COMPARISON (sorted by F1-score)")
    print(results.to_string(index=False, formatters={c: "{:.4f}".format for c in ["Accuracy", "Precision", "Recall", "F1_Score"]}))
    print("\nProduction model saved:", MODEL_PATH)
    print("Comparison saved:", REPORT_DIR / "model_comparison.csv")
    print("Evaluation details saved:", REPORT_DIR / "model_evaluation.json")
    print("\nHybrid models saved:", ", ".join(hybrid_models.keys()))
    print("Random Forest remains the production model to preserve APK scanner compatibility.")


if __name__ == "__main__":
    main()
