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
from sklearn.model_selection import train_test_split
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

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )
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
    cm = confusion_matrix(y_test, rf_predictions).tolist()
    report = classification_report(
        y_test, rf_predictions, target_names=["Benign", "Malware"], output_dict=True
    )
    metadata = {
        "dataset": DATASET_PATH.name,
        "rows": int(len(df)),
        "features": int(X.shape[1]),
        "test_size": 0.20,
        "random_state": 42,
        "production_model": "RandomForestClassifier(n_estimators=100, random_state=42)",
        "production_metrics": {
            "accuracy": float(accuracy_score(y_test, rf_predictions)),
            "precision_malware": float(precision_score(y_test, rf_predictions)),
            "recall_malware": float(recall_score(y_test, rf_predictions)),
            "f1_malware": float(f1_score(y_test, rf_predictions)),
            "confusion_matrix_labels_benign_malware": cm,
        },
        "classification_report": report,
        "note": "Held-out test split metrics; not a guarantee of real-world detection performance.",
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
