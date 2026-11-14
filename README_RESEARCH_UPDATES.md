# Android Malware Detection - Hybrid Model Research Update

## What was added
- Added `hybrid_models.py` with two trainable hybrid classifiers:
  - **MLP-SVM:** StandardScaler -> MLP hidden-layer feature representation -> RBF SVM classifier.
  - **MLP-Decision Tree:** StandardScaler -> MLP hidden-layer feature representation -> Decision Tree classifier.
- Updated `train_model.py` to train and evaluate both hybrid models alongside the existing standalone baselines.
- Saves the hybrid models as `model/hybrid_mlp_svm.pkl` and `model/hybrid_mlp_decision_tree.pkl`.
- Updates `reports/model_comparison.csv` with all eight models.
- Keeps `model/malware_model.pkl` as the Random Forest production model. `app.py`, `apk_analyzer.py`, and `analyzer/fast_analyzer.py` are unchanged, so the Streamlit UI and existing APK inference path remain unchanged.

## Reproducible experiment
Dataset: `drebin-215-dataset-5560malware-9476-benign.csv` (15,036 rows; 215 input features).
Split: stratified 80/20 train/test split, `random_state=42`.
Positive class: `S` (malware/suspicious). Negative class: `B` (benign).

| Model | Accuracy | Precision (malware) | Recall (malware) | F1 (malware) |
|---|---:|---:|---:|---:|
| Hybrid MLP-SVM | 99.04% | 98.74% | 98.65% | 98.70% |
| MLP Neural Network | 98.87% | 98.91% | 98.02% | 98.46% |
| Extra Trees | 98.80% | 99.00% | 97.75% | 98.37% |
| Random Forest (production baseline) | 98.80% | 99.09% | 97.66% | 98.37% |
| Hybrid MLP-Decision Tree | 98.70% | 98.20% | 98.29% | 98.25% |
| Logistic Regression | 97.84% | 97.38% | 96.76% | 97.07% |
| Linear SVM | 97.84% | 97.55% | 96.58% | 97.06% |
| Decision Tree | 97.71% | 96.77% | 97.03% | 96.90% |

These results were produced by the included training script on this dataset and split. They are not guaranteed real-world APK detection rates and should not be directly compared with papers using different datasets, splits, or feature pipelines.

## Method description and research limitations
The MLP is trained on the DREBIN tabular features. Its learned hidden-layer activations are then used as input features for the second-stage classifier (RBF SVM or Decision Tree). This is a transparent, reproducible project implementation inspired by the MLP-SVM and MLP-Decision Tree research directions; it is **not claimed to be an exact reproduction** of either paper's architecture or experimental setup.

The current APK scanner still uses the Random Forest baseline. The new hybrid models are saved and evaluated for research comparison, but are not automatically deployed for APK predictions. This avoids changing the existing scanner's behavior or UI before separate APK-level validation.

The APK feature extractor maps a subset of observed manifest/DEX strings to the DREBIN feature vocabulary. It is a simplified DREBIN-inspired representation, not a full reproduction of the original DREBIN extraction pipeline. The project does not yet implement reliable obfuscation detection, malware-family classification, or dynamic analysis.

## Run on Windows PowerShell
From the project root, with the virtual environment activated:

```powershell
python -m pip install -r requirements.txt
python train_model.py
python -m streamlit run app.py
```

Training recreates the Random Forest baseline, both hybrid model files, the comparison CSV, and the Random Forest evaluation JSON. The Streamlit app continues to load `model/malware_model.pkl` (Random Forest).

## Selecting a model in the APK scanner

The APK Scanner now provides a **Select classification model** dropdown:

- Random Forest (default/original baseline)
- Hybrid MLP-SVM
- Hybrid MLP-Decision Tree

Choose a model before clicking **Analyze APK**. The selected trained model receives the same 215-feature vector extracted by the existing Androguard static analyzer. The result displays the selected model name and its benign/malware class probabilities. The original Random Forest remains the default.

If a hybrid model file is missing, run `python train_model.py` from the project root to train and save all models. Keep `hybrid_models.py` in the project root because the saved hybrid estimators depend on its class definitions.

**Evaluation note:** the hybrid models were trained on the DREBIN tabular feature dataset. Their APK predictions are exploratory because the current APK extractor maps static APK indicators into the DREBIN feature schema; validate on a separately labelled APK test set before making real-world performance claims. The displayed probabilities are model estimates, not proof that an APK is safe.
