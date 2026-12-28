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
Split: stratified group holdout of approximately 80/20, `random_state=42`. Rows with identical feature signatures are kept in the same partition to prevent exact duplicate signatures crossing between training and test data.
Positive class: `S` (malware/suspicious). Negative class: `B` (benign).

| Model | Accuracy | Precision (malware) | Recall (malware) | F1 (malware) |
|---|---:|---:|---:|---:|
| Hybrid MLP-SVM | 97.77% | 97.63% | 96.31% | 96.97% |
| Hybrid MLP-Decision Tree | 97.37% | 97.00% | 95.86% | 96.43% |
| Random Forest (production baseline) | 97.11% | 98.76% | 93.35% | 95.98% |
| Extra Trees | 97.07% | 98.48% | 93.53% | 95.94% |
| MLP Neural Network | 96.97% | 98.30% | 93.44% | 95.80% |
| Linear SVM | 96.64% | 96.68% | 94.15% | 95.40% |
| Logistic Regression | 96.41% | 97.09% | 93.08% | 95.04% |
| Decision Tree | 95.58% | 94.30% | 93.71% | 94.00% |

An exact-feature-signature audit found 10,049 rows belonging to repeated signatures and 3 signatures with conflicting class labels. No identical signatures cross the grouped train/test split. These are DREBIN-only held-out results, not real-world APK detection rates; this project has no independent labeled APK validation set.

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


## Container deployment

The project includes a Dockerfile for running the Streamlit platform behind a host or reverse proxy. Build and run locally from the project root:

```powershell
docker build -t amd-ml .
docker run --rm -p 8501:8501 amd-ml
```

Open the host's port 8501 to use the app. Scan history is private to the active browser session, and PDF reports are generated in memory for download rather than stored on the server. Set `PORT` if the hosting platform assigns a different port. The app does not store uploaded APKs after analysis.

The current container is a deployable prototype. Before exposing it publicly, configure HTTPS, restrict access to stored scan metadata and reports, and set resource limits appropriate for APK analysis.


## APK scan API

A JSON API is available for native Android clients. Run it locally with `python -m uvicorn api_server:app --host 0.0.0.0 --port 8000`. `GET /health` reports available models; `POST /v1/scans` accepts a multipart APK field named `file` and an optional `model_name` form field. Uploads are streamed to temporary storage, limited to 1 GB, analyzed by the shared scanner, and removed after the response. Keep this API behind HTTPS and an authenticated gateway before public deployment.

Build the API image with `docker build -f Dockerfile.api -t amd-ml-api .`.


## Android companion

The `android/` directory contains a native Android client that explains installed-app visibility, lists user-installed apps after the user opts in, and uploads only the selected app's base APK to the scan API. It does not transmit the list of installed apps. The broad `QUERY_ALL_PACKAGES` permission is sensitive and may require Google Play approval; the app must be reviewed against current store policy before Play distribution. Split APKs are not yet combined, so results cover the selected package's base APK only. The Android project has not been built in this environment because no Android SDK is configured.

The web and native clients both rely on the same API scanner. The user must configure a deployed HTTPS API address in the Android app; the project does not yet include a hosted endpoint. Set `AMD_ML_API_TOKEN` on the API service to require a bearer token, then enter that token in the Android client. Leave it unset only for local development.


## Run the web app and API together

Copy `.env.example` to `.env`, set `APP_DOMAIN` to a hostname whose DNS points to the Docker host, replace the API token with a long random secret, then run `docker compose up --build`. Caddy routes the web app and API through ports 80/443 and provisions HTTPS for a public hostname. The web app is at `https://<APP_DOMAIN>` and the API at `https://<APP_DOMAIN>/v1/scans`. Do not commit `.env`. For local-only use, `APP_DOMAIN=localhost` does not provide a publicly trusted certificate for a phone; use a domain and public DNS for Android access.


## Scan-history privacy

The Streamlit scan history is now scoped to one browser session and clears when that session ends. The app no longer writes scan metadata to a shared SQLite database. PDF reports are generated in memory and are not retained on the server. Persistent per-user history requires account authentication and per-user authorization before it should be enabled.


## Cloudflare deployment

Cloudflare-specific files are in `wrangler.jsonc`, `cloudflare/worker.js`, and `Dockerfile.cloudflare`. This runs the Streamlit site and FastAPI scan endpoint in one Workers Container behind a Worker router. It requires Cloudflare Workers Paid Containers and a Docker-compatible build environment. From the project root, install the Wrangler dependency with `npm install`, set the API secret with `npx wrangler secret put AMD_ML_API_TOKEN`, then deploy with `npm run deploy`. Add a custom domain to the Worker in Cloudflare after deployment.

The Cloudflare path caps uploads at 90 MiB. Cloudflare Free and Pro zones currently limit incoming request bodies to 100 MB; larger APKs may be rejected at the edge before the app receives them. The 90 MiB cap leaves room for multipart overhead. This Cloudflare configuration has not been deployed or built in this workspace because Docker and Wrangler are unavailable.
