import os
import sqlite3
import tempfile
from datetime import datetime

import streamlit as st
import pandas as pd
import joblib

from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet

from analyzer.fast_analyzer import analyze_apk


# ============================================================
# PAGE CONFIGURATION
# ============================================================

st.set_page_config(
    page_title="Malware Detector",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)


# ============================================================
# DARK SECURITY UI — inspired by the supplied black / neon-yellow reference
# ============================================================

st.markdown(
    """
    <style>
    :root {
        --ink: #090b0a;
        --panel: #121513;
        --panel-raised: #191d1a;
        --line: #292e29;
        --muted: #9da49a;
        --paper: #f1f3e9;
        --acid: #e9f20a;
        --acid-soft: #cbd20a;
    }
    .stApp {
        background:
            radial-gradient(ellipse at 78% 0%, rgba(233,242,10,.075), transparent 28%),
            radial-gradient(ellipse at 12% 34%, rgba(111,126,24,.055), transparent 26%),
            var(--ink);
        color: var(--paper);
    }
    .block-container { max-width: 1440px; padding-top: 2rem; padding-bottom: 3.5rem; }
    h1, h2, h3, h4 { color: var(--paper) !important; letter-spacing: -.035em !important; }
    h1 { font-size: clamp(2rem, 4vw, 3.2rem) !important; font-weight: 800 !important; }
    h2 { font-size: 1.65rem !important; font-weight: 750 !important; }
    h3 { font-size: 1.1rem !important; font-weight: 700 !important; }
    p, .stCaption, [data-testid="stMarkdownContainer"] li { color: #b5bbb1; }
    hr { border-color: var(--line) !important; margin: 1.7rem 0 !important; }

    section[data-testid="stSidebar"] {
        background: #0d100e;
        border-right: 1px solid var(--line);
    }
    section[data-testid="stSidebar"] > div { padding-top: 1.4rem; }
    section[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] h2 { color: var(--acid) !important; }
    section[data-testid="stSidebar"] .stRadio [role="radiogroup"] { gap: .4rem; }
    section[data-testid="stSidebar"] .stRadio label {
        border: 1px solid transparent;
        border-radius: 12px;
        padding: .58rem .7rem;
        color: #c1c7bd !important;
        transition: background .15s ease, border-color .15s ease;
    }
    section[data-testid="stSidebar"] .stRadio label:hover {
        background: #181c18;
        border-color: var(--line);
    }
    section[data-testid="stSidebar"] [data-checked="true"] label,
    section[data-testid="stSidebar"] .stRadio label:has(input:checked) {
        background: rgba(233,242,10,.11);
        border-color: rgba(233,242,10,.35);
        color: var(--acid) !important;
    }

    div[data-testid="stMetric"] {
        min-height: 112px;
        background: linear-gradient(145deg, #171b18, #111411);
        border: 1px solid var(--line);
        border-radius: 17px;
        padding: 18px 20px;
        box-shadow: 0 10px 28px rgba(0,0,0,.14);
    }
    div[data-testid="stMetricLabel"] { color: #9da49a !important; font-size: .83rem !important; }
    div[data-testid="stMetricValue"] { color: var(--paper) !important; font-weight: 800 !important; }
    div[data-testid="stMetricDelta"] { color: var(--acid) !important; }

    .stButton > button, .stDownloadButton > button {
        min-height: 45px;
        border-radius: 12px;
        border: 1px solid #343a32;
        background: #191d19;
        color: var(--paper);
        font-weight: 700;
        transition: transform .15s ease, background .15s ease, border-color .15s ease;
    }
    .stButton > button:hover, .stDownloadButton > button:hover {
        transform: translateY(-1px);
        border-color: var(--acid);
        color: var(--acid);
        background: #20251d;
    }
    .stButton > button[kind="primary"] {
        background: var(--acid);
        color: #11130b;
        border: 0;
        box-shadow: 0 7px 22px rgba(233,242,10,.13);
    }
    .stButton > button[kind="primary"]:hover { background: #f5ff18; color: #11130b; }

    section[data-testid="stFileUploader"] {
        background: linear-gradient(145deg, #171b18, #111411);
        border: 1px dashed #596044;
        border-radius: 18px;
        padding: 12px;
    }
    section[data-testid="stFileUploader"] small { color: var(--muted) !important; }
    div[data-testid="stDataFrame"] {
        border: 1px solid var(--line);
        border-radius: 15px;
        overflow: hidden;
    }
    div[data-testid="stAlert"] { border-radius: 13px; border: 1px solid var(--line); }
    div[data-testid="stVerticalBlockBorderWrapper"] {
        background: linear-gradient(150deg, rgba(25,29,26,.95), rgba(16,19,17,.95));
        border-color: var(--line) !important;
        border-radius: 17px !important;
    }
    div[data-testid="stProgress"] > div > div { background: var(--acid) !important; }
    div[data-baseweb="select"] > div, div[data-baseweb="input"] > div {
        background: #151915;
        border-color: #343a32;
        border-radius: 11px;
        color: var(--paper);
    }
    .app-hero {
        position: relative;
        overflow: hidden;
        padding: clamp(24px, 4vw, 42px);
        margin: 0 0 1.4rem 0;
        border: 1px solid #333a25;
        border-radius: 24px;
        background:
          radial-gradient(circle at 86% 46%, rgba(233,242,10,.18), transparent 21%),
          linear-gradient(115deg, #171a16 0%, #111411 66%, #1c2010 100%);
        box-shadow: 0 18px 45px rgba(0,0,0,.22);
    }
    .app-hero:after {
        content: "";
        position: absolute;
        width: 200px; height: 200px; right: 8%; top: -90px;
        border: 1px solid rgba(233,242,10,.18);
        transform: rotate(35deg);
        box-shadow: 25px 25px 0 rgba(233,242,10,.025), 50px 50px 0 rgba(233,242,10,.02);
        pointer-events: none;
    }
    .hero-tag {
        display: inline-flex; align-items: center; gap: 8px;
        color: var(--acid); font-size: .72rem; font-weight: 800;
        letter-spacing: .14em; text-transform: uppercase;
        border: 1px solid rgba(233,242,10,.28); border-radius: 999px;
        background: rgba(233,242,10,.07); padding: 7px 11px;
    }
    .hero-title { margin: 17px 0 9px; color: var(--paper); font-size: clamp(2.1rem, 5vw, 3.6rem); line-height: 1.02; font-weight: 850; letter-spacing: -.06em; }
    .hero-title span { color: var(--acid); }
    .hero-copy { max-width: 590px; margin: 0; color: #aeb5a9; font-size: 1rem; line-height: 1.65; }
    .hero-foot { margin-top: 24px; color: #858d81; font-size: .78rem; letter-spacing: .035em; }
    .section-kicker { color: var(--acid); font-size: .7rem; font-weight: 800; letter-spacing: .16em; text-transform: uppercase; margin: .25rem 0 .45rem; }
    footer, #MainMenu { visibility: hidden; }

    @media (max-width: 700px) {
        .block-container { padding-top: 1.2rem; }
        .app-hero { border-radius: 18px; }
        div[data-testid="stMetric"] { min-height: 96px; padding: 14px; }
    }
    </style>
    """,
    unsafe_allow_html=True
)


# ============================================================
# PATHS
# ============================================================

MODEL_PATH = "model/malware_model.pkl"

DATASET_PATH = (
    "dataset/"
    "drebin-215-dataset-5560malware-9476-benign.csv"
)

DB_PATH = "scan_history.db"
REPORT_FOLDER = "reports"


# ============================================================
# DATABASE
# ============================================================

def init_database():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_time TEXT,
            file_name TEXT,
            package_name TEXT,
            result TEXT,
            benign_probability REAL,
            malware_probability REAL,
            apk_size REAL,
            analysis_time REAL
        )
        """
    )

    conn.commit()
    conn.close()


def save_scan(
    file_name,
    package_name,
    result,
    benign_probability,
    malware_probability,
    apk_size,
    analysis_time
):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute(
        """
        INSERT INTO scan_history (
            scan_time,
            file_name,
            package_name,
            result,
            benign_probability,
            malware_probability,
            apk_size,
            analysis_time
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            file_name,
            package_name,
            result,
            benign_probability,
            malware_probability,
            apk_size,
            analysis_time
        )
    )

    conn.commit()
    conn.close()


def get_scan_history():
    conn = sqlite3.connect(DB_PATH)

    history = pd.read_sql_query(
        """
        SELECT *
        FROM scan_history
        ORDER BY id DESC
        """,
        conn
    )

    conn.close()
    return history


init_database()


# ============================================================
# SESSION STATE
# ============================================================

if "last_scan" not in st.session_state:
    st.session_state.last_scan = None


# ============================================================
# LOAD MODEL / DATASET
# ============================================================

@st.cache_resource
def load_model():
    return joblib.load(MODEL_PATH)


@st.cache_data
def load_dataset():
    return pd.read_csv(
        DATASET_PATH,
        low_memory=False
    )


model = load_model()
df = load_dataset()


# ============================================================
# PDF REPORT
# ============================================================

def generate_pdf(
    file_name,
    package_name,
    result,
    benign_probability,
    malware_probability,
    permissions,
    detected_features,
    apk_size,
    analysis_time
):
    os.makedirs(REPORT_FOLDER, exist_ok=True)

    safe_name = os.path.splitext(file_name)[0]
    pdf_path = os.path.join(
        REPORT_FOLDER,
        f"{safe_name}_malware_report.pdf"
    )

    document = SimpleDocTemplate(
        pdf_path,
        pagesize=A4
    )

    styles = getSampleStyleSheet()
    story = []

    story.append(
        Paragraph(
            "Android Malware Detection Report",
            styles["Title"]
        )
    )
    story.append(Spacer(1, 15))

    story.append(
        Paragraph(
            f"<b>File:</b> {file_name}",
            styles["Normal"]
        )
    )
    story.append(
        Paragraph(
            f"<b>Package:</b> {package_name}",
            styles["Normal"]
        )
    )
    story.append(
        Paragraph(
            f"<b>Scan Time:</b> "
            f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            styles["Normal"]
        )
    )
    story.append(
        Paragraph(
            f"<b>APK Size:</b> {apk_size:.2f} MB",
            styles["Normal"]
        )
    )
    story.append(
        Paragraph(
            f"<b>Analysis Time:</b> "
            f"{analysis_time:.2f} seconds",
            styles["Normal"]
        )
    )

    story.append(Spacer(1, 15))

    story.append(
        Paragraph(
            f"<b>Detection Result:</b> {result}",
            styles["Heading2"]
        )
    )
    story.append(
        Paragraph(
            f"Benign Probability: "
            f"{benign_probability * 100:.2f}%",
            styles["Normal"]
        )
    )
    story.append(
        Paragraph(
            f"Malware Probability: "
            f"{malware_probability * 100:.2f}%",
            styles["Normal"]
        )
    )

    story.append(Spacer(1, 15))

    story.append(
        Paragraph(
            "Android Permissions",
            styles["Heading2"]
        )
    )

    if permissions:
        for permission in permissions:
            story.append(
                Paragraph(
                    f"• {permission}",
                    styles["Normal"]
                )
            )
    else:
        story.append(
            Paragraph(
                "No permissions detected.",
                styles["Normal"]
            )
        )

    story.append(Spacer(1, 15))

    story.append(
        Paragraph(
            "Detected ML Features",
            styles["Heading2"]
        )
    )

    if detected_features:
        for feature in detected_features:
            story.append(
                Paragraph(
                    f"• {feature}",
                    styles["Normal"]
                )
            )
    else:
        story.append(
            Paragraph(
                "No matching features detected.",
                styles["Normal"]
            )
        )

    story.append(Spacer(1, 20))

    story.append(
        Paragraph(
            "Note: This report is generated using static APK "
            "analysis and a machine-learning model trained on "
            "the DREBIN dataset. The prediction is not a "
            "guarantee of real-world application safety.",
            styles["Normal"]
        )
    )

    document.build(story)
    return pdf_path


# ============================================================
# SIDEBAR
# ============================================================

st.sidebar.markdown("## ◈ SENTINEL")
st.sidebar.caption("ANDROID APK INTELLIGENCE")

st.sidebar.divider()

page = st.sidebar.radio(
    "Navigation",
    [
        "🏠 Dashboard",
        "🔍 APK Scanner",
        "📜 Scan History",
        "📊 Model Performance",
        "🔎 Feature Analysis",
        "ℹ️ About Project"
    ]
)


# ============================================================
# DASHBOARD
# ============================================================

if page == "🏠 Dashboard":

    st.markdown(
        """
        <section class="app-hero">
          <div class="hero-tag"><span>●</span> ANDROID THREAT LAB</div>
          <div class="hero-title">Know what’s<br><span>inside your APK.</span></div>
          <p class="hero-copy">Inspect Android apps with static analysis and machine learning.
          Review permissions, indicators, and model predictions without installing or running the APK.</p>
          <div class="hero-foot">STATIC ANALYSIS &nbsp;·&nbsp; DREBIN FEATURES &nbsp;·&nbsp; ML CLASSIFICATION</div>
        </section>
        """,
        unsafe_allow_html=True
    )

    st.markdown('<div class="section-kicker">At a glance</div>', unsafe_allow_html=True)

    st.divider()

    total_apps = len(df)
    benign_count = int((df["class"] == "B").sum())
    malware_count = int((df["class"] == "S").sum())
    feature_count = len(
        df.drop("class", axis=1).columns
    )

    col1, col2, col3, col4 = st.columns(4)

    with col1:
        st.metric(
            "Dataset Samples",
            f"{total_apps:,}"
        )

    with col2:
        st.metric(
            "Benign",
            f"{benign_count:,}"
        )

    with col3:
        st.metric(
            "Malware / Suspicious",
            f"{malware_count:,}"
        )

    with col4:
        st.metric(
            "ML Features",
            feature_count
        )

    st.divider()

    st.markdown('<div class="section-kicker">Platform capabilities</div>', unsafe_allow_html=True)
    st.subheader("A safer first look at Android apps")

    col1, col2, col3 = st.columns(3)

    with col1:
        with st.container(border=True):
            st.subheader("⌕  Static analysis")
            st.caption(
                "Inspect APK structure, permissions, "
                "DEX data and static indicators."
            )

    with col2:
        with st.container(border=True):
            st.subheader("◈  Machine learning")
            st.caption(
                "A Random Forest model evaluates "
                "the extracted Android features."
            )

    with col3:
        with st.container(border=True):
            st.subheader("↗  Scan reports")
            st.caption(
                "Store scan history and generate "
                "downloadable PDF reports."
            )

    st.divider()

    st.subheader("Dataset distribution")

    distribution = pd.DataFrame(
        {
            "Category": [
                "Benign",
                "Malware / Suspicious"
            ],
            "Applications": [
                benign_count,
                malware_count
            ]
        }
    )

    st.bar_chart(
        distribution.set_index("Category")
    )

    st.caption(
        "Dataset: DREBIN Android malware dataset."
    )


# ============================================================
# APK SCANNER
# ============================================================

elif page == "🔍 APK Scanner":

    st.markdown('<div class="section-kicker">Static analysis workspace</div>', unsafe_allow_html=True)

    st.title("Scan an APK")

    st.write(
        "Upload an Android application and inspect "
        "permissions, static indicators and the "
        "machine-learning prediction."
    )

    st.divider()

    model_options = [
        "Random Forest",
        "Hybrid MLP-SVM",
        "Hybrid MLP-Decision Tree",
    ]
    selected_model = st.selectbox(
        "Select classification model",
        model_options,
        index=0,
        help=(
            "Random Forest is the original production baseline. The hybrid models "
            "use the trained MLP feature representation followed by SVM or Decision Tree."
        ),
    )
    st.caption(f"Selected model: **{selected_model}**")

    uploaded_file = st.file_uploader(
        "Choose an APK file",
        type=["apk"]
    )

    if uploaded_file is not None:

        file_size_mb = uploaded_file.size / (1024 * 1024)

        st.info(
            f"**{uploaded_file.name}**  •  "
            f"{file_size_mb:.2f} MB"
        )

        analyze_button = st.button(
            "🔍 Analyze APK",
            type="primary",
            use_container_width=True
        )

        if analyze_button:

            temp_path = None

            try:
                with tempfile.NamedTemporaryFile(
                    delete=False,
                    suffix=".apk"
                ) as temp_file:

                    temp_file.write(
                        uploaded_file.getbuffer()
                    )

                    temp_path = temp_file.name

                progress_placeholder = st.empty()

                def update_progress(current, total=None):

                    if total:
                        progress_placeholder.info(
                            f"🔍 Scanning DEX file "
                            f"{current}/{total}..."
                        )
                    else:
                        progress_placeholder.info(
                            f"🔍 Analyzed "
                            f"{current:,} methods..."
                        )

                with st.spinner("Analyzing APK..."):

                    result = analyze_apk(
                        temp_path,
                        progress_callback=update_progress,
                        model_name=selected_model
                    )

                progress_placeholder.empty()

                package_name = result["package_name"]
                permissions = result["permissions"]
                prediction = result["prediction"]
                benign_probability = result["benign_probability"]
                malware_probability = result["malware_probability"]
                detected_features = result["detected_features"]

                st.session_state.last_scan = {
                    "file_name": uploaded_file.name,
                    "package_name": package_name,
                    "prediction": prediction,
                    "model_name": result.get("model_name", selected_model),
                    "benign_probability": benign_probability,
                    "malware_probability": malware_probability,
                    "permissions": permissions,
                    "detected_features": detected_features,
                    "apk_size": result["apk_size_mb"],
                    "analysis_time": result["total_analysis_time"]
                }

                save_scan(
                    uploaded_file.name,
                    package_name,
                    prediction,
                    benign_probability,
                    malware_probability,
                    result["apk_size_mb"],
                    result["total_analysis_time"]
                )

                st.success("Analysis completed.")

                col1, col2, col3 = st.columns(3)

                with col1:
                    st.metric(
                        "APK Size",
                        f"{result['apk_size_mb']:.2f} MB"
                    )

                with col2:
                    st.metric(
                        "Malware Probability",
                        f"{malware_probability * 100:.2f}%"
                    )

                with col3:
                    st.metric(
                        "Analysis Time",
                        f"{result['total_analysis_time']:.2f}s"
                    )

                st.caption(
                    f"Model: {result.get('model_name', selected_model)}"
                    f" • Mode: {result.get('analysis_mode', 'Analysis')}"
                    f" • DEX files: {result.get('dex_count', 0)}"
                )

                st.divider()

                st.subheader("Analysis Result")

                if prediction == "BENIGN":

                    st.success(
                        "✓ BENIGN\n\n"
                        "The current model classified this "
                        "application as benign."
                    )

                else:

                    st.error(
                        "! MALWARE / SUSPICIOUS\n\n"
                        "The model detected indicators associated "
                        "with the malware class."
                    )

                col1, col2 = st.columns(2)

                with col1:
                    st.metric(
                        "Benign Probability",
                        f"{benign_probability * 100:.2f}%"
                    )

                with col2:
                    st.metric(
                        "Malware Probability",
                        f"{malware_probability * 100:.2f}%"
                    )

                st.progress(malware_probability)

                st.caption(
                    "Model probability for the malware class."
                )

                st.subheader("Risk Level")

                if malware_probability < 0.20:
                    risk_level = "LOW"
                elif malware_probability < 0.50:                
                    risk_level = "MEDIUM"
                elif malware_probability < 0.75:                
                     risk_level = "HIGH"
                else:                
                    risk_level = "CRITICAL"

                st.write(                
    f"**Risk Level:** {risk_level}"
)

                st.caption(                
    "Risk level is based on the model's malware probability. "
    "These thresholds are used for project-level risk categorization "
    "and are not independently validated security thresholds."
)

                st.divider()

                st.subheader("Risk Indicators")

                st.divider()

                st.subheader("Risk Indicators")

                col1, col2, col3 = st.columns(3)

                with col1:
                    st.metric(
                        "Permissions Detected",
                        len(permissions)
                    )

                with col2:
                    st.metric(
                        "ML Features Detected",
                        len(detected_features)
                    )

                with col3:
                    st.metric(
                        "Methods Analyzed",
                        f"{result.get('methods_checked', 0):,}"
                    )

                st.divider()

                st.subheader("APK Information")

                col1, col2 = st.columns(2)

                with col1:
                    st.write(
                        f"**File:** {uploaded_file.name}"
                    )
                    st.write(
                        f"**Package:** {package_name}"
                    )

                with col2:
                    st.write(
                        f"**Size:** "
                        f"{result['apk_size_mb']:.2f} MB"
                    )
                    st.write(
                        f"**DEX files:** "
                        f"{result.get('dex_count', 0)}"
                    )

                st.divider()

                st.subheader("Android Permissions")

                if permissions:

                    st.caption(
                        f"{len(permissions)} permissions detected"
                    )

                    permission_df = pd.DataFrame(
                        {"Permission": permissions}
                    )

                    st.dataframe(
                        permission_df,
                        use_container_width=True,
                        hide_index=True
                    )

                else:

                    st.info(
                        "No permissions detected."
                    )

                st.divider()

                st.subheader("Detected ML Features")

                if detected_features:

                    st.caption(
                        f"{len(detected_features)} "
                        f"features detected"
                    )

                    feature_df = pd.DataFrame(
                        {"Feature": detected_features}
                    )

                    st.dataframe(
                        feature_df,
                        use_container_width=True,
                        hide_index=True
                    )

                else:

                    st.info(
                        "No matching DREBIN features detected."
                    )

            except Exception as e:

                st.error(
                    "❌ Error while analyzing APK."
                )

                st.exception(e)

            finally:

                if (
                    temp_path is not None
                    and os.path.exists(temp_path)
                ):

                    try:
                        os.remove(temp_path)
                    except Exception:
                        pass

    # ========================================================
    # PDF REPORT
    # ========================================================

    st.divider()

    st.subheader("📄 Security Report")

    if st.session_state.last_scan is not None:

        scan = st.session_state.last_scan

        st.caption(
            f"Latest scan: {scan['file_name']}"
        )

        if st.button(
            "📄 Generate PDF Report",
            use_container_width=True
        ):

            try:

                pdf_path = generate_pdf(
                    scan["file_name"],
                    scan["package_name"],
                    scan["prediction"],
                    scan["benign_probability"],
                    scan["malware_probability"],
                    scan["permissions"],
                    scan["detected_features"],
                    scan["apk_size"],
                    scan["analysis_time"]
                )

                st.success(
                    "PDF report generated successfully."
                )

                with open(pdf_path, "rb") as pdf_file:

                    st.download_button(
                        label="⬇️ Download PDF Report",
                        data=pdf_file.read(),
                        file_name=os.path.basename(pdf_path),
                        mime="application/pdf",
                        use_container_width=True
                    )

            except Exception as e:

                st.error(
                    "❌ Could not generate PDF report."
                )

                st.exception(e)

    else:

        st.info(
            "Analyze an APK first to generate a report."
        )


# ============================================================
# SCAN HISTORY
# ============================================================

elif page == "📜 Scan History":

    st.title("Scan History")

    history = get_scan_history()

    if history.empty:

        st.info(
            "No APK scans have been performed yet."
        )

    else:

        st.metric(
            "Total Scans",
            len(history)
        )

        display_history = history.copy()

        display_history["benign_probability"] = (
            display_history["benign_probability"] * 100
        ).round(2)

        display_history["malware_probability"] = (
            display_history["malware_probability"] * 100
        ).round(2)

        display_history = display_history.rename(
            columns={
                "scan_time": "Scan Time",
                "file_name": "File Name",
                "package_name": "Package",
                "result": "Result",
                "benign_probability": "Benign %",
                "malware_probability": "Malware %",
                "apk_size": "Size MB",
                "analysis_time": "Analysis Time"
            }
        )

        display_history = display_history.drop(
            columns=["id"],
            errors="ignore"
        )

        st.dataframe(
            display_history,
            use_container_width=True,
            hide_index=True
        )

        st.divider()

        if st.button("🗑️ Clear Scan History"):

            conn = sqlite3.connect(DB_PATH)

            conn.execute(
                "DELETE FROM scan_history"
            )

            conn.commit()
            conn.close()

            st.success(
                "Scan history cleared."
            )

            st.rerun()


# ============================================================
# MODEL PERFORMANCE
# ============================================================

elif page == "📊 Model Performance":

    st.title("Model Performance")

    st.write(
        "Random Forest performance on the held-out test dataset."
    )

    st.divider()

    # Confusion matrix values from the held-out test set
    true_benign = 1886
    false_malware = 10
    false_benign = 26
    true_malware = 1086

    total_test = (
        true_benign
        + false_malware
        + false_benign
        + true_malware
    )

    # Calculate evaluation metrics
    accuracy = (
        true_benign + true_malware
    ) / total_test

    precision = (
        true_malware
        / (true_malware + false_malware)
    )

    recall = (
        true_malware
        / (true_malware + false_benign)
    )

    f1_score = (
        2 * precision * recall
        / (precision + recall)
    )

    # Main metrics
    col1, col2, col3, col4 = st.columns(4)

    with col1:
        st.metric(
            "Accuracy",
            f"{accuracy * 100:.2f}%"
        )

    with col2:
        st.metric(
            "Precision",
            f"{precision * 100:.2f}%"
        )

    with col3:
        st.metric(
            "Recall",
            f"{recall * 100:.2f}%"
        )

    with col4:
        st.metric(
            "F1-Score",
            f"{f1_score * 100:.2f}%"
        )

    st.divider()

    st.subheader("Test Dataset")

    col1, col2 = st.columns(2)

    with col1:
        st.metric(
            "Test Samples",
            f"{total_test:,}"
        )

    with col2:
        st.metric(
            "Algorithm",
            "Random Forest"
        )

    st.divider()

    st.subheader("Confusion Matrix")

    confusion_matrix = pd.DataFrame(
        [
            [true_benign, false_malware],
            [false_benign, true_malware]
        ],
        index=[
            "Actual Benign",
            "Actual Malware"
        ],
        columns=[
            "Predicted Benign",
            "Predicted Malware"
        ]
    )

    st.dataframe(
        confusion_matrix,
        use_container_width=True
    )

    st.divider()

    st.subheader("Interpretation")

    st.write(
        f"""
The model correctly classified **{true_benign:,} benign**
applications and **{true_malware:,} malware/suspicious**
applications in the held-out test set.

It incorrectly classified **{false_malware} benign**
applications as malware and **{false_benign} malware**
applications as benign.

**Accuracy:** {accuracy * 100:.2f}%

**Precision:** {precision * 100:.2f}%

**Recall:** {recall * 100:.2f}%

**F1-Score:** {f1_score * 100:.2f}%
"""
    )

    st.warning(
        "These metrics represent performance on the held-out "
        "test set and do not guarantee real-world APK detection "
        "accuracy."
    )
        
      
    


# ============================================================
# FEATURE ANALYSIS
# ============================================================

elif page == "🔎 Feature Analysis":

    st.title("Feature Analysis")

    st.write(
        "Explore the features used by the Random Forest model."
    )

    st.divider()

    feature_names = list(
        df.drop("class", axis=1).columns
    )

    importance_values = model.feature_importances_

    feature_importance = pd.DataFrame(
        {
            "Feature": feature_names,
            "Importance": importance_values
        }
    )

    feature_importance = (
        feature_importance
        .sort_values(
            "Importance",
            ascending=False
        )
        .reset_index(drop=True)
    )

    top_n = st.slider(
        "Features to display",
        min_value=5,
        max_value=50,
        value=15
    )

    top_features = feature_importance.head(top_n)

    st.subheader(
        f"Top {top_n} Features"
    )

    st.dataframe(
        top_features,
        use_container_width=True,
        hide_index=True
    )

    st.subheader("Feature Importance")

    chart_data = (
        top_features
        .set_index("Feature")["Importance"]
    )

    st.bar_chart(chart_data)
    st.divider()

    st.subheader("Feature Interpretation")

    st.write(
         "The features shown above are the indicators that the "
    "Random Forest model considered during classification. "
    "Higher importance means the feature contributed more "
    "to the model's decision during training."
     )

    st.info(
    "Feature importance does not mean that a feature is "
    "malicious by itself. It only indicates its contribution "
    "to the trained Random Forest model."
)

    st.subheader("How to Interpret the Features")

    st.markdown(
    """
- **Permission features** — represent Android permissions requested by an application.
- **API / method features** — represent Android methods or API-related indicators.
- **Component features** — represent Android application components and behaviors.
- **Other static indicators** — represent additional characteristics used by the DREBIN dataset.
"""
)

    st.info(
        "Feature importance indicates how useful a feature was "
        "to the Random Forest during training. It does not by "
        "itself prove that a feature is malicious."
    )


# ============================================================
# ABOUT
# ============================================================

elif page == "ℹ️ About Project":

    st.title("About the Project")

    st.subheader(
        "Android Malware Detection Using Machine Learning"
    )

    st.write(
        "A cybersecurity and data-science project that performs "
        "static Android APK analysis and uses machine learning "
        "to classify applications as Benign or Malware / Suspicious."
    )

    st.divider()

    st.subheader("Objective")

    st.write(
        "The system analyzes Android applications without "
        "installing or executing them. Static characteristics "
        "are extracted from the APK and passed to a trained "
        "Random Forest classifier."
    )

    st.divider()

    st.subheader("Technology Stack")

    technologies = [
        "Python",
        "Streamlit",
        "Scikit-learn",
        "Random Forest",
        "Pandas",
        "NumPy",
        "Androguard",
        "SQLite",
        "ReportLab"
    ]

    cols = st.columns(3)

    for index, technology in enumerate(technologies):

        with cols[index % 3]:

            with st.container(border=True):

                st.write(
                    f"**{technology}**"
                )

    st.divider()

    st.subheader("Machine Learning Dataset")

    st.write(
        "The supervised model is trained using the DREBIN "
        "Android malware dataset containing 15,036 samples "
        "and 215 static features."
    )

    st.divider()

    st.subheader("Analysis Pipeline")

    st.markdown(
        """
**01 — Upload**  
Select an Android APK.

**02 — Extract**  
Extract package information, permissions and static indicators.

**03 — Feature Vector**  
Convert extracted indicators into the 215-feature representation expected by the model.

**04 — Predict**  
Random Forest generates the classification and probability values.

**05 — Report**  
Store the scan and optionally generate a PDF report.
"""
    )

    st.divider()

    st.subheader("Limitations")

    st.markdown(
        """
- This is a static-analysis system.
- The APK is not installed or executed.
- Large APKs use lightweight analysis to reduce processing time.
- Obfuscation, packing and encryption can affect feature extraction.
- Split APK/APKS/XAPK packages require separate handling.
- The current extractor is a simplified implementation of the DREBIN feature representation.
- A machine-learning prediction should be treated as an analysis aid, not definitive proof of safety or maliciousness.
"""
    )

    st.divider()

    st.caption(
        "Android Malware Detection • Machine Learning • Static APK Analysis"
    )
