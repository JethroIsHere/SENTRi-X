# SENTRi-X: Cross-Domain Hybrid Intrusion Detection System

SENTRi-X is an adaptive, Explainable AI (XAI)-powered Intrusion Detection System (IDS) for IoT and enterprise networks. It combines a **Hybrid Ensemble Engine**—fusing the tabular precision of **Random Forests (RF)** with the spatial pattern extraction of **1D Convolutional Neural Networks (1D CNN)**—with a real-time **Raspberry Pi Edge Sensor** and an interactive **React + FastAPI Monitoring Dashboard**.

![SENTRi-X Dashboard Overview](screenshots/01_dashboard.png)

---

## 🚀 Latest Updates & Key Capabilities

* **Omni Global & Domain-Specialist Defense Modes:** Hot-switch live between the unified **Omni Global** model (trained across ToN-IoT, BoT-IoT, and CIC-IDS2017) and domain-specific specialists (`ton_iot`, `bot_iot`, `cic_ids2017`) across **Hybrid (RF + CNN)**, **RF-only**, and **1D CNN-only** execution modes.
* **Transparent XAI with Surrogate Provenance Disclosure:**
  * In the thesis evaluation, TreeSHAP and LIME explained the Random Forest component. RIPPER was experimental. These explanations do not cover the CNN or the full hybrid decision.
  * Includes an explicit **Amber Provenance Disclosure** in `1D CNN-only` mode so operators know feature attributions are computed by the companion RF explainer rather than misattributed to the CNN.
* **Real-Time Inference Latency & Hardware Telemetry:**
  * Displays the last inference time and a rolling average. Dashboard readings are snapshots, not measurements of end-to-end detection latency.
  * Displays host and Raspberry Pi telemetry. These are separate measurements and should not be interpreted as model-specific resource use.
* **Raspberry Pi edge sensor:**
  * The sensor prepares flow features for the backend. Differences between live and dataset features are discussed in the thesis.
* **Rich Threat Log Export (CSV, JSON, & PDF):**
  * Export filtered threat logs and malicious flow records complete with XAI narratives, TreeSHAP/LIME attributions, and model metadata in **CSV**, **JSON**, or formatted **PDF** reports.
* **Laboratory evaluation:** The demonstration record and the earlier observation matrix have different scoring criteria. See the results below.

---

## 🖼️ Dashboard & Explainable AI Previews

| Threat Logs & Filtering | Local TreeSHAP & LIME Explanation Modal |
| :---: | :---: |
| ![Threat Logs](screenshots/03_threat_logs.png) | ![Alert Explanation Modal](screenshots/04_alert_explanation_modal.png) |

| AI Engine Status & Hold-Out Benchmarks | Live Network Topology Graph |
| :---: | :---: |
| ![AI Engine Status](screenshots/06_ai_engine_status.png) | ![Network Graph](screenshots/02_network_graph.png) |

---

## Thesis evaluation and supplementary materials

[Rev4 appendix index](https://github.com/JethroIsHere/SENTRi-X/tree/5df89e795c21ea9965067eddb9600f31895b8be0) · [Gantt chart](https://github.com/JethroIsHere/SENTRi-X/blob/5df89e795c21ea9965067eddb9600f31895b8be0/project-schedule.md) · [Archived figure PDFs and ZIP](https://github.com/JethroIsHere/SENTRi-X/releases/tag/thesis-rev4) · [Tested implementation](https://github.com/JethroIsHere/SENTRi-X/tree/55f4def5c1a715b47f550d5a256dc0058774280e)

### Offline results (Chapter 4, Table 13)

Each cell reports **accuracy / macro F1**. The dataset links open the saved evaluation files. Macro F1 gives equal weight to the Normal and Attack classes; it is the mean of their F1 scores, not the F1 score for Attack alone.

| Holdout | Flows | Random Forest | 1D CNN | Equal-weight hybrid |
| :--- | ---: | ---: | ---: | ---: |
| [ToN-IoT](models/candidates/ton_iot_v2/evaluation_metrics.json) | 9,962 | 97.7615% / 0.8687 | 95.5431% / 0.7871 | 97.6611% / 0.8654 |
| [BoT-IoT](models/candidates/bot_iot_v2/evaluation_metrics.json) | 40,000 | 99.6150% / 0.9142 | 99.1350% / 0.8414 | 99.5475% / 0.9027 |
| [CIC-IDS2017](models/candidates/cic_ids2017_v2/evaluation_metrics.json) | 38,795 | 98.8916% / 0.9816 | 91.8598% / 0.8433 | 98.8323% / 0.9804 |
| [Omni](models/candidates/omni_v2/evaluation_metrics.json) | 17,842 | 99.4227% / 0.9929 | 92.7026% / 0.9160 | 97.1640% / 0.9661 |

Random Forest led on both measures in all four holdouts. BoT-IoT and CIC-IDS2017 used separately adapted models. The pooled Omni holdout includes domains seen in training. [Appendix G](https://github.com/JethroIsHere/SENTRi-X/blob/5df89e795c21ea9965067eddb9600f31895b8be0/G-model-results.md) separates these results from the earlier zero-shot experiment.

### Hardware observations and demonstration

The original [43 laboratory observations](https://github.com/JethroIsHere/SENTRi-X/blob/5df89e795c21ea9965067eddb9600f31895b8be0/D-lab-observations.md) remain unscored. In a separate demonstration on 21 October 2026, alerts appeared in all four attack windows and in **both** passive windows. Those six observations do not establish field accuracy, a false-positive rate, or a latency benchmark.

### Prototype evaluation

[Appendix C](https://github.com/JethroIsHere/SENTRi-X/blob/5df89e795c21ea9965067eddb9600f31895b8be0/C-evaluation.md) reports the responses of six expert reviewers and nine students separately. Their ratings describe the demonstrated prototype and dashboard experience, not model accuracy.

---

## 💻 Local dashboard quick start

Follow the environment setup below first. From the repository root, start the FastAPI service in a Linux or WSL terminal:

```bash
bash backend/start_backend.sh
```

In another terminal, start the React dashboard:

```bash
cd frontend
npm run dev
```

Open the local address printed by Vite. For hardware configuration, use the project's separate lab documentation. The offline tables above can be checked directly from the linked evaluation files without connecting a sensor.

---

## 📂 Repository Structure

```text
SENTRi-X/
├── backend/                  # FastAPI inference engine, TreeSHAP/LIME XAI, PDF/CSV/JSON export
├── frontend/                 # React + Vite real-time threat monitoring dashboard
├── edge/                     # Raspberry Pi sensing component
├── sentrix_ml/               # Canonical 28-feature training, scaling & evaluation pipeline
├── models/                   # Trained RF (.joblib), 1D CNN (.keras/.h5) & StandardScaler artifacts
├── screenshots/              # Dashboard UI screenshots
└── HOW_TO_RUN_DEMO.md        # Separate lab documentation
```

---

## 🛠️ Installation & Environment Setup

1. **Clone the repository:**
   ```bash
   git clone https://github.com/JethroIsHere/SENTRi-X.git
   cd SENTRi-X
   ```

2. **Backend Python Environment (WSL2 / Linux or Windows):**
   ```bash
   python3 -m venv wsl_venv
   source wsl_venv/bin/activate
   pip install -r requirements.txt
   ```

3. **Frontend Dependencies:**
   ```powershell
   cd frontend
   npm install
   npm run dev
   ```
