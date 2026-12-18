# 🛡️ Intelligent Network Anomaly Detection System

> Final year project — **Computer Systems & Networks Engineering**, Faculty of Sciences of Gabès (Tunisia)

An end-to-end, fully open-source platform that **collects logs from multi-vendor network devices**, **detects anomalies in real time with Machine Learning**, and presents the results through **Grafana dashboards**, **email alerts** and **SONA**, a local AI assistant.

> ℹ️ The logs in this repository come from the **EVE-NG simulation lab**, not from a production network. Credentials have been replaced with placeholders.

---

## 🧭 Architecture

```mermaid
flowchart LR
    A["🌐 EVE-NG lab<br/>Cisco · Juniper · Huawei · Aruba"] -->|Syslog UDP 514| B["📥 rsyslog<br/>Ubuntu Server"]
    B -->|Samba share| C["🐍 Python parsers<br/>vendor auto-detection"]
    C --> D[("🐘 PostgreSQL<br/>raw_logs · logs")]
    D --> E["🌲 Isolation Forest<br/>+ business rules"]
    E -->|is_anomaly · anomaly_score| D
    D --> F["📊 Grafana<br/>dashboards"]
    D --> G["📧 Email alerts<br/>& weekly PDF report"]
    D --> H["🤖 SONA assistant<br/>Mistral · Ollama · Flask"]
    H -.embedded in.-> F
```

## ✨ Key features

- **Multi-vendor network simulation** — routers and L2/L3 switches, VLANs and OSPF, built in **EVE-NG**
- **Centralized log collection** — devices send Syslog to **rsyslog** on Ubuntu Server, one file per device
- **Multi-vendor parsing** — a Python pipeline auto-detects the vendor (Cisco, Juniper, Huawei, Aruba) and extracts structured fields with regular expressions
- **Hybrid anomaly detection** — an **Isolation Forest** model (scikit-learn) scores every log, completed by **business rules** that always flag critical events (e.g. `OSPF_NEIGHBOR_DOWN`, `INTERFACE_DOWN`)
- **Real-time inference** — new logs are analysed every 30 seconds and the results are written back to PostgreSQL
- **Visualization & alerting** — Grafana dashboards, email alerts for anomalies outside working hours, and an automatic weekly PDF report
- **SONA AI assistant** — a local chatbot (Mistral 7B via Ollama, served with Flask) that answers questions about the network state in natural language

## 🛠️ Tech stack

| Layer | Technologies |
|---|---|
| Network simulation | EVE-NG, Cisco IOL, Juniper, Huawei, Aruba |
| Log collection | rsyslog, Ubuntu Server, Samba |
| Processing | Python, regex, pandas |
| Storage | PostgreSQL |
| Machine Learning | scikit-learn (Isolation Forest, MinMaxScaler, LabelEncoder), joblib |
| Visualization | Grafana |
| AI assistant | Ollama, Mistral 7B, Flask |
| Alerting | SMTP email alerts, weekly PDF reports |

## 📁 Repository structure

```
network-anomaly-detection/
├── scripts/
│   ├── parsers/                     # Multi-vendor log parsers (Cisco, Juniper, Huawei, Aruba)
│   ├── log_monitor_realtime.py      # Watches the log share and ingests new lines
│   ├── log_processor_multivendor.py # Parses raw logs into structured records
│   ├── db_handler_multivendor.py    # PostgreSQL access layer
│   └── config_reader.py             # Reads config/db_config.ini
├── pipeline_isolation_forest.py     # Feature engineering + Isolation Forest training
├── evaluation_isolation_forest.py   # Evaluation curves (ROC, Precision-Recall, thresholds)
├── predict_from_postgres.py         # Real-time scoring of new logs (every 30 s)
├── alert_email.py                   # Email alerts for anomalies outside working hours
├── weekly_report.py                 # Weekly PDF report sent by email
├── chatbot/                         # SONA AI assistant (Flask + Ollama + Mistral)
├── database/                        # Database, tables, indexes and Grafana read-only role
├── tests/test_logs/                 # Sample log lines for each vendor
├── model_isolation_forest.pkl       # Trained model
├── scaler.pkl, le_*.pkl             # MinMaxScaler and label encoders
├── syslog_normal_50k.log            # 50k normal logs (training)
├── syslog_mixed_50k.log             # 50k mixed logs (evaluation)
├── parsed_*.csv, predictions_*.csv  # Parsed datasets and model predictions
└── config/db_config.example.ini     # Configuration template (no real credentials)
```

## 🚀 Getting started

```bash
git clone https://github.com/zainab463/network-anomaly-detection.git
cd network-anomaly-detection
python -m venv venv
venv\Scripts\activate          # Linux/macOS: source venv/bin/activate
pip install -r requirements.txt

# Configuration: copy the template, then fill in your own values
copy config\db_config.example.ini config\db_config.ini

# Database
psql -U postgres -f database/setup.sql
psql -U postgres -d network_monitoring -f database/setup_tables.sql
```

Then:
- **Train the model**: `python pipeline_isolation_forest.py`
- **Evaluate it**: `python evaluation_isolation_forest.py`
- **Run real-time detection**: `python predict_from_postgres.py`
- **Start SONA** (requires Ollama with the `mistral` model): `pip install -r chatbot/requirements.txt`, then `python chatbot/app.py`
- **Weekly report**: set the `SMTP_USER`, `SMTP_PASSWORD` and `SMTP_TO` environment variables, then `python weekly_report.py`

## 🔭 Future work

- Deep learning models (LSTM Autoencoder, CNN + LSTM) for sequence-based detection
- Explainability of detected anomalies with **SHAP**
- Integration into a **Zero Trust** architecture
- Extension to larger, multi-site networks

## 👩‍💻 Author

**Zainab Miladi** — [@zainab463](https://github.com/zainab463)
