# Part 4 — Python Security Automation and AI/ML-Driven Threat Detection

## 1. Project Overview

This project implements Python-based security automation tools designed to reduce manual SOC analyst workload.

The project contains three main automation areas:

1. A multithreaded TCP port scanner with banner grabbing.
2. A firewall/log parser that extracts public IP addresses and enriches them using threat intelligence APIs.
3. A machine-learning threat detector using Random Forest and Isolation Forest.

VirusTotal API v3 integration is also included for additional IP reputation enrichment.

All scripts are written in Python.

---

## 2. Repository Structure

```text
part4-python-security-automation/
│
├── port_scanner.py
├── log_enricher.py
├── virustotal_check.py
├── ml_threat_detector.py
├── download_dataset.py
├── sample_logs.txt
├── log_enrichment_output.json
├── ml_results.txt
│
├── mock_data/
│   └── virustotal_sample.json
│
├── .env.example
├── .gitignore
├── requirements.txt
└── README.md
```

The phishing website dataset can be downloaded using `download_dataset.py`, so the dataset does not need to be committed to the repository.

---

# 3. Task 1 — Multithreaded Port Scanner

## Description

`port_scanner.py` is a Python TCP port scanner that uses the built-in `socket` library and Python `threading` module.

The scanner:

- Accepts a target IP address.
- Accepts a starting and ending port.
- Uses TCP connections to identify open ports.
- Uses multiple threads for concurrent scanning.
- Uses a thread lock when updating the shared results list.
- Attempts banner grabbing on open ports.
- Sends a generic `\r\n` probe.
- Receives up to 1024 bytes.
- Uses a configurable timeout.
- Handles connection refused, timeout, and operating-system errors gracefully.

No Nmap or external scanner binary is used.

## Usage

Display help:

```bash
python3 port_scanner.py --help
```

Scan ports 1–1024:

```bash
python3 port_scanner.py 127.0.0.1 1 1024
```

Use a two-second timeout:

```bash
python3 port_scanner.py 127.0.0.1 1 1024 --timeout 2
```

## Sample Output

```text
Port | State | Banner
----------------------------------------------------------------------
53   | Open  | No banner
953  | Open  | No banner
```

## Design Decisions

The `socket` module is used because the assignment requires the scanner to operate without external scanner binaries.

Python's `threading` module allows multiple ports to be tested concurrently, reducing the total scanning time.

A thread lock protects the shared results list so that multiple worker threads cannot modify it at the same time.

A default timeout of one second prevents a filtered or unresponsive port from delaying the entire scan.

Banner bytes are decoded using UTF-8 with error replacement so unexpected bytes do not cause the program to crash.

Connection refused, timeout, and OS errors are handled with `try-except` blocks.

### Important Inline Comments

The source code contains comments explaining:

- Why the threading lock is required.
- Why a socket timeout is used.
- Why banner decoding uses error handling.

---

# 4. Task 2 — Log Parser and Threat Intelligence Enrichment

## Description

`log_enricher.py` reads a plain-text security log and extracts IPv4 addresses using Python's `re` module.

The script:

- Reads the log file from a command-line argument.
- Uses a regular expression to identify dotted-decimal IPv4 addresses.
- Excludes private IP ranges.
- Deduplicates public IP addresses using a Python `set`.
- Queries the `ip-api.com` REST API.
- Extracts country and ISP information.
- Extracts hosting, proxy, and mobile indicators.
- Queries VirusTotal for additional enrichment.
- Produces structured JSON output.
- Handles API and JSON errors without crashing.

Private ranges excluded include:

```text
10.0.0.0/8
172.16.0.0/12
192.168.0.0/16
```

## Usage

```bash
python3 log_enricher.py sample_logs.txt
```

Save the result:

```bash
python3 log_enricher.py sample_logs.txt > log_enrichment_output.json
```

## Sample Output

```json
{
    "1.1.1.1": {
        "ip_api": {
            "country": "Australia",
            "isp": "Cloudflare, Inc",
            "hosting": true,
            "proxy": false,
            "mobile": false
        },
        "virustotal": {
            "error": "Invalid VirusTotal API key"
        }
    },
    "8.8.8.8": {
        "ip_api": {
            "country": "United States",
            "isp": "Google LLC",
            "hosting": true,
            "proxy": false,
            "mobile": false
        },
        "virustotal": {
            "error": "Invalid VirusTotal API key"
        }
    }
}
```

The VirusTotal error is handled gracefully and does not stop processing of the remaining IP addresses.

---

# 5. Task 3 — Machine Learning Threat Detector

## Dataset

The phishing website dataset was obtained through the UCI Machine Learning Repository using the `ucimlrepo` Python package.

The dataset contains 11,055 rows and 31 columns before preprocessing.

Dataset download can be reproduced with:

```bash
python3 download_dataset.py
```

## First Five Rows

```text
   having_ip_address  url_length  shortining_service  ...  links_pointing_to_page  statistical_report  label
0                 -1           1                   1  ...                       1                  -1     -1
1                  1           1                   1  ...                       1                   1     -1
2                  1           0                   1  ...                       0                  -1     -1
3                  1           0                   1  ...                       1                   1     -1
4                  1           0                  -1  ...                       1                   1      1
```

## Class Distribution

```text
label
 1    6157
-1    4898
```

The dataset therefore contains two classes and satisfies the requirement for a binary labelled security dataset with more than 5,000 samples.

---

## Data Preprocessing

The following preprocessing steps were performed:

1. Loaded the dataset using Pandas.
2. Checked for missing values.
3. Removed null rows.
4. Checked for duplicate rows.
5. Removed duplicate rows.
6. Checked feature data types.
7. Prepared feature and label data.
8. Split the dataset into training and testing sets using an 80/20 split.
9. Used `random_state=42` for reproducibility.

Results:

```text
Dataset shape before preprocessing: (11055, 31)

Null rows removed: 0
Duplicate rows removed: 5206
Dataset shape after preprocessing: (5849, 31)

Training samples: 4679
Testing samples: 1170
```

---

# 6. Random Forest Classifier

A Random Forest Classifier from Scikit-learn was trained using the training data.

The model used the default Random Forest hyperparameters as required.

## Results

```text
Accuracy : 0.9419
Precision: 0.9467
Recall   : 0.9404
F1 Score : 0.9435
```

## Full Classification Report

```text
              precision    recall  f1-score   support

          -1       0.95      0.94      0.94       604
           1       0.94      0.94      0.94       566

    accuracy                           0.94      1170
   macro avg       0.94      0.94      0.94      1170
weighted avg       0.94      0.94      0.94      1170
```

---

# 7. Isolation Forest

Isolation Forest was used as an unsupervised anomaly detection model.

The minority class was treated as the anomaly class.

## Result

```text
Anomaly Detection Accuracy: 0.4410
```

The lower accuracy demonstrates that unsupervised anomaly detection can perform poorly when the malicious class does not naturally correspond to the most isolated observations in feature space.

---

# 8. Model Comparison

| Model | Accuracy | Precision | Recall | F1 Score | Notes |
|---|---:|---:|---:|---:|---|
| Random Forest | 0.9419 | 0.9467 | 0.9404 | 0.9435 | Supervised classification |
| Isolation Forest | 0.4410 | N/A | N/A | N/A | Unsupervised anomaly detection |

---

# 9. Precision, Recall and F1 Discussion

Accuracy alone can be misleading for security datasets because the classes may not be perfectly balanced. Precision measures how many observations classified as malicious are actually malicious, so high precision helps reduce false positives and unnecessary analyst investigations. Recall measures how many actual malicious observations are detected, making it important because missed attacks can have serious security consequences. The F1 score is the harmonic mean of precision and recall and provides a balanced measure when both false positives and false negatives matter. A high F1 score means that the model maintains a useful balance between detecting threats and avoiding excessive false alarms.

Random Forest is a supervised learning model and depends on representative labelled training data. In a real SOC, new attack techniques may not appear in the training dataset, reducing its ability to detect previously unseen threats. Isolation Forest does not require labelled attack data, which is useful when labels are unavailable. However, it assumes anomalous observations are sufficiently different from normal observations. Real attacks can sometimes closely resemble legitimate activity, producing false negatives, while unusual legitimate behaviour can produce false positives.

---

# 10. Task 4 — VirusTotal REST API Integration

## Description

`virustotal_check.py` integrates the VirusTotal public API v3 for IP reputation analysis.

The VirusTotal API endpoint used is:

```text
https://www.virustotal.com/api/v3/ip_addresses/<ip>
```

The script extracts:

- Total malicious vendor detections.
- Harmless vendor detections.
- Last analysis date.

## API Key Security

The VirusTotal API key is loaded from the environment variable:

```text
VT_API_KEY
```

The API key is never hardcoded in the source code.

`.env.example` contains:

```text
VT_API_KEY=your_virustotal_api_key_here
```

The actual `.env` file is excluded using `.gitignore`.

## Live API Usage

```bash
python3 virustotal_check.py 8.8.8.8 1.1.1.1
```

If the API key is invalid or the service returns an error, the program displays a user-friendly message.

Example:

```text
VirusTotal IP Enrichment
============================================================

8.8.8.8: Invalid VirusTotal API key.
1.1.1.1: Invalid VirusTotal API key.
```

---

# 11. Offline VirusTotal Mock Mode

External API access may be unavailable because of account restrictions, quota limits, network restrictions, or invalid credentials.

Therefore, an offline mock mode is implemented.

Run:

```bash
python3 virustotal_check.py --mock 8.8.8.8 1.1.1.1
```

## Sample Output

```text
VirusTotal IP Enrichment
============================================================

IP Address: 8.8.8.8
Malicious detections: 0
Harmless detections: 90
Last analysis date: 2025-08-16 00:00:00 UTC

IP Address: 1.1.1.1
Malicious detections: 0
Harmless detections: 90
Last analysis date: 2025-08-16 00:00:00 UTC
```

The mock response is stored in the `mock_data/` directory.

This provides an offline fallback while exercising the same response parsing and reporting logic.

---

# 12. Input → Process → Output Automation Mindset

The Input → Process → Output mindset treats security automation as a repeatable pipeline. The port scanner receives a target IP and port range as input, processes TCP connections and banner information, and outputs discovered open ports. The log enricher receives security logs as input, extracts and enriches public IP addresses, and outputs structured JSON threat intelligence. The ML detector receives labelled security data as input, processes the data and trains detection models, and outputs classifications and evaluation metrics. These individual pipelines can also be connected into a larger SOC or SOAR workflow.

---

# 13. SOAR Workflow Integration

The three security tools can be integrated into a SOAR platform as a sequence of collection, enrichment, detection, and response actions. The port scanner acts primarily as a data-collection component by identifying reachable services and open ports on approved assets. The log enricher performs enrichment by extracting public IP addresses from firewall or authentication logs and querying external threat-intelligence services. The ML threat detector performs the detection stage by classifying observations as benign or malicious and identifying anomalous behaviour.

A SOAR platform can combine these outputs into an overall incident risk score. For example, a Random Forest malicious classification with confidence of 90% or greater, combined with supporting threat-intelligence indicators such as malicious VirusTotal detections, could trigger an automated response such as temporarily blocking the IP address at the firewall. Events with confidence between 60% and 90% should normally be escalated to a human analyst for investigation. Low-confidence events can be logged or monitored without immediate action.

Thresholds should be tuned using historical SOC data. An aggressive threshold may increase false positives and cause legitimate users or services to be blocked. A threshold that is too conservative may increase false negatives and allow genuine attacks to remain undetected. Human approval should therefore be retained for medium-confidence events, while high-confidence events with multiple independent supporting indicators can be automatically contained.

---

# 14. Testing and Validation

## Port Scanner

```bash
python3 -m py_compile port_scanner.py
python3 port_scanner.py --help
python3 port_scanner.py 127.0.0.1 1 1024
```

## Log Enricher

```bash
python3 -m py_compile log_enricher.py
python3 log_enricher.py sample_logs.txt
```

## Machine Learning Detector

```bash
python3 -m py_compile ml_threat_detector.py
python3 ml_threat_detector.py | tee ml_results.txt
```

## VirusTotal

```bash
python3 -m py_compile virustotal_check.py
python3 virustotal_check.py --mock 8.8.8.8 1.1.1.1
```

---

# 15. Security Considerations

- API keys are stored in environment variables.
- `.env` is excluded from Git.
- Real API credentials are never committed.
- The port scanner should only be used against systems for which scanning authorization exists.
- External APIs may have rate limits.
- Mock data is available for offline testing.
- The project is intended for authorized security testing and educational purposes.

---

# 16. Dependencies

The project uses the following Python libraries and modules:

- Python `socket`
- Python `threading`
- Python `re`
- Python `json`
- Python `requests`
- Pandas
- Scikit-learn
- `ucimlrepo`
- `python-dotenv`

Install dependencies with:

```bash
pip install -r requirements.txt
```

---

# 17. Dataset Source

The phishing website dataset was obtained from the UCI Machine Learning Repository.

The `download_dataset.py` script can be used to reproduce the dataset locally.

No proprietary dataset is required.

---

# 18. Conclusion

This project demonstrates practical Python security automation covering network reconnaissance, log analysis, threat-intelligence enrichment, machine-learning-based detection, VirusTotal integration, offline API testing, and SOAR workflow concepts.

The combination of automated collection, enrichment, detection, and response can reduce repetitive SOC analyst work while allowing human analysts to focus on higher-risk incidents.
