# Behavior Drift-Based Explainable Trust Assessment for Adaptive Cyber Threat Intelligence

## Small Description

TrustShield is a Chrome/Chromium browser extension that analyses website security indicators, privacy information and behavioural changes over time to generate explainable trust assessments and identify unusual website behaviour.

## About

**Behavior Drift-Based Explainable Trust Assessment for Adaptive Cyber Threat Intelligence** is a browser security project designed to assess website trustworthiness through historical behavioural analysis and multiple security-related indicators.

Unlike approaches that evaluate websites only during a single visit, TrustShield maintains historical behavioural baselines and compares new observations against previous website behaviour to identify unusual changes.

The system analyses seven behavioural features, calculates a statistical drift score and combines security, behaviour, privacy and intelligence scores to generate an explainable trust score. It also provides a dashboard, User Mode, Developer Mode, a What Changed? view and printable security reports.

An optional Python backend uses a Scikit-learn Isolation Forest model for additional anomaly analysis.

## Features

- Website trust assessment using multiple security indicators.
- Historical behavioural baseline creation.
- Statistical behaviour drift detection.
- Analysis of seven behavioural features.
- Explainable trust score from 0 to 100.
- Website risk classification.
- User Mode and Developer Mode.
- What Changed? behavioural comparison view.
- Dashboard for assessment results.
- Printable HTML security reports.
- Optional FastAPI and Isolation Forest backend.

## Technologies Used

| Component | Technology |
|---|---|
| Browser Extension | JavaScript |
| Extension Platform | Chrome Manifest V3 |
| Frontend | HTML, CSS |
| Browser Storage | Chrome Storage API |
| Backend | Python, FastAPI |
| Machine Learning | Scikit-learn Isolation Forest |
| Numerical Processing | NumPy |
| Database | SQLite |
| Testing | Node.js |
| Version Control | Git and GitHub |

## Requirements

- Windows 10/11 or Linux.
- Google Chrome or a compatible Chromium-based browser.
- JavaScript and Python.
- Visual Studio Code.
- Git and GitHub.
- Node.js for running tests.
- Python dependencies for the optional backend.

## System Architecture

TrustShield follows a behaviour-based trust assessment workflow:

1. The user visits a website.
2. The extension collects website-related security and behavioural indicators.
3. The Behaviour Baseline Module maintains historical visit information.
4. The Drift Detection Module compares current observations with the historical baseline.
5. The Trust Scoring Engine combines security, behaviour, privacy and intelligence scores.
6. The dashboard displays the trust score, risk classification and explanations.
7. The Report Generator creates a printable security report.
8. The optional Python backend performs additional anomaly analysis using an Isolation Forest model.

**Architecture Diagram:** Insert the actual project architecture diagram here.

## Behaviour Drift Detection

TrustShield maintains up to 30 historical visit snapshots for each website. A minimum of three historical samples is required to establish a behavioural baseline.

The system analyses seven behavioural features:

- Request count
- External domain count
- Script count
- Third-party script count
- Redirect count
- Tracker count
- Unique resource count

The current behaviour is compared with the historical baseline using statistical deviation.

**Drift Score:**

`Drift Score = 100 × tanh(Average Absolute Z-Score / 2.2)`

| Drift Score | Classification |
|---|---|
| 0–20 | Normal |
| 21–40 | Low Drift |
| 41–60 | Moderate Drift |
| 61–80 | High Drift |
| 81–100 | Severe Drift |

## Explainable Trust Scoring

The overall trust score is calculated using four components:

- **S:** Security Score
- **B:** Behaviour Score
- **P:** Privacy Score
- **I:** Intelligence Score

**Trust Score Formula:**

`Trust Score = 0.35S + 0.30B + 0.20P + 0.15I`

| Trust Score | Risk Level |
|---|---|
| 90–100 | Very Low Risk |
| 75–89 | Low Risk |
| 50–74 | Moderate Risk |
| 25–49 | High Risk |
| 0–24 | Critical Risk |

The dashboard provides explanations to help users understand the factors contributing to the assessment.

## Project Structure

```text
behavior-drift-trust-assessment/
│
├── extension/
│   ├── manifest.json
│   └── src/
│       ├── behavior/
│       │   ├── baseline.js
│       │   └── driftDetector.js
│       ├── scoring/
│       │   └── scoringEngine.js
│       ├── storage/
│       │   └── storageManager.js
│       └── reports/
│           └── reportGenerator.js
│
├── backend/
│   └── app/
│       └── ml/
│           └── drift_model.py
│
├── tests/
│   └── scoring.test.mjs
│
└── README.md
```

## Installation and Execution

### 1. Install the Browser Extension

1. Clone or download this repository.
2. Open Google Chrome.
3. Navigate to `chrome://extensions/`.
4. Enable **Developer mode**.
5. Click **Load unpacked**.
6. Select the `extension` folder.
7. The TrustShield extension will be available in the browser.

### 2. Run the Optional Python Backend

Create a virtual environment:

```bash
python -m venv venv
```

Activate it on Windows:

```bash
venv\Scripts\activate
```

Activate it on Linux/macOS:

```bash
source venv/bin/activate
```

Install the required packages:

```bash
pip install fastapi uvicorn scikit-learn numpy
```

Start the backend from the backend directory:

```bash
uvicorn app.main:app --reload
```

The Python backend is optional. The extension can perform local statistical behaviour-drift analysis without it.

## Testing

Run the scoring test suite from the project root:

```bash
node tests/scoring.test.mjs
```

The current test run completed with **14 assertions passed and 0 failed**.

## Output

### Output 1 – Browser Extension Interface

The extension provides access to website trust assessment features.

<img width="680" height="666" alt="image" src="https://github.com/user-attachments/assets/fe93d1b0-b95a-4263-8c96-aeed253d611f" />

### Output 2 – Webpage Behaviour Monitoring

The extension monitors selected webpage activities and records detected behavioural indicators.
<img width="1208" height="579" alt="image" src="https://github.com/user-attachments/assets/660dcf30-a254-403d-b35b-f9894f895f3b" />


### Output 3 – Trust Assessment

The system evaluates collected behavioural evidence and updates the webpage trust assessment according to its implemented rules.

<img width="1170" height="507" alt="image" src="https://github.com/user-attachments/assets/2e3a98db-e9a1-4240-9083-e7746fec10a7" />

### Output 4 – Explainable Results
<img width="942" height="617" alt="image" src="https://github.com/user-attachments/assets/1bebee58-4677-4b97-999b-f131e4dcccc2" />


## Results and Impact

TrustShield demonstrates a behaviour drift-based approach to website trust assessment. By maintaining historical behavioural baselines and analysing deviations alongside security, privacy and intelligence indicators, it generates explainable trust scores and risk classifications.

The project aims to improve browser security awareness by helping users understand unusual website behaviour and potential security risks.

## Future Enhancements

- Improve behavioural feature extraction and baseline management.
- Expand threat-intelligence integration.
- Enhance machine-learning-based anomaly detection.
- Improve dashboard visualisation and reporting.
- Conduct broader testing across different websites.
- Evaluate detection performance using labelled datasets.


## Articles Published / References

1. A. L. Buczak and E. Guven, “A survey of data mining and machine learning methods for cyber security intrusion detection,” *IEEE Communications Surveys & Tutorials*, vol. 18, no. 2, pp. 1153–1176, 2016. [DOI](https://doi.org/10.1109/COMST.2015.2494502).

2. G. Rjoub et al., “A survey on explainable artificial intelligence for cybersecurity,” *IEEE Transactions on Network and Service Management*, vol. 20, no. 4, pp. 5115–5140, 2023. [DOI](https://doi.org/10.1109/TNSM.2023.3282740).

3. M. A. Shyaa et al., “Evolving cybersecurity frontiers: A comprehensive survey on concept drift and feature dynamics aware machine and deep learning in intrusion detection systems,” *Engineering Applications of Artificial Intelligence*, vol. 137, Art. no. 109143, 2024. [DOI](https://doi.org/10.1016/j.engappai.2024.109143).
