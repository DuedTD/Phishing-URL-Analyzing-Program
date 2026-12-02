# Phishing URL Analyzer Program

A program built to Analyze URLs, Detect Suspicious URLs and Evaluate Risk Level

## Installation
Ensure you have **Python 3.7 or higher** installed on your system.
```bash
pip install matplotlib numpy PyQt5
```

### Built-in Standard Libraries
The following modules are also utilized by the program and come pre-installed with Python's standard library (no manual installation required):
- `typing`
- `collections`
- `dataclasses`
- `sys`
- `os`
- `urllib`
- `csv`
- `ipaddress`
- `json`
- `pathlib`

### Requirements
```bash
matplotlib
numpy
PyQt5
typing
collections
dataclasses
sys
os
urllib
json
csv
ipaddress
pathlib
```

---

## Usage

1. **Launch the Application:**

2. **Provide Input:**
   Choose one of the two supported input methods:
   - **URL Mode:** Type or paste a single target URL directly into the input box.
   - **File Mode:** Upload a file containing multiple URLs. The input file **must** be a `.csv` file or a file that has the `.csv` data format.

3. **Run Analyzer:**
   Click the **Run Analyzer** button to begin scanning and evaluating the URL(s).

---

## Post-Analysis Actions

Once the analysis is complete, the interface dynamically displays action buttons based on the type of input you provided:

### If Input is a Single URL:
- **Save Result:** Exports the analysis record for that single URL.

### If Input is a CSV File:
- **Save Result:** Exports the entire results table into a saved file.
- **Save Chosen Result:** Click and drag (or `Ctrl`/`Shift` + Click) to select specific cells in the results table, then click **Save Chosen Result** to export only your highlighted selection.
- **Show Visualizer:** Launches a separate visualization window displaying distribution figures and analytical charts for the processed dataset.

---

## Output Data Format

When exporting records using **Save Result**, **Save All**, or **Save Chosen**, the output data is structured with the following columns:

```text
Index | URL | Risk Score (Percentage) | Risk Level | Features | Phish ID
```

### Example (Save file: data.txt):

--------| PHISHING ANALYZING REPORT |--------

Index | URL | Risk Score (Percentage) | Risk Level | Features | Phish ID

0 | https://sav-ma-contestation.com/ | 15/100(15.0%) | MINIMAL | [sus_chars(+15)] | 9563473

1 | https://sav-ma-contestation.com/captcha | 15/100(15.0%) | MINIMAL | [sus_chars(+15)] | 9563472

2 | https://allegrolokalnie.id-237932sbns3.sbs | 30/100(30.0%) | LOW | [hostname_length(+10) - non_pop_domain(+20)] | 9563468

3 | https://allegrolokalnie.oferta-2814.sbs | 30/100(30.0%) | LOW | [hostname_length(+10) - non_pop_domain(+20)] | 9563467

4 | https://allegrolokalnie.smart-95582.cfd | 30/100(30.0%) | LOW | [hostname_length(+10) - non_pop_domain(+20)] | 9563466
