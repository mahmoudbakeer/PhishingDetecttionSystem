# Phishing URL Detection System

**Engineers: Mahmoud Bakir & Jaffar Jned**

A machine learning-based web application designed to evaluate the safety of web links in real-time. Built with Python and Flask, this system actively scrapes, parses, and analyzes target URLs against over 30 distinct security heuristics to predict the likelihood of a phishing attempt using a pre-trained Gradient Boosting Classifier.

## Core Features

* **Real-Time Feature Extraction:** Dynamically analyzes live URLs by performing DNS lookups, WHOIS queries, and DOM parsing (via BeautifulSoup) to gather current state data rather than relying on static blacklists.
* **Machine Learning Integration:** Utilizes a trained scikit-learn model (Gradient Boosting) via `joblib` to process 30 independent data points and output probabilistic risk assessments.
* **Granular Probability Scoring:** Calculates and displays exact safety and risk percentages rather than simple binary (safe/unsafe) outputs, providing users with transparent threat intelligence.
* **Responsive User Interface:** A clean, CSS-driven frontend that visualizes risk scores using dynamic progress bars and conditional status rendering.

## Technical Stack

* **Backend Framework:** Python, Flask
* **Machine Learning:** scikit-learn, joblib, NumPy
* **Data Extraction & Scraping:** BeautifulSoup4, requests, python-whois, urllib
* **Frontend:** HTML5, CSS3, Bootstrap 4

## System Architecture

The application operates on a strict pipeline upon receiving a URL:

1. **Parsing & Network Requests:** The system parses the domain architecture and makes a secure HTTP request to the target to retrieve HTML content and routing history.
2. **Heuristic Evaluation (`feature.py`):** The URL undergoes 30 distinct checks, returning a binary feature array (1 = Safe, 0 = Risky). Key checks include:
   * **Domain & URL Structure:** URL length, presence of '@' symbols, hyphenation, sub-domain depth, and IP-based routing.
   * **Network & Security:** HTTPS enforcement, non-standard port usage, domain registration age, and DNS record validity.
   * **Page Content Analysis:** Iframe redirection, right-click disabling, server form handlers, and the ratio of external to internal anchor links.
3. **Model Prediction (`app.py`):** The 30-point feature array is reshaped and fed into the Gradient Boosting Classifier to predict the class (Safe vs. Phishing) and calculate the probability confidence.
4. **Data Visualization:** Results are routed back to the Jinja2 template to render the appropriate safety or warning cards.

## Setup and Installation

1. Clone the repository to your local machine.
2. Ensure you have Python 3.x installed.
3. Install the required dependencies:
   ```bash
   pip install flask numpy scikit-learn requests beautifulsoup4 python-whois google
   
