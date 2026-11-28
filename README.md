# 🛡️ Phishing Email Detection System

## Project Overview

A Python-based cybersecurity application designed to identify
potential phishing emails using rule-based security analysis.

The application analyzes sender addresses, email subjects,
message content, and URLs to identify suspicious indicators.

## Features

- Sender email format validation
- Suspicious sender domain detection
- Suspicious keyword detection
- Suspicious URL pattern detection
- Unencrypted HTTP link detection
- Shortened URL detection
- IP address-based URL detection
- Automated risk scoring
- Interactive email security dashboard
- Downloadable analysis reports

## Technologies Used

- Python
- Streamlit
- Regular Expressions (Regex)
- urllib.parse
- ipaddress

## Risk Classification

| Risk Score | Risk Level |
|------------|------------|
| 0-19       | LOW        |
| 20-39      | MEDIUM     |
| 40+        | HIGH       |

## Installation

Install the required dependency:

```bash
pip install -r requirements.txt
```

## Run the Application

```bash
python -m streamlit run streamlit_app.py
```

## Project Objectives

- Understand phishing attack indicators.
- Develop practical cybersecurity skills.
- Learn Python-based security automation.
- Build an interactive security analysis tool.

## Future Improvements

- Machine learning-based phishing detection
- Email header analysis
- Threat intelligence API integration
- Attachment analysis
- PDF report generation

## Disclaimer

This project is intended for educational purposes.
It uses rule-based analysis and does not guarantee
that an email is safe or malicious.

## Author

Vedant Vaibhav Raut

BCA Student | Aspiring Cybersecurity Professional
