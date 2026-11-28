import streamlit as st
import re
from urllib.parse import urlparse
import ipaddress

# Feature 1: Sender Email Validation


def validate_email(email):
    pattern = r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$"
    return re.match(pattern, email.strip()) is not None


# Feature 2: Suspicious Sender Detection


def check_suspicious_sender(email):
    suspicious_domains = [
        "tempmail.com",
        "fakeemail.com",
        "mailinator.com",
        "10minutemail.com",
    ]

    domain = email.rsplit("@", 1)[-1].lower()

    return domain in suspicious_domains


# Page settings
st.set_page_config(page_title="Phishing Email Detector", page_icon="🛡️")

# Application title
st.title("🛡️ Phishing Email Detection System")

st.write("Analyse emails for suspicious indicators.")

# Email input fields
sender = st.text_input("Sender Email Address")

subject = st.text_input("Email Subject")

email_message = st.text_area("Paste Email Message")


# Check sender email validity
if sender:
    if validate_email(sender):
        st.success("Valid email address format.")
    else:
        st.error("Invalid email address format!")


# Check suspicious sender domain
if sender and validate_email(sender):
    if check_suspicious_sender(sender):
        st.warning("Warning: Suspicious sender domain detected!")
    else:
        st.success("Sender domain is not in our suspicious domain list.")


# Suspicious keywords and their risk points
suspicious_words = {
    "urgent": 10,
    "password": 20,
    "verify": 10,
    "account suspended": 10,
    "click here": 10,
    "bank details": 20,
}

# Analyse button
if st.button("Analyze Email"):

    if not subject.strip() and not email_message.strip():
        st.warning("Please enter an email subject or message.")

    else:

        original_content = subject + " " + email_message
        email_content = original_content.lower()

        risk_score = 0
        found_words = []

        # Add sender risk points
        if sender:
            if not validate_email(sender):
                risk_score += 20
            elif check_suspicious_sender(sender.strip()):
                risk_score += 25

        # Check suspicious keywords
        for word, points in suspicious_words.items():

            if word in email_content:
                found_words.append(word)
                risk_score += points

        # Find URLs
        urls = re.findall(
            r"https?://[^\s<>\"']+", original_content, flags=re.IGNORECASE
        )

        urls = [url.rstrip(".,!?;:)") for url in urls]

        # Feature 3: Check suspicious URLs

        suspicious_url_patterns = ["login", "verify", "account", "secure", "update"]

        suspicious_urls = []

        for url in urls:
            if any(pattern in url.lower() for pattern in suspicious_url_patterns):
                suspicious_urls.append(url)
                risk_score += 15

        # Check HTTP links
        http_links = []

        for url in urls:
            if url.lower().startswith("http://"):
                http_links.append(url)
                risk_score += 20

        # Feature 4: URL Shortener Detection

        shortener_domains = [
            "bit.ly",
            "tinyurl.com",
            "t.co",
            "is.gd",
            "cutt.ly",
            "ow.ly",
        ]

        shortened_urls = []

        for url in urls:
            try:
                domain = urlparse(url).hostname

                if domain in shortener_domains:
                    shortened_urls.append(url)
                    risk_score += 20

            except ValueError:
                continue

                # Feature 5: IP Address Detection

        ip_based_urls = []

        for url in urls:
            try:
                domain = urlparse(url).hostname
                ipaddress.ip_address(domain)

                ip_based_urls.append(url)
                risk_score += 25

            except ValueError:
                pass

        # Determine risk level
        if risk_score >= 40:
            risk_level = "HIGH"
        elif risk_score >= 20:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"

        # Display results
        st.subheader("Email Analysis Report")

        st.write("Sender:", sender if sender else "Not provided")

        st.write("Detected Keywords:")

        if found_words:
            for word in found_words:
                st.write("⚠️", word)
        else:
            st.success("No suspicious keywords detected.")

        st.write("Detected URLs:")

        if urls:
            for url in urls:
                st.code(url, language="text")
        else:
            st.info("No URLs detected.")

        if http_links:
            st.warning("Unencrypted HTTP link detected.")

        # Display suspicious URL warnings
        if suspicious_urls:
            st.warning("Suspicious URL pattern detected!")

            for url in suspicious_urls:
                st.code(url, language="text")

        if shortened_urls:
            st.warning("Shortened URL detected!")

            for url in shortened_urls:
                st.code(url)

        if ip_based_urls:
            st.warning("IP address-based URL detected!")

            for url in ip_based_urls:
                st.code(url)

        st.divider()

        # Feature 6: Professional Risk Dashboard

        st.subheader("🛡️ Email Security Dashboard")

        col1, col2 = st.columns(2)
        col3, col4 = st.columns(2)

        col1.metric("Risk Score", risk_score)
        col2.metric("Risk Level", risk_level)
        col3.metric("Suspicious Keywords", len(found_words))
        col4.metric("Detected URLs", len(urls))

        st.write("Risk Score Indicator")
        st.progress(min(risk_score, 100))
        st.caption("Indicator capped at 100 points. Actual risk score may exceed 100.")

        if risk_level == "HIGH":
            st.error("HIGH RISK - Suspicious indicators found!")

        elif risk_level == "MEDIUM":
            st.warning("MEDIUM RISK - Be careful!")

        else:
            st.success("LOW RISK - Few suspicious indicators found.")

        st.caption(
            "Educational rule-based analysis only. "
            "A low score does not guarantee that an email is safe."
        )
        # Feature 7: Downloadable Analysis Report

        report = f"""
PHISHING EMAIL ANALYSIS REPORT
================================

Sender: {sender}
Subject: {subject}

Risk Score: {risk_score}
Risk Level: {risk_level}

Suspicious Keywords: {', '.join(found_words) or 'None'}

Detected URLs: {', '.join(urls) or 'None'}

Suspicious URLs: {', '.join(suspicious_urls) or 'None'}

Shortened URLs: {', '.join(shortened_urls) or 'None'}

IP-Based URLs: {', '.join(ip_based_urls) or 'None'}

================================
Educational rule-based analysis.
A low score does not guarantee safety.
"""

        st.download_button(
            label="📥 Download Analysis Report",
            data=report,
            file_name="phishing_analysis_report.txt",
            mime="text/plain",
        )
