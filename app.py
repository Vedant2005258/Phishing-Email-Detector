
# Phishing Email Detection System

import re  # Sender Email Validation

def validate_email(email):
    pattern = r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$"

    if re.match(pattern, email.strip()):
        return True
    else:
        return False

sender = "unknown@example.com"

subject = "URGENT! Your account is suspended!"

email_message = "Click here to verify your password: http://example.com/login"

print("PHISHING EMAIL DETECTOR")
print("-----------------------")

print("Sender:", sender)
print("Subject:", subject)
print("Message:", email_message)

# Suspicious keywords
suspicious_words = [
    "urgent",
    "password",
    "verify",
    "account suspended",
    "click here",
    "bank details"
]

# Combine email content
email_content = (subject + " " + email_message).lower()

risk_score = 0

print("\nChecking Email...")

# Detect suspicious keywords
for word in suspicious_words:
    if word in email_content:
        print("Detected keyword:", word)

        if word in ["password", "bank details"]:
            risk_score += 20
        else:
            risk_score += 10

# Find URLs in the email
urls = re.findall(r"https?://\S+", email_content)

print("\nChecking URLs...")

if urls:
    for url in urls:
        print("Detected URL:", url)

        if url.startswith("http://"):
            print("Warning: Unencrypted HTTP link!")
            risk_score += 20

else:
    print("No URLs detected.")

# Display risk score
print("\n-----------------------")
print("TOTAL RISK SCORE:", risk_score)

if risk_score >= 40:
    print("RISK LEVEL: HIGH")

elif risk_score >= 20:
    print("RISK LEVEL: MEDIUM")

else:
    print("RISK LEVEL: LOW")

print("-----------------------")
