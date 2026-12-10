
import os
os.environ.pop("GOOGLE_WEBRISK_API_KEY", None)
from detector import analyse_input

cases = {
    "parcel_defanged": "Your parcel could not be delivered. Update your address now at hxxp://bit[dot]ly/delivery-fix to avoid return",
    "otp": "Share your OTP immediately to receive your refund",
    "digital_arrest": "You are under digital arrest. Pay now",
    "normal": "Hello, how are you?",
}
for name, value in cases.items():
    result = analyse_input(value)
    print(name, result["status"], result["risk_score"], result["reasons"])
