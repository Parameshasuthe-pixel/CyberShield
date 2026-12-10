
from flask import Flask, render_template, request
from detector import analyse_input
import cv2
import numpy as np

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 4 * 1024 * 1024  # 4 MB maximum upload

@app.route("/")
def home():
    return render_template("index.html")

def decode_qr_image(file_storage):
    """Decode QR content locally in memory. Never open its destination."""
    if not file_storage or not file_storage.filename:
        return None, None
    raw = file_storage.read(4 * 1024 * 1024 + 1)
    if len(raw) > 4 * 1024 * 1024:
        return None, "The QR image is larger than the 4 MB limit."
    image_array = np.frombuffer(raw, dtype=np.uint8)
    image = cv2.imdecode(image_array, cv2.IMREAD_COLOR)
    if image is None:
        return None, "The uploaded file could not be read as an image."
    detector = cv2.QRCodeDetector()
    decoded, points, _ = detector.detectAndDecode(image)
    if not decoded:
        return None, "No readable QR code was found in this image."
    return decoded, None

@app.route("/scan", methods=["POST"])
def scan():
    user_input = request.form.get("user_input", "").strip()
    qr_payload, qr_error = decode_qr_image(request.files.get("qr_image"))
    result = analyse_input(user_input, qr_payload=qr_payload)
    if qr_error:
        result.setdefault("observations", []).append(qr_error)
    if qr_payload:
        result.setdefault("observations", []).append(
            "QR content was decoded locally. Cyber Shield did not open the embedded link or perform any payment."
        )
    displayed_input = user_input
    if qr_payload:
        displayed_input = (displayed_input + "\n[Decoded QR content: " + qr_payload + "]").strip()
    return render_template("result.html", result=result, original_input=displayed_input)

@app.errorhandler(413)
def too_large(_error):
    return "Upload too large. Please use an image under 4 MB.", 413

if __name__ == "__main__":
    app.run(debug=False)
