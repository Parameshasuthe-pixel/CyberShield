# Cyber Shield Virtual Threat Analyzer

## What this version does
- Analyses pasted messages and URLs using local, non-executing rules.
- Normalises common defanged URL forms such as `hxxp://` and `bit[dot]ly`.
- Detects common scam themes including delivery, KYC, OTP theft, digital-arrest threats, fake prizes, remote-access requests, electricity disconnection and job-fee scams.
- Accepts QR images and decodes them locally in memory using OpenCV.
- Optionally checks extracted URLs against Google Web Risk when an API key is configured.

## Safety boundaries
This is a **static-analysis tool**, not a malware detonation sandbox.
- It never visits user-supplied URLs.
- It never follows redirects, downloads page content, runs scripts, installs apps, or submits forms.
- QR codes are decoded as data only. Payment QR codes are never acted upon.
- Optional reputation lookups send the submitted URL to Google's Web Risk API. Do not use this option for confidential URLs.
- A no-match result is not proof of safety. Unknown remains unverified.

A true dynamic sandbox would require a separate disposable virtual machine, strict network egress controls, no host/shared-folder access, snapshots, monitoring and specialist maintenance. It is intentionally not included in this beginner-friendly local project.

## Setup on Windows
1. Extract this folder.
2. Open PowerShell in the extracted folder.
3. Create a virtual environment (recommended):
   `py -m venv .venv`
4. Activate it:
   `.venv\Scripts\Activate.ps1`
5. Install dependencies:
   `py -m pip install -r requirements.txt`
6. Run:
   `py app.py`
7. Open `http://127.0.0.1:5000`.

## Optional Google Web Risk lookup
Create and configure a Google Cloud Web Risk API key, then in the same PowerShell window:
`$env:GOOGLE_WEBRISK_API_KEY="YOUR_API_KEY"`
Then run `py app.py`.

The API key is not included in this project. Keep it private. Web Risk checks known threat lists; an empty response means no listed match was returned, not that a URL is safe.

## Test examples
- `Your parcel could not be delivered. Update your address now at hxxp://bit[dot]ly/delivery-fix to avoid return`
- `Your bank account will be blocked. Update KYC immediately`
- `Share your OTP to receive your refund`
- `Hello, how are you?`

Expected: the first three should be flagged as suspicious; the greeting should remain unverified because a message-only scan cannot authenticate a sender.

## Important
This is a student project prototype, not a replacement for antivirus, browser protection or professional incident response.
