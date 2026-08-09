"""
scam_detector.py — "Is This a Scam?" Detector (Groq edition)

Two-layer design, same discipline as the Code Reviewer:
  1. Instant local red-flag scan (regex/keywords) — no API, milliseconds,
     reproducible. Catches known scam signatures.
  2. AI analysis on top — explains, weighs, and catches subtler cases.

SAFETY RULE — asymmetric by design:
  The tool is quick to WARN and cautious to REASSURE. A false "safe" can
  cost someone real money, so uncertainty always resolves toward caution.
  The deterministic layer can only ever RAISE the risk level, never lower
  what the signatures found.

Model: llama-3.3-70b-versatile (Groq, free)
Focus: India-first (UPI, KYC, OTP, bank scams) but works globally.
"""
"""python -m uvicorn main:app --reload"""

from groq import Groq
from dotenv import load_dotenv
import json, os, re

load_dotenv()

client     = Groq(api_key=os.getenv("GROQ_API_KEY"))
GROQ_MODEL = "llama-3.3-70b-versatile"


# ── Deterministic red-flag signatures ─────────────────────────────────
# Each: (id, human label, weight, [patterns]).  Weight feeds the floor score.
RED_FLAGS = [
    ("otp_request", "Asks you to SHARE an OTP / PIN / CVV", 40, [
        # Only fire when the message asks the reader to REVEAL the code.
        # "Your OTP is 1234, do not share" is a legitimate bank alert and
        # must NOT match — so we require a share-verb pointed at the reader.
        r'\b(share|send|tell|give|provide|enter|confirm|resend|forward)\b.{0,25}\b(your\s+)?(otp|o\.t\.p|pin|cvv|password|passcode)\b',
        r'\b(otp|pin|cvv)\b.{0,25}\b(to (verify|confirm|proceed|receive|process|us))\b',
        r'\bwhat\s+is\s+(your\s+)?(otp|pin|cvv)\b',
    ]),
    ("payment_to_receive", "Asks you to PAY money to RECEIVE money/prize", 45, [
        r'\b(pay|deposit|transfer|send)\b.{0,40}\b(to (claim|receive|release|unlock|process|get))\b',
        r'\b(processing|registration|clearance|refundable|activation|security)\s+(fee|deposit|charge|amount)\b',
        r'\b(gst|tax|customs)\b.{0,30}\b(pay|deposit|clear|charge)\b',
        r'\bpay\b.{0,15}\b(rs\.?|₹|inr)\s?\d',   # "pay Rs 6500"
    ]),
    ("lottery_prize", "Claims you won a lottery / prize you didn't enter", 35, [
        r'\b(congratulations|you (have )?won|lucky winner|selected winner)\b',
        r'\b(lottery|lucky draw|kbc|jackpot|bumper prize)\b',
        r'\b₹?\s?\d[\d,]*\s*(lakh|crore|lakhs|crores)\b.{0,30}\b(won|winner|prize)\b',
    ]),
    ("account_block_threat", "Threatens your account will be blocked/suspended", 35, [
        r'\b(account|card|kyc|sim|number)\b.{0,30}\b(block|suspend|deactivat|expire|freeze)\b',
        r'\b(update|complete|verify)\b.{0,20}\bkyc\b.{0,30}\b(immediately|urgent|today|within)\b',
        r'\bpan\b.{0,20}\b(update|link|verify)\b.{0,25}\b(block|suspend)\b',
    ]),
    ("urgency", "Creates artificial urgency / deadline pressure", 20, [
        r'\b(within|in)\s+\d+\s*(hours?|minutes?|hrs?|mins?)\b',
        r'\b(immediately|urgent|urgently|act now|last chance|expires? (today|soon)|before midnight)\b',
        r'\b(24|2|1)\s*(hours?|hrs?)\b.{0,20}\b(or|else|otherwise)\b',
    ]),
    ("suspicious_link", "Contains a shortened or suspicious link", 30, [
        r'\b(bit\.ly|tinyurl|t\.me|cutt\.ly|is\.gd|rb\.gy|shorturl|tiny\.cc)\b',
        r'https?://[^\s]*[-.](tk|ml|ga|cf|gq|xyz|top|club|online|site)\b',
        r'https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}',   # raw IP link
        r'\b[a-z0-9-]+\.(com|in|org)[-.][a-z0-9-]+\.(com|in|xyz|info)\b',  # lookalike domain
    ]),
    ("impersonation", "Impersonates a bank / govt / known company", 25, [
        r'\b(sbi|hdfc|icici|axis|kotak|paytm|phonepe|google\s?pay|amazon|flipkart)\b.{0,40}\b(verify|update|suspend|block|kyc|refund)\b',
        r'\b(income tax|it department|rbi|trai|police|cbi|customs|courier|fedex|dhl|blue dart)\b.{0,40}\b(pay|fine|penalty|clear|verify|parcel)\b',
        r'\b(electricity|power)\b.{0,30}\b(disconnect|bill|pay)\b.{0,30}\b(tonight|today|immediately)\b',
    ]),
    ("job_scam", "Work-from-home / job offer asking for money or too good to be true", 30, [
        r'\b(work from home|part[- ]time job|earn)\b.{0,30}\b(₹?\s?\d[\d,]*\s*(per day|daily|/day|per hour))\b',
        r'\b(registration|security|refundable)\s+(fee|deposit|amount)\b.{0,30}\b(job|work|task)\b',
        r'\b(like|rate|review)\b.{0,20}\b(videos?|hotels?|products?)\b.{0,30}\b(earn|salary|₹)\b',
    ]),
    ("payment_app_request", "Asks you to install an app or use 'AnyDesk'/screen share", 40, [
        r'\b(anydesk|teamviewer|quicksupport|screen[- ]?shar)\b',
        r'\b(install|download)\b.{0,25}\b(app|apk)\b.{0,30}\b(to (verify|refund|receive|fix))\b',
    ]),
    ("request_personal_data", "Asks for card number, Aadhaar, bank details", 35, [
        r'\b(card number|debit card|credit card|aadhaar|account number|ifsc|net banking)\b.{0,30}\b(send|share|provide|confirm|enter|verify)\b',
    ]),
]

# A refund/UPI "collect request" tell — receiving money never needs a PIN.
# Match either order: "enter PIN to receive" OR "to receive ... enter PIN".
UPI_COLLECT = re.compile(
    r'(\b(approve|accept|enter|authorise|authorize)\b.{0,30}\b(upi\s*pin|pin|collect request)\b.{0,40}\b(receive|refund|get|credit|money|amount)\b)'
    r'|(\b(receive|refund|get|credit)\b.{0,40}\b(approve|accept|enter|authorise|authorize)\b.{0,30}\b(upi\s*pin|pin|collect request)\b)',
    re.IGNORECASE | re.DOTALL,
)


def quick_scan(text: str) -> dict:
    """
    Instant deterministic scan. No API. Returns matched red flags and a
    floor risk score (0-100). This score can only push risk UP.
    """
    t = text.lower()
    hits = []
    score = 0

    for flag_id, label, weight, patterns in RED_FLAGS:
        for pat in patterns:
            if re.search(pat, t, re.IGNORECASE | re.DOTALL):
                hits.append({"id": flag_id, "label": label, "weight": weight})
                score += weight
                break  # count each flag once

    if UPI_COLLECT.search(text):
        hits.append({
            "id": "upi_collect",
            "label": "Asks you to enter UPI PIN to RECEIVE money (PIN is never needed to receive)",
            "weight": 45,
        })
        score += 45

    # Multiple independent flags compound the danger
    if len(hits) >= 3:
        score += 15

    score = min(100, score)

    return {
        "red_flags":   hits,
        "flag_count":  len(hits),
        "floor_score": score,
    }


# ── AI layer ──────────────────────────────────────────────────────────
SYSTEM_PROMPT = """You are a fraud-awareness expert who protects ordinary people
in India from scams (UPI, KYC, OTP, lottery, courier, job, loan, and impersonation
scams) as well as global scams. You explain clearly to non-technical people.

CRITICAL SAFETY RULE — you are ASYMMETRIC:
- You are QUICK TO WARN and CAUTIOUS TO REASSURE.
- A false "safe" can cost someone their savings, so when uncertain you always
  lean toward caution and say so.
- You NEVER give an all-clear to a message that asks for OTP, PIN, card details,
  or a payment-to-receive. Those are scams regardless of how legitimate the
  message looks.
- If you are unsure, the verdict is "suspicious", never "safe".

You are given the message text AND a list of red flags already detected by a
deterministic scanner. Treat those as confirmed signals — do not contradict them.

Return ONLY valid JSON, no markdown:
{
  "verdict": "scam" | "suspicious" | "likely_safe",
  "risk_score": 0-100,
  "confidence": "high" | "medium" | "low",
  "one_line": "One plain-sentence verdict a worried person immediately understands",
  "scam_type": "e.g. UPI refund scam, KYC phishing, lottery scam, job scam, or 'none identified'",
  "red_flags": [
    {"sign": "what's suspicious", "why": "why it indicates a scam in plain words"}
  ],
  "what_to_do": [
    "Specific next step, most important first"
  ],
  "if_already_engaged": "What to do if they already clicked/paid/shared — practical steps",
  "legitimate_explanation": "If there's an innocent explanation, state it honestly; else empty string"
}

Rules for the fields:
- "verdict": if the scanner found OTP/PIN request, payment-to-receive, or UPI-PIN-to-receive, verdict must be "scam".
- "what_to_do" always includes not clicking links and verifying via official app/number, never the contact details in the message.
- Keep language simple enough for someone's parents to follow.
- For India: mention reporting to cybercrime.gov.in or helpline 1930 where relevant."""


def analyze(text: str) -> dict:
    """Full analysis: deterministic scan + AI explanation, safely merged."""
    scan = quick_scan(text)

    flag_summary = "\n".join(
        f"- {f['label']}" for f in scan["red_flags"]
    ) or "- (no deterministic red flags matched)"

    prompt = f"""Analyze this message. Is it a scam?

MESSAGE:
\"\"\"
{text.strip()[:4000]}
\"\"\"

RED FLAGS ALREADY DETECTED BY SCANNER (treat as confirmed):
{flag_summary}

Deterministic floor risk score: {scan['floor_score']}/100
(The true risk is at least this high — your risk_score must not be lower.)

Return the JSON."""

    response = client.chat.completions.create(
        model=GROQ_MODEL,
        response_format={"type": "json_object"},
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user",   "content": prompt},
        ],
        temperature=0.15,   # low — verdicts must be consistent
        max_tokens=1500,
    )
    result = json.loads(response.choices[0].message.content)

    # ── Safety merge: deterministic layer can only RAISE risk ─────────
    floor = scan["floor_score"]
    ai_score = int(result.get("risk_score", floor))
    result["risk_score"] = max(ai_score, floor)

    # Hard override: certain signatures are non-negotiable scams
    hard_scam_ids = {"otp_request", "payment_to_receive", "upi_collect",
                     "payment_app_request", "request_personal_data"}
    matched_ids = {f["id"] for f in scan["red_flags"]}
    if hard_scam_ids & matched_ids:
        result["verdict"] = "scam"
        result["risk_score"] = max(result["risk_score"], 90)

    # Never allow "likely_safe" while red flags exist
    if scan["flag_count"] > 0 and result.get("verdict") == "likely_safe":
        result["verdict"] = "suspicious"
        result["risk_score"] = max(result["risk_score"], 55)

    # Attach the deterministic evidence for the UI
    result["detected_signatures"] = scan["red_flags"]
    result["floor_score"] = floor

    # Defaults
    result.setdefault("one_line", "")
    result.setdefault("scam_type", "")
    result.setdefault("red_flags", [])
    result.setdefault("what_to_do", [])
    result.setdefault("if_already_engaged", "")
    result.setdefault("legitimate_explanation", "")
    result.setdefault("confidence", "medium")

    return result
