"""
main.py — FastAPI backend for the "Is This a Scam?" Detector.
Run: python -m uvicorn main:app --reload
"""

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from scam_detector import analyze, quick_scan, GROQ_MODEL

app = FastAPI(title="Is This a Scam? Detector", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], allow_methods=["*"], allow_headers=["*"],
)


class Message(BaseModel):
    text: str = Field(..., min_length=1, max_length=8000)


@app.get("/")
def root():
    return {"status": "ok", "model": GROQ_MODEL,
            "message": "Scam Detector running"}


@app.post("/scan")
def scan(msg: Message):
    """Instant deterministic scan only — no AI, milliseconds."""
    try:
        return {"success": True, "scan": quick_scan(msg.text)}
    except Exception as e:
        raise HTTPException(500, f"Scan failed: {e}")


@app.post("/analyze")
def analyze_message(msg: Message):
    """Full analysis — deterministic scan + AI explanation."""
    try:
        return {"success": True, "model": GROQ_MODEL, "result": analyze(msg.text)}
    except Exception as e:
        raise HTTPException(500, f"Analysis failed: {e}")
