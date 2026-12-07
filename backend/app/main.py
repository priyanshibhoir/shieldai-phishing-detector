from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from app.schemas import ScanRequest, ScanResponse
from app.heuristics import run_heuristics
from app.analyzer import analyze_with_gemini

app = FastAPI(
    title="AI Phishing & Malicious URL Detector",
    description="Two-stage hybrid phishing detector combining deterministic URL heuristics with Gemini structured analysis.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/")
def health_check():
    return {"status": "online", "service": "AI Phishing Detector API"}


@app.post("/api/scan", response_model=ScanResponse)
def scan_content(request: ScanRequest):
    try:
        heuristics = run_heuristics(request.content)
        ai_verdict = analyze_with_gemini(request.content, heuristics)
        return ScanResponse(heuristics=heuristics, ai_analysis=ai_verdict)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Analysis failed: {str(e)}")