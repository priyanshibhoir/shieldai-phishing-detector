from pydantic import BaseModel, Field
from typing import List, Literal


class ScanRequest(BaseModel):
    content: str = Field(
        ...,
        min_length=5,
        max_length=10000,
        description="Suspicious email text, message, or URL to analyze.",
    )


class HeuristicReport(BaseModel):
    extracted_urls: List[str]
    ip_based_urls: List[str]
    suspicious_tlds: List[str]
    technical_flags: List[str]
    urgency_keywords_found: List[str]
    heuristic_risk_points: int


class PhishingVerdict(BaseModel):
    risk_score: int = Field(
        ..., ge=0, le=100, description="0 is completely safe, 100 is confirmed phishing."
    )
    verdict: Literal["SAFE", "SUSPICIOUS", "PHISHING"]
    red_flags: List[str] = Field(
        ..., description="Specific technical or psychological red flags detected."
    )
    explanation: str = Field(
        ..., description="Clear, plain-English summary of why this verdict was given."
    )
    recommended_action: str = Field(
        ..., description="Actionable advice for the user."
    )


class ScanResponse(BaseModel):
    heuristics: HeuristicReport
    ai_analysis: PhishingVerdict