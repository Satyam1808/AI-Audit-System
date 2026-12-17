from typing import Dict, Any

class RiskScorer:
    """
    Calculates canonical risk scores for AI findings.
    Score = Likelihood (1-5) * Impact (1-5) * AI_Context_Multiplier
    """

    @staticmethod
    def calculate_score(likelihood: int, impact: int, ai_multiplier: float = 1.0) -> float:
        l = max(1, min(5, likelihood))
        i = max(1, min(5, impact))
        m = max(0.5, min(2.5, ai_multiplier))
        return round(float(l * i * m), 2)

    @staticmethod
    def derive_severity(risk_score: float) -> str:
        if risk_score >= 25.0:
            return "Critical"
        elif risk_score >= 15.0:
            return "High"
        elif risk_score >= 8.0:
            return "Medium"
        elif risk_score >= 3.0:
            return "Low"
        return "Info"

    @staticmethod
    def compute_ai_multiplier(
        autonomy_level: str = "medium", # autonomous, high, medium, human_in_loop
        data_sensitivity: str = "confidential", # public, internal, confidential, restricted_pii
        user_exposure: str = "public", # internal_only, authenticated_users, public_internet
        regulatory_tier: str = "high_risk" # minimal, specific_transparency, high_risk, prohibited
    ) -> float:
        multiplier = 1.0

        # Autonomy adjustment
        if autonomy_level == "autonomous":
            multiplier += 0.4
        elif autonomy_level == "high":
            multiplier += 0.2
        elif autonomy_level == "human_in_loop":
            multiplier -= 0.2

        # Data sensitivity adjustment
        if data_sensitivity == "restricted_pii":
            multiplier += 0.4
        elif data_sensitivity == "confidential":
            multiplier += 0.2

        # Exposure adjustment
        if user_exposure == "public_internet":
            multiplier += 0.3
        elif user_exposure == "internal_only":
            multiplier -= 0.2

        # Regulatory adjustment (EU AI Act risk tier)
        if regulatory_tier == "high_risk":
            multiplier += 0.3
        elif regulatory_tier == "prohibited":
            multiplier += 0.6

        return round(max(0.5, multiplier), 2)

