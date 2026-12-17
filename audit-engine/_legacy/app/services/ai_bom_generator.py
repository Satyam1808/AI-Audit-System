import json
import uuid
from datetime import datetime, timezone
from typing import Dict, List, Any

class AIBOMGenerator:
    """
    Generates CycloneDX 1.5/1.6 standard AI-BOM (Artificial Intelligence Bill of Materials)
    capturing machine learning models, training datasets, dependencies, hardware, and environmental constraints.
    """

    @staticmethod
    def generate_cyclonedx_bom(
        engagement_name: str,
        assets: List[Dict[str, Any]],
        models: List[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        bom_serial = f"urn:uuid:{uuid.uuid4()}"

        components = []
        for asset in assets:
            comp = {
                "type": "machine-learning-model" if asset.get("asset_type") in ["llm_app", "model_file"] else "application",
                "bom-ref": asset.get("id", str(uuid.uuid4())),
                "name": asset.get("name"),
                "version": asset.get("version_or_tag", "1.0.0"),
                "description": f"AI Asset: {asset.get('name')} - Type: {asset.get('asset_type')}",
                "properties": [
                    {"name": "ai:risk_tier", "value": asset.get("risk_tier", "High")},
                    {"name": "ai:data_classification", "value": asset.get("data_classification", "Confidential")},
                    {"name": "ai:owner", "value": asset.get("owner", "MLOps")},
                    {"name": "ai:framework", "value": asset.get("framework_or_base", "PyTorch")},
                    {"name": "ai:endpoint_location", "value": asset.get("location_or_url", "internal")},
                ]
            }

            # Machine Learning specific metadata block
            if asset.get("asset_type") in ["llm_app", "model_file"]:
                comp["modelCard"] = {
                    "modelParameters": {
                        "approach": {"type": "supervised"},
                        "task": "Natural Language Processing / LLM Inference",
                        "architectureFamily": asset.get("framework_or_base", "Transformer"),
                    },
                    "quantitativeAnalysis": {
                        "performanceMetrics": [
                            {"type": "audit_findings_count", "value": str(asset.get("vulnerabilities_count", 0))}
                        ]
                    },
                    "considerations": {
                        "users": ["Authorized Client Applications", "Internal Endpoints"],
                        "useCases": ["Conversational AI", "Semantic Search", "Automation Agent"],
                        "limitations": ["Subject to OWASP LLM Top 10 vulnerabilities unless guarded."]
                    }
                }

            components.append(comp)

        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": bom_serial,
            "version": 1,
            "metadata": {
                "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                "tools": [
                    {
                        "vendor": "AI System Audit Platform",
                        "name": "Audit Core AI-BOM Generator",
                        "version": "1.0.0"
                    }
                ],
                "component": {
                    "type": "application",
                    "name": f"AI Audit Engagement: {engagement_name}",
                    "version": "1.0.0"
                }
            },
            "components": components
        }

