"""AI System Audit Engine (v3).

Audits chatbots, RAG systems, AI agents, MCP servers and AI model artifacts.
Design rules:
  * Every verdict is backed by stored evidence (request + response, SHA-256).
  * Deterministic detectors decide first; a configurable judge model second;
    anything uncertain goes to human review - never silently "passed".
  * Findings name the component that actually produced them.
"""

__version__ = "3.1.0"
