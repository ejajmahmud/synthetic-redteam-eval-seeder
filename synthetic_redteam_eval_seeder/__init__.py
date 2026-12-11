"""Synthetic RedTeam Eval Seeder: schema-driven adversarial MCP tool eval generator."""
from .core import (
    AttackCategory,
    EvalCase,
    EvalSuite,
    McpToolSpec,
    RedTeamEvalSeeder,
    RiskSeverity,
    SeederError,
)

__version__ = "0.1.0"
__all__ = [
    "AttackCategory",
    "EvalCase",
    "EvalSuite",
    "McpToolSpec",
    "RedTeamEvalSeeder",
    "RiskSeverity",
    "SeederError",
]
