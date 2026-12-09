"""Configuration constants for cyber-defense-25 pipeline."""

RISK_THRESHOLD = 0.7
CONFIDENCE_THRESHOLD = 0.5
AUDIT_DB_PATH = "logs/audit.db"

# Asset-aware risk scoring (Phase 1C): disabled by default for backward compatibility
ASSET_AWARE_RISK = False
CRITICALITY_WEIGHT = 0.15
BLAST_WEIGHT = 0.15

# Reversible actions & autonomous ACT tier (Phase 1E): disabled by default
REVERSIBLE_ACTIONS = {"RATE_LIMIT_FLOW", "SANDBOX_PROCESS", "REQUIRE_MFA_STEPUP"}
REVERSIBLE_PROPOSAL_MIN_CONFIDENCE = 0.90

ALLOW_AUTONOMOUS_ACT = False
AUTONOMOUS_MIN_CONFIDENCE = 0.90
AUTONOMOUS_MAX_PER_HOUR = 20
CIRCUIT_BREAKER_MAX_FALSE_ACTIONS = 3

# Correlator cap (Phase 2A-fix)
MAX_INCIDENT_MEMBERS = 12

# Simulator capacity cap (Phase 2D A1: 80% of 10 events/s sustainable rate)
SIMULATOR_MAX_RATE = 8.0
