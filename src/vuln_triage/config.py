"""Scoring weights and tunable constants for owner suggestions.

The suggester is intentionally deterministic: every score component is
visible in the API response so that triage decisions are explainable.
"""

# Direct package maintenance is the strongest ownership signal.
WEIGHT_PACKAGE_MAINTENANCE = 5.0
# Maintaining the repository that hosts the package.
WEIGHT_REPO_MAINTENANCE = 3.0
# Belonging to the team responsible for the package/repository.
WEIGHT_TEAM_MATCH = 2.0
# Each historical assignment on an equivalent (duplicate) case.
WEIGHT_CASE_FAMILIARITY = 1.5
# Recent maintenance contributes more than stale maintenance.
MAINTENANCE_HALF_LIFE_DAYS = 90.0
# Every hand-off ("bounce") recorded on equivalent cases.
PENALTY_BOUNCE = 2.0
# Maximum number of alternative candidates returned.
MAX_ALTERNATIVES = 2
# Suggestions decay over time but stored overrides never expire.
DEFAULT_DB_PATH = "vuln_triage.db"
