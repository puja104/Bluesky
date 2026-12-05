"""SQLAlchemy database models.

Every model is imported here so that ``Base.metadata`` knows about all
tables (Alembic relies on this when generating migrations).
"""

from app.models.asset import Asset
from app.models.enums import Criticality, DataSource, DeviceType
from app.models.scope import ScopeTarget

__all__ = ["Asset", "Criticality", "DataSource", "DeviceType", "ScopeTarget"]
