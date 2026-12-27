"""API for the new catalog (catalog_v2) and its analyzer (analyzer_v2)."""
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_db
from app.api.auth import get_current_user
from app.models.user import User
from app.models.audit_policy import AuditPolicy
from app.services import analyzer_v2
from app.services import catalog_engine

router = APIRouter(prefix="/api/audit/catalog", tags=["catalog-v2"])


@router.get("/v2")
async def list_catalog_v2(user: User = Depends(get_current_user)):
    """The new catalog's check definitions (single source of truth)."""
    return catalog_engine.catalog_list()


@router.get("/v2/review/{policy_id}")
async def review_v2(policy_id: int, db: AsyncSession = Depends(get_db),
                    user: User = Depends(get_current_user)):
    """Run the migrated (v2) checks against a stored policy, live."""
    row = await db.get(AuditPolicy, policy_id)
    if not row:
        raise HTTPException(status_code=404, detail="Policy not found")
    return catalog_engine.run(analyzer_v2.CHECKS, row.content or {})
