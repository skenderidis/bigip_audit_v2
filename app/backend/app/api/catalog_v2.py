"""API for the new catalog (catalog_v2) and its analyzer (analyzer_v2)."""
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_db
from app.api.auth import get_current_user
from app.models.user import User
from app.models.audit_policy import AuditPolicy
from app.services import analyzer_v2
from app.services import catalog_engine

router = APIRouter(prefix="/api/audit/catalog", tags=["catalog-v2"])


class CatalogV2Patch(BaseModel):
    label: Optional[str] = None
    violation: Optional[str] = None
    violation_name: Optional[str] = None
    section: Optional[str] = None
    severity: Optional[str] = None
    score: Optional[float] = None
    txt: Optional[str] = None
    risk: Optional[str] = None
    remediation: Optional[str] = None
    notes: Optional[str] = None


@router.get("/v2")
async def list_catalog_v2(user: User = Depends(get_current_user)):
    """The new catalog's check definitions (single source of truth)."""
    return catalog_engine.catalog_list()


@router.get("/v2/migration-map")
async def migration_map(user: User = Depends(get_current_user)):
    """old-catalog id -> v2 catalog id, for every migrated legacy check
    (same-id and consolidated/renamed). Lets the old-catalog page mark migrated
    rows even when the id changed."""
    return catalog_engine.migration_map()


@router.put("/v2/{cid}")
async def update_catalog_v2(cid: str, patch: CatalogV2Patch,
                            user: User = Depends(get_current_user)):
    """Partial update of one check's editable details."""
    try:
        return catalog_engine.update_entry(cid, patch.model_dump(exclude_unset=True))
    except KeyError:
        raise HTTPException(status_code=404, detail="Check not found")


@router.get("/v2/review/{policy_id}")
async def review_v2(policy_id: int, db: AsyncSession = Depends(get_db),
                    user: User = Depends(get_current_user)):
    """Run the migrated (v2) checks against a stored policy, live. Each result
    carries `dismissed` so the UI can exclude it from the score and show it
    greyed under 'Dismissed'."""
    row = await db.get(AuditPolicy, policy_id)
    if not row:
        raise HTTPException(status_code=404, detail="Policy not found")
    results = catalog_engine.run(analyzer_v2.CHECKS, row.content or {})
    dismissed = set(row.dismissed_v2 or [])
    for r in results:
        r["dismissed"] = (r.get("control") in dismissed)
    return results


class DismissBody(BaseModel):
    control: str
    dismissed: bool = True


@router.put("/v2/review/{policy_id}/dismiss")
async def dismiss_v2(policy_id: int, body: DismissBody,
                     db: AsyncSession = Depends(get_db),
                     user: User = Depends(get_current_user)):
    """Dismiss (accept) or restore one v2 suggestion by its control id. Dismissed
    controls are excluded from the score and shown greyed under 'Dismissed'."""
    row = await db.get(AuditPolicy, policy_id)
    if not row:
        raise HTTPException(status_code=404, detail="Policy not found")
    current = set(row.dismissed_v2 or [])
    if body.dismissed:
        current.add(body.control)
    else:
        current.discard(body.control)
    row.dismissed_v2 = sorted(current)
    await db.commit()
    return {"dismissed_v2": row.dismissed_v2}
