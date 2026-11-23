"""The phishing library: how each kind works, what would happen to the people in this organisation, and a run through the real detections."""
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from . import audit, phishing
from .security import actor, ip_of, require

router = APIRouter(prefix="/api/phishing", tags=["phishing"])


@router.get("")
def library(user=Depends(require("viewer"))):
    return phishing.catalogue()


class PlanIn(BaseModel):
    kit: str = Field(max_length=20)
    audience: list[str] = Field(default_factory=list, max_length=40)
    defences: list[str] = Field(default_factory=list, max_length=10)


def _build(body: PlanIn) -> dict:
    try:
        return phishing.build(body.kit, body.audience, body.defences)
    except phishing.PhishingError as e:
        raise HTTPException(422, str(e))


@router.post("/plan")
def preview(body: PlanIn, user=Depends(require("analyst"))):
    """What would happen to these people with these defences, without sending anything."""
    return phishing.public(_build(body))


@router.post("/run")
def start(body: PlanIn, request: Request, user=Depends(require("analyst"))):
    p = _build(body)
    cid = phishing.run(p, actor(user))
    audit.log("siem.phishing_campaign_started", "low", f"{p['name']} to {len(p['audience'])} people; defences: {', '.join(p['defences']) or 'none'}", actor(user), ip_of(request))
    return {"id": cid, **phishing.public(p)}


@router.get("/campaigns/{cid}")
def progress(cid: str, user=Depends(require("viewer"))):
    c = phishing.CAMPAIGNS.get(cid)
    if not c:
        raise HTTPException(404, "No such campaign (it may have finished long ago).")
    return {k: v for k, v in c.items() if k != "by"}
