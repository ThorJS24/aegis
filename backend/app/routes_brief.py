from fastapi import APIRouter, Depends, HTTPException

from . import brief, db, engine
from .security import require

router = APIRouter(prefix="/api/brief", tags=["brief"])


def _org(conn):
    org = engine.get_org(conn)
    if not org:
        raise HTTPException(409, "Organisation not configured.")
    return org


@router.get("/profile")
def profile(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    return brief.profile(conn, _org(conn))


@router.get("/design")
def design(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    return brief.design(conn, _org(conn))


@router.get("/privacy")
def privacy(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    return brief.privacy(conn, _org(conn))
