"""Trust administration: encryption keys (inventory, rotation, re-sealing). Every change needs the administrator's password again and is audited."""
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from . import audit, db, keys
from .routes_data import _reauth
from .security import actor, ip_of, require

router = APIRouter(prefix="/api/admin", tags=["trust"])


class Confirm(BaseModel):
    password: str = Field(default="", max_length=128)


class Retired(Confirm):
    key_id: str = Field(pattern=r"^[0-9a-f]{10}$")


class Policy(BaseModel):
    days: int = Field(ge=30, le=1825)


def _run(request, user, conn, body, fn):
    _reauth(conn, user, body.password)
    try:
        return fn()
    except keys.KeyError_ as e:
        audit.log("admin.key_refused", "medium", str(e)[:160], actor(user), ip_of(request), conn=conn)
        raise HTTPException(409, str(e))


@router.get("/keys")
def inventory(user=Depends(require("admin")), conn=Depends(db.get_conn)):
    return keys.inventory(conn)


@router.post("/keys/master/rotate")
def rotate_master(body: Confirm, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    return _run(request, user, conn, body, lambda: keys.rotate_master(conn, actor(user)))


@router.post("/keys/signing/rotate")
def rotate_signing(body: Confirm, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    return _run(request, user, conn, body, lambda: keys.rotate_signing(conn, actor(user)))


@router.post("/keys/reseal")
def reseal(body: Confirm, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    return _run(request, user, conn, body, lambda: keys.reseal_all(conn, actor(user)))


@router.post("/keys/master/remove-retired")
def remove_retired(body: Retired, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    def go():
        keys.remove_retired(conn, body.key_id, actor(user))
        return {"removed": body.key_id}
    return _run(request, user, conn, body, go)


@router.put("/keys/policy")
def set_policy(body: Policy, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (keys.POLICY_KEY, str(body.days)))
    conn.commit()
    audit.log("admin.key_policy", "medium", f"rotation policy set to {body.days} days", actor(user), ip_of(request), conn=conn)
    return {"policy_days": body.days}
