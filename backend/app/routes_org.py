"""The organisation's structure: units and reporting lines, who owns which system, and who holds the security roles. See orgstruct.py."""
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from . import audit, db, engine, network, orgstruct
from .routes_data import _reauth
from .routes_grc import _store_net
from .security import actor, ip_of, require

router = APIRouter(prefix="/api/structure", tags=["structure"])


def _kind(conn) -> str:
    org = engine.get_org(conn)
    return (org or {}).get("kind", "college")


def _nodes(conn):
    if not db.one(conn, "SELECT 1 FROM network_nodes"):
        _store_net(conn, *network.template("flat"), sample=True)
    return db.rows(conn, "SELECT id, label, kind FROM network_nodes")


def _state(conn) -> dict:
    users = db.rows(conn, "SELECT * FROM users WHERE deleted IS NULL ORDER BY username")
    nodes = _nodes(conn)
    orgstruct.seed(conn, _kind(conn))
    if not db.one(conn, "SELECT 1 FROM node_owners"):
        orgstruct.assign_owners(conn, _kind(conn), nodes)
    t = orgstruct.tree(conn, users, nodes)
    owner = {r["node_id"]: r["unit_id"] for r in db.rows(conn, "SELECT node_id, unit_id FROM node_owners")}
    return {**t, "governance": orgstruct.governance(conn, users), "kind": _kind(conn), "nodes": [{**n, "unit_id": owner.get(n["id"])} for n in nodes],
            "people": [{"id": u["id"], "name": u["full_name"] or u["username"], "unit_id": u.get("unit_id"), "manager_id": u.get("manager_id")} for u in users]}


@router.get("")
def get_structure(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    return _state(conn)


class UnitIn(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    kind: str = Field(default="Unit", max_length=30)
    parent_id: int | None = None
    line: str = Field(default="first", max_length=12)
    description: str = Field(default="", max_length=400)
    headcount: int = Field(default=0, ge=0, le=100000)
    head_user_id: int | None = None


def _check(conn, body: UnitIn, uid: int | None = None):
    if body.line not in orgstruct.LINES:
        raise HTTPException(422, "Unknown line.")
    if body.parent_id is not None:
        if not db.one(conn, "SELECT 1 FROM org_units WHERE id=?", (body.parent_id,)):
            raise HTTPException(422, "That parent unit does not exist.")
        cur = body.parent_id  # a unit cannot sit under itself or under one of its own sub-units
        while cur is not None:
            if uid is not None and cur == uid:
                raise HTTPException(422, "A unit cannot be placed under itself or under its own sub-units.")
            row = db.one(conn, "SELECT parent_id FROM org_units WHERE id=?", (cur,))
            cur = row["parent_id"] if row else None
    if body.head_user_id is not None and not db.one(conn, "SELECT 1 FROM users WHERE id=? AND deleted IS NULL", (body.head_user_id,)):
        raise HTTPException(422, "That person does not exist.")


@router.post("/units")
def add_unit(body: UnitIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    _check(conn, body)
    cur = conn.execute("INSERT INTO org_units (name, kind, parent_id, head_user_id, headcount, line, description, systems, sort) VALUES (?,?,?,?,?,?,?,'[]',99)",
                       (body.name.strip(), body.kind.strip(), body.parent_id, body.head_user_id, body.headcount, body.line, body.description.strip()))
    conn.commit()
    audit.log("admin.unit_added", "info", f"unit '{body.name.strip()[:60]}' added", actor(user), ip_of(request), conn=conn)
    return {"id": cur.lastrowid}


@router.put("/units/{uid}")
def edit_unit(uid: int, body: UnitIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    if not db.one(conn, "SELECT 1 FROM org_units WHERE id=?", (uid,)):
        raise HTTPException(404, "No such unit.")
    _check(conn, body, uid)
    conn.execute("UPDATE org_units SET name=?, kind=?, parent_id=?, head_user_id=?, headcount=?, line=?, description=? WHERE id=?",
                 (body.name.strip(), body.kind.strip(), body.parent_id, body.head_user_id, body.headcount, body.line, body.description.strip(), uid))
    conn.commit()
    audit.log("admin.unit_changed", "info", f"unit {uid} ('{body.name.strip()[:60]}') changed", actor(user), ip_of(request), conn=conn)
    return {"ok": True}


@router.delete("/units/{uid}")
def delete_unit(uid: int, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    u = db.one(conn, "SELECT * FROM org_units WHERE id=?", (uid,))
    if not u:
        raise HTTPException(404, "No such unit.")
    if u["parent_id"] is None:
        raise HTTPException(409, "The top of the organisation cannot be deleted. Use Reset to start again.")
    conn.execute("UPDATE org_units SET parent_id=? WHERE parent_id=?", (u["parent_id"], uid))  # sub-units move up one level rather than disappearing
    conn.execute("UPDATE users SET unit_id=NULL WHERE unit_id=?", (uid,))
    conn.execute("DELETE FROM node_owners WHERE unit_id=?", (uid,))
    conn.execute("DELETE FROM org_units WHERE id=?", (uid,))
    conn.commit()
    audit.log("admin.unit_deleted", "medium", f"unit '{u['name'][:60]}' deleted; its sub-units moved up", actor(user), ip_of(request), conn=conn)
    return {"ok": True}


class Confirm(BaseModel):
    password: str = Field(default="", max_length=200)


@router.post("/reset")
def reset(body: Confirm, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    """Start again from the template for this kind of organisation. Everyone's unit and every system's owner is cleared."""
    _reauth(conn, user, body.password)
    orgstruct.seed(conn, _kind(conn), force=True)
    orgstruct.assign_owners(conn, _kind(conn), _nodes(conn), overwrite=True)
    audit.log("admin.structure_reset", "high", f"structure reset to the {_kind(conn)} template", actor(user), ip_of(request), conn=conn)
    return {"ok": True}


class OwnerIn(BaseModel):
    node_id: str = Field(max_length=40)
    unit_id: int | None = None


@router.put("/owners")
def set_owner(body: OwnerIn, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    node = db.one(conn, "SELECT label FROM network_nodes WHERE id=?", (body.node_id,))
    if not node:
        raise HTTPException(404, "No such node on the map.")
    if body.unit_id is None:
        conn.execute("DELETE FROM node_owners WHERE node_id=?", (body.node_id,))
    else:
        unit = db.one(conn, "SELECT name FROM org_units WHERE id=?", (body.unit_id,))
        if not unit:
            raise HTTPException(422, "No such unit.")
        conn.execute("INSERT OR REPLACE INTO node_owners (node_id, unit_id) VALUES (?,?)", (body.node_id, body.unit_id))
    conn.commit()
    audit.log("admin.node_owner_set", "info", f"{node['label'][:60]} owned by unit {body.unit_id}", actor(user), ip_of(request), conn=conn)
    return {"ok": True}


@router.post("/owners/auto")
def auto_owners(request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    n = orgstruct.assign_owners(conn, _kind(conn), _nodes(conn), overwrite=False)
    audit.log("admin.node_owners_assigned", "info", f"{n} node(s) given an owner by kind", actor(user), ip_of(request), conn=conn)
    return {"assigned": n}


class MemberIn(BaseModel):
    unit_id: int | None = None
    manager_id: int | None = None


def place_person(conn, uid: int, unit_id: int | None, manager_id: int | None) -> None:
    """Put a person in a unit and under a manager, refusing a reporting loop (someone ends up their own boss)."""
    if unit_id is not None and not db.one(conn, "SELECT 1 FROM org_units WHERE id=?", (unit_id,)):
        raise HTTPException(422, "No such unit.")
    if manager_id is not None:
        if manager_id == uid:
            raise HTTPException(422, "Nobody reports to themselves.")
        if not db.one(conn, "SELECT 1 FROM users WHERE id=? AND deleted IS NULL", (manager_id,)):
            raise HTTPException(422, "That manager does not exist.")
        cur, hops = manager_id, 0
        while cur is not None and hops < 50:  # walk up the chain: if it comes back to this person, it is a loop
            if cur == uid:
                raise HTTPException(422, "That would make a loop: the chosen manager already reports, directly or not, to this person.")
            row = db.one(conn, "SELECT manager_id FROM users WHERE id=?", (cur,))
            cur, hops = (row["manager_id"] if row else None), hops + 1
    conn.execute("UPDATE users SET unit_id=?, manager_id=? WHERE id=?", (unit_id, manager_id, uid))
    conn.commit()


@router.put("/members/{uid}")
def place(uid: int, body: MemberIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    if not db.one(conn, "SELECT 1 FROM users WHERE id=? AND deleted IS NULL", (uid,)):
        raise HTTPException(404, "No such person.")
    place_person(conn, uid, body.unit_id, body.manager_id)
    audit.log("admin.person_placed", "info", f"user {uid} placed in unit {body.unit_id}, reports to {body.manager_id}", actor(user), ip_of(request), conn=conn)
    return {"ok": True}
