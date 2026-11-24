"""The SQL injection lab: how each attack works, a hands-on attacker's browser against a throw-away database, and a scripted run through the real detections."""
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from . import audit, sqli, sqli_shell
from .security import actor, ip_of, require

router = APIRouter(prefix="/api/sqli", tags=["sqli"])


@router.get("")
def library(user=Depends(require("viewer"))):
    lib = sqli.catalogue()
    for k in lib["kits"]:
        k["examples"] = sqli_shell.EXAMPLES[k["id"]]
    return {**lib, "commands": sqli_shell.COMMANDS}


class TryIn(BaseModel):
    kit: str = Field(max_length=20)
    fields: dict[str, str] = Field(default_factory=dict, max_length=4)
    defences: list[str] = Field(default_factory=list, max_length=10)
    feed: bool = True


@router.post("/try")
def attempt(body: TryIn, user=Depends(require("analyst"))):
    """One request to the deliberately vulnerable page, against a throw-away database of made-up people. Both sides of it come back."""
    try:
        res = sqli.attempt(body.kit, body.fields, body.defences)
    except sqli.SqliError as e:
        raise HTTPException(422, str(e))
    if body.feed:
        sqli.feed(res, actor(user))
    return res


class BlindIn(BaseModel):
    defences: list[str] = Field(default_factory=list, max_length=10)
    feed: bool = True


@router.post("/blind")
def automate(body: BlindIn, user=Depends(require("analyst"))):
    """What a script does with the receipt checker: yes/no questions, until the admin's password value is spelled out."""
    b = sqli.blind(body.defences)
    if body.feed:
        sqli.feed_blind(b, actor(user))
    return b


class PlanIn(BaseModel):
    kit: str = Field(max_length=20)
    defences: list[str] = Field(default_factory=list, max_length=10)


def _build(body: PlanIn) -> dict:
    try:
        return sqli.build(body.kit, body.defences)
    except sqli.SqliError as e:
        raise HTTPException(422, str(e))


@router.post("/plan")
def preview(body: PlanIn, user=Depends(require("analyst"))):
    """The attacker's whole session against these defences, replayed for real, without raising an alert."""
    return sqli.public(_build(body))


@router.post("/run")
def start(body: PlanIn, request: Request, user=Depends(require("analyst"))):
    p = _build(body)
    cid = sqli.run(p, actor(user))
    audit.log("siem.sqli_run_started", "low", f"{p['name']}; defences: {', '.join(p['defences']) or 'none'}", actor(user), ip_of(request))
    return {"id": cid, **sqli.public(p)}


@router.get("/runs/{cid}")
def progress(cid: str, user=Depends(require("viewer"))):
    c = sqli.RUNS.get(cid)
    if not c:
        raise HTTPException(404, "No such run (it may have finished long ago).")
    return {k: v for k, v in c.items() if k != "by"}


class ShellIn(BaseModel):
    line: str = Field(max_length=700)
    defences: list[str] = Field(default_factory=list, max_length=10)


@router.post("/shell")
def terminal(body: ShellIn, user=Depends(require("analyst"))):
    """One line typed into the attacker's terminal, run against this person's own lab database."""
    return sqli_shell.shell(body.line, body.defences, actor(user))


@router.get("/records")
def records(hashing: bool = False, user=Depends(require("analyst"))):
    """The victim's database as its administrator sees it: made-up people, products and receipts, as this person has left them."""
    return sqli.records(actor(user), hashing)


class EditIn(BaseModel):
    op: str = Field(pattern="^(set|add|del|reset)$")
    table: str = Field(default="users", max_length=20)
    id: int | None = None
    column: str = Field(default="", max_length=20)
    value: str = Field(default="", max_length=120)
    row: dict[str, str] | None = None
    hashing: bool = False


@router.post("/records/edit")
def edit_records(body: EditIn, user=Depends(require("analyst"))):
    try:
        return sqli.edit(actor(user), body.hashing, body.op, body.table, body.id, body.column, body.value, body.row)
    except sqli.SqliError as e:
        raise HTTPException(422, str(e))
