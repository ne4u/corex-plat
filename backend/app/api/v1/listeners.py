from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ...schemas.listeners import ListenerCreate, ListenerResponse, ListenerUpdate
from ...services.listeners import (
    create_listener,
    delete_listener,
    get_listener,
    list_listeners,
    update_listener,
)
from ...services.references import InUseError
from ..deps import get_current_user, get_db, rate_limit, require_write

router = APIRouter()


@router.get("/listeners", response_model=list[ListenerResponse])
def list_listener_endpoints(
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    return list_listeners(db)


@router.post("/listeners", response_model=ListenerResponse)
def create_listener_endpoint(
    l_in: ListenerCreate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    try:
        return create_listener(db, l_in)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/listeners/{lid}", response_model=ListenerResponse)
def get_listener_endpoint(
    lid: int,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    obj = get_listener(db, lid)
    if not obj:
        raise HTTPException(status_code=404, detail="Listener not found")
    return obj


@router.put("/listeners/{lid}", response_model=ListenerResponse)
def update_listener_endpoint(
    lid: int,
    l_in: ListenerUpdate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    try:
        obj = update_listener(db, lid, l_in)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if not obj:
        raise HTTPException(status_code=404, detail="Listener not found")
    return obj


@router.delete("/listeners/{lid}")
def delete_listener_endpoint(
    lid: int,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    try:
        deleted = delete_listener(db, lid)
    except InUseError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    if not deleted:
        raise HTTPException(status_code=404, detail="Listener not found")
    return {"status": "ok"}
