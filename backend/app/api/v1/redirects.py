from contextlib import contextmanager

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ...schemas.redirects import (
    RedirectCreate,
    RedirectReorder,
    RedirectResponse,
    RedirectUpdate,
    RewriteCreate,
    RewriteReorder,
    RewriteResponse,
    RewriteUpdate,
)
from ...services.redirects import (
    create_redirect,
    create_rewrite,
    delete_redirect,
    delete_rewrite,
    list_redirects,
    list_rewrites,
    reorder_redirects,
    reorder_rewrites,
    update_redirect,
    update_rewrite,
)
from ..deps import get_current_user, get_db, rate_limit, require_write

router = APIRouter()


@contextmanager
def _bad_value_is_400():
    try:
        yield
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/redirects", response_model=list[RedirectResponse])
def list_redirects_endpoint(
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    return list_redirects(db)


@router.post("/redirects", response_model=RedirectResponse)
def create_redirect_endpoint(
    r_in: RedirectCreate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    with _bad_value_is_400():
        obj = create_redirect(db, r_in)
    if not obj:
        raise HTTPException(status_code=404, detail="Custom error page not found")
    return obj


@router.put("/redirects/reorder")
def reorder_redirects_endpoint(
    payload: RedirectReorder,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Set the order in which the redirects are checked."""
    reorder_redirects(db, payload.ordered_ids)
    return {"ok": True}


@router.put("/redirects/{rid}", response_model=RedirectResponse)
def update_redirect_endpoint(
    rid: int,
    r_in: RedirectUpdate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    with _bad_value_is_400():
        obj = update_redirect(db, rid, r_in)
    if not obj:
        raise HTTPException(status_code=404, detail="Redirect or custom error page not found")
    return obj


@router.delete("/redirects/{rid}")
def delete_redirect_endpoint(
    rid: int,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    if not delete_redirect(db, rid):
        raise HTTPException(status_code=404, detail="Redirect not found")
    return {"status": "ok"}


@router.get("/rewrites", response_model=list[RewriteResponse])
def list_rewrites_endpoint(
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    return list_rewrites(db)


@router.post("/rewrites", response_model=RewriteResponse)
def create_rewrite_endpoint(
    r_in: RewriteCreate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    with _bad_value_is_400():
        return create_rewrite(db, r_in)


@router.put("/rewrites/reorder")
def reorder_rewrites_endpoint(
    payload: RewriteReorder,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Set the order in which the rewrites are applied."""
    reorder_rewrites(db, payload.ordered_ids)
    return {"ok": True}


@router.put("/rewrites/{rid}", response_model=RewriteResponse)
def update_rewrite_endpoint(
    rid: int,
    r_in: RewriteUpdate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    with _bad_value_is_400():
        obj = update_rewrite(db, rid, r_in)
    if not obj:
        raise HTTPException(status_code=404, detail="Rewrite not found")
    return obj


@router.delete("/rewrites/{rid}")
def delete_rewrite_endpoint(
    rid: int,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    if not delete_rewrite(db, rid):
        raise HTTPException(status_code=404, detail="Rewrite not found")
    return {"status": "ok"}
