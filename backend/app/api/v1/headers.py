from contextlib import contextmanager

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ...schemas.headers import (
    HstsPolicy,
    RequestHeaderCreate,
    RequestHeaderResponse,
    RequestHeaderUpdate,
    ResponseHeaderCreate,
    ResponseHeaderResponse,
    ResponseHeaderUpdate,
)
from ...services.headers import (
    create_request_header,
    create_response_header,
    delete_request_header,
    delete_response_header,
    list_request_headers,
    list_response_headers,
    set_hsts,
    update_request_header,
    update_response_header,
)
from ..deps import get_current_user, get_db, rate_limit, require_write

router = APIRouter()


@contextmanager
def _bad_value_is_400():
    try:
        yield
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/response-headers", response_model=list[ResponseHeaderResponse])
def list_response_headers_endpoint(
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    return list_response_headers(db)


@router.post("/response-headers", response_model=ResponseHeaderResponse)
def create_response_header_endpoint(
    r_in: ResponseHeaderCreate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    with _bad_value_is_400():
        return create_response_header(db, r_in)


@router.put("/response-headers/hsts")
def set_hsts_endpoint(
    policy: HstsPolicy,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Give several backends the same Strict-Transport-Security header, which
    the gateway sends over HTTPS, and turn it off for others."""
    with _bad_value_is_400():
        set_hsts(db, policy)
    return {"status": "ok"}


@router.put("/response-headers/{rid}", response_model=ResponseHeaderResponse)
def update_response_header_endpoint(
    rid: int,
    r_in: ResponseHeaderUpdate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    with _bad_value_is_400():
        obj = update_response_header(db, rid, r_in)
    if not obj:
        raise HTTPException(status_code=404, detail="Header not found")
    return obj


@router.delete("/response-headers/{rid}")
def delete_response_header_endpoint(
    rid: int,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    if not delete_response_header(db, rid):
        raise HTTPException(status_code=404, detail="Header not found")
    return {"status": "ok"}


@router.get("/request-headers", response_model=list[RequestHeaderResponse])
def list_request_headers_endpoint(
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    return list_request_headers(db)


@router.post("/request-headers", response_model=RequestHeaderResponse)
def create_request_header_endpoint(
    r_in: RequestHeaderCreate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    with _bad_value_is_400():
        return create_request_header(db, r_in)


@router.put("/request-headers/{rid}", response_model=RequestHeaderResponse)
def update_request_header_endpoint(
    rid: int,
    r_in: RequestHeaderUpdate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    with _bad_value_is_400():
        obj = update_request_header(db, rid, r_in)
    if not obj:
        raise HTTPException(status_code=404, detail="Header not found")
    return obj


@router.delete("/request-headers/{rid}")
def delete_request_header_endpoint(
    rid: int,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    if not delete_request_header(db, rid):
        raise HTTPException(status_code=404, detail="Header not found")
    return {"status": "ok"}
