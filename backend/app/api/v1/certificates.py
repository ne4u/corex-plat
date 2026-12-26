from typing import Any

from fastapi import APIRouter, Depends, Form, HTTPException
from sqlalchemy.orm import Session

from ...models.models import Certificate, Task
from ...schemas.certificates import (
    AcmeCaResponse,
    CertificateCreate,
    CertificateResponse,
    CertificateUpdate,
    DnsProviderResponse,
)
from ...services.acme_cas import list_acme_cas
from ...services.certificates import (
    RETIRED_KEY_TYPES,
    _clean_acme_output,
    certificate_storage_conflict,
    certificate_storage_names,
    delete_cert_files,
    generate_certificate,
    normalize_extra_domains,
    upload_custom_certificate,
    validate_acme_settings,
    validate_storage_name,
)
from ...services.dns_accounts import bind_certificate_dns, resolve_certificate_dns, validate_account_credentials
from ...services.dns_providers import get_active_acme_client, list_dns_providers
from ...services.tasks import cancel_task, queue_task
from ..deps import get_current_user, get_db, rate_limit, require_write

router = APIRouter()


def _check_cert_settings(
    cert: Certificate, db: Session, dns_credentials_changed: bool, previous_key_type: str | None = None
) -> None:
    """Raise 400/409 for settings that would fail at issue time or clobber another cert's files."""
    if cert.key_type in RETIRED_KEY_TYPES and cert.key_type != previous_key_type:
        replacement = RETIRED_KEY_TYPES[cert.key_type]
        raise HTTPException(
            status_code=400, detail=f"Key type {cert.key_type} is no longer supported; use {replacement}"
        )
    error = validate_storage_name(cert)
    if error:
        raise HTTPException(status_code=400, detail=error)
    cert.extra_domains = normalize_extra_domains(cert.extra_domains)
    conflict = certificate_storage_conflict(cert, db)
    if conflict:
        raise HTTPException(status_code=409, detail=conflict)
    error = validate_acme_settings(cert, db=db)
    if not error and dns_credentials_changed and cert.provider == "letsencrypt" and cert.dns_provider:
        provider, creds = resolve_certificate_dns(cert, db)
        error = validate_account_credentials(provider or cert.dns_provider, creds or cert.dns_credentials or {})
    if error:
        raise HTTPException(status_code=400, detail=error)


@router.get("/certificates/dns-providers", response_model=DnsProviderResponse)
def list_dns_providers_route(
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    client = get_active_acme_client()
    providers = list_dns_providers()
    return DnsProviderResponse(client=client, providers=providers)


@router.get("/certificates/acme-cas", response_model=AcmeCaResponse)
def list_acme_cas_route(
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    return AcmeCaResponse(cas=list_acme_cas())


@router.get("/certificates", response_model=list[CertificateResponse])
def list_certs(
    kind: str | None = None,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    q = db.query(Certificate)
    if kind:
        q = q.filter(Certificate.kind == kind)
    return q.all()


@router.get("/certificates/issue-status")
def get_cert_issue_status(
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    import os as _os

    existing_certs = {c.id: c for c in db.query(Certificate).all()}
    tasks = db.query(Task).filter(Task.task_type == "issue_certificate").order_by(Task.created_at.desc()).all()
    by_cert: dict[int, dict[str, Any]] = {}
    reconciled = False
    for t in tasks:
        cert_id = (t.payload or {}).get("cert_id")
        if cert_id is None or cert_id in by_cert or cert_id not in existing_certs:
            continue
        if t.status in ("failed", "running", "pending"):
            cert = existing_certs[cert_id]
            if cert.cert_path and _os.path.exists(cert.cert_path):
                t.status = "success"
                t.result = {
                    "status": "ok",
                    "message": "Certificate was issued successfully "
                    "(task status reconciled — the process restarted before "
                    "the task record was updated).",
                }
                t.error = None
                reconciled = True
        result = t.result or {}
        by_cert[cert_id] = {
            "task_id": t.id,
            "status": t.status,
            "created_at": t.created_at.isoformat() if t.created_at else None,
            "updated_at": t.updated_at.isoformat() if t.updated_at else None,
            "message": _clean_acme_output(result.get("message")) if result.get("message") else None,
            "error": _clean_acme_output(t.error) if t.error else None,
        }
    if reconciled:
        db.commit()
    return {"statuses": by_cert}


@router.post("/certificates", response_model=CertificateResponse)
def create_cert(
    cert_in: CertificateCreate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    cert = Certificate(**cert_in.model_dump(exclude={"fullchain", "key", "chain", "dns_credentials"}))
    if cert.provider == "custom" and not cert.domain:
        cert.domain = cert.name
    bind_error = bind_certificate_dns(
        cert,
        db,
        dns_account_id=cert_in.dns_account_id,
        dns_provider=cert_in.dns_provider,
        dns_credentials=cert_in.dns_credentials,
        account_id_set=cert_in.dns_account_id is not None,
    )
    if bind_error:
        raise HTTPException(status_code=400, detail=bind_error)
    _check_cert_settings(cert, db, dns_credentials_changed=bool(cert_in.dns_credentials or cert.dns_account_id))
    db.add(cert)
    db.flush()
    db.refresh(cert)
    if cert.provider == "custom":
        if cert.kind == "ca":
            if not cert_in.fullchain and not cert_in.chain:
                db.rollback()
                raise HTTPException(status_code=400, detail="Custom CA certificate requires a certificate chain")
        elif not cert_in.fullchain or not cert_in.key:
            db.rollback()
            raise HTTPException(status_code=400, detail="Custom certificate requires fullchain and private key")
        res = upload_custom_certificate(cert, cert_in.key or "", cert_in.chain or "", cert_in.fullchain or "", db)
        if res.get("status") != "ok":
            db.rollback()
            raise HTTPException(status_code=400, detail=res.get("message"))
    elif cert.provider == "letsencrypt":
        generate_certificate(cert, db, issue=False)
        db.commit()
    return cert


@router.post("/certificates/{cert_id}/issue")
def issue_cert(
    cert_id: int,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    cert = db.get(Certificate, cert_id)
    if not cert:
        raise HTTPException(status_code=404, detail="Certificate not found")
    error = validate_acme_settings(cert, for_issue=True, db=db)
    if error:
        raise HTTPException(status_code=400, detail=error)
    task_id = queue_task("issue_certificate", {"cert_id": cert_id})
    return {"status": "ok", "message": "Queued for background processing", "task_id": task_id}


@router.post("/certificates/{cert_id}/upload")
def upload_cert(
    cert_id: int,
    fullchain: str = Form(...),
    key: str | None = Form(""),
    chain: str = Form(""),
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    cert = db.get(Certificate, cert_id)
    if not cert:
        raise HTTPException(status_code=404, detail="Certificate not found")
    return upload_custom_certificate(cert, key or "", chain, fullchain, db)


@router.post("/certificates/renew")
def renew_all(
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    task_id = queue_task("renew_certificates")
    return {"status": "ok", "message": "Queued for background processing", "task_id": task_id}


@router.put("/certificates/{cert_id}", response_model=CertificateResponse)
def update_cert(
    cert_id: int,
    c_in: CertificateUpdate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    cert = db.get(Certificate, cert_id)
    if not cert:
        raise HTTPException(status_code=404, detail="Certificate not found")
    data = c_in.model_dump(exclude_unset=True)
    upload_fields = {"fullchain", "key", "chain"}
    previous_key_type = cert.key_type
    with db.no_autoflush:
        for k, v in data.items():
            if k not in upload_fields and k != "dns_credentials":
                setattr(cert, k, v)
        bind_error = bind_certificate_dns(
            cert,
            db,
            dns_account_id=c_in.dns_account_id,
            dns_provider=c_in.dns_provider if "dns_provider" in data else cert.dns_provider,
            dns_credentials=c_in.dns_credentials,
            account_id_set="dns_account_id" in data,
        )
        if bind_error:
            db.rollback()
            raise HTTPException(status_code=400, detail=bind_error)
        if cert.provider == "custom" and not cert.domain:
            cert.domain = cert.name
        try:
            _check_cert_settings(
                cert, db, dns_credentials_changed="dns_credentials" in data, previous_key_type=previous_key_type
            )
        except HTTPException:
            db.rollback()
            raise
    if cert.provider == "custom" and (c_in.fullchain or c_in.chain):
        if cert.kind == "ca" and not (c_in.fullchain or c_in.chain):
            raise HTTPException(status_code=400, detail="Custom CA certificate requires a certificate chain")
        res = upload_custom_certificate(cert, c_in.key or "", c_in.chain or "", c_in.fullchain or "", db)
        if res.get("status") != "ok":
            raise HTTPException(status_code=400, detail=res.get("message"))
    db.commit()
    db.refresh(cert)
    return cert


@router.delete("/certificates/{cert_id}")
def delete_cert(
    cert_id: int,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    cert = db.get(Certificate, cert_id)
    if not cert:
        raise HTTPException(status_code=404, detail="Certificate not found")
    storage_names = certificate_storage_names(cert, db)
    cert_tasks = db.query(Task).filter(Task.task_type == "issue_certificate").all()
    for t in cert_tasks:
        if (t.payload or {}).get("cert_id") == cert_id:
            if t.status in ("running", "pending"):
                cancel_task(t.id)
            db.delete(t)
    db.delete(cert)
    db.commit()
    for name in storage_names:
        delete_cert_files(name)
    return {"status": "ok"}
