from typing import Any

from fastapi import APIRouter, Depends, Form, HTTPException
from sqlalchemy import and_, or_
from sqlalchemy.orm import Session

from ...core.config import get_settings
from ...models.models import Certificate, Task
from ...schemas.certificates import (
    AcmeCaResponse,
    CertificateCreate,
    CertificatePreview,
    CertificateResponse,
    CertificateUpdate,
    DnsProviderResponse,
)
from ...services.acme_cas import ca_display_name, ca_id, list_acme_cas
from ...services.certificates import (
    RETIRED_KEY_TYPES,
    _clean_acme_output,
    acme_ca_name,
    certificate_storage_conflict,
    certificate_storage_names,
    delete_cert_files,
    describe_certificate,
    generate_certificate,
    normalize_extra_domains,
    upload_custom_certificate,
    validate_acme_settings,
    validate_storage_name,
)
from ...services.dns_accounts import bind_certificate_dns, resolve_certificate_dns, validate_account_credentials
from ...services.dns_providers import get_active_acme_client, list_dns_providers
from ...services.references import InUseError, certificate_uses, raise_if_certificate_used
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
    default = get_settings().ACME_SH_CA
    return AcmeCaResponse(cas=list_acme_cas(), default_id=ca_id(default), default_name=ca_display_name(default))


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
    certs = q.all()
    uses = certificate_uses(db)
    for cert in certs:
        cert.used_by = uses.get(cert.id, [])
        cert.ca_name = acme_ca_name(cert)
    return certs


def _task_outcomes(task: Task) -> dict[int, dict[str, Any]]:
    """What a task did to each certificate: an issue has one, a renewal those that were due."""
    result = task.result or {}
    if task.task_type == "issue_certificate":
        cert_id = (task.payload or {}).get("cert_id")
        return {cert_id: {"action": "issue", "status": task.status, "message": result.get("message")}}
    return {int(cert_id): {"action": "renew", **outcome} for cert_id, outcome in (result.get("outcomes") or {}).items()}


@router.get("/certificates/issue-status")
def get_cert_issue_status(
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    """The last issue or renewal of each certificate."""
    # Uploaded certificates have neither, so waiting for theirs would read every task.
    cert_ids = {cert_id for (cert_id,) in db.query(Certificate.id).filter(Certificate.provider != "custom")}
    renewed_something = and_(
        Task.task_type.in_(("renew_certificates", "auto_renew")), Task.result["outcomes"].as_string() != "{}"
    )
    # Tasks are never deleted: read them in parts, and only until each certificate has its last one.
    tasks = (
        db.query(Task)
        .filter(or_(Task.task_type == "issue_certificate", renewed_something))
        .order_by(Task.created_at.desc(), Task.id.desc())
        .yield_per(200)
    )
    by_cert: dict[int, dict[str, Any]] = {}
    for t in tasks:
        if len(by_cert) == len(cert_ids):
            break
        for cert_id, outcome in _task_outcomes(t).items():
            if cert_id not in cert_ids or cert_id in by_cert:
                continue
            by_cert[cert_id] = {
                "task_id": t.id,
                "action": outcome["action"],
                "status": outcome["status"],
                "created_at": t.created_at.isoformat() if t.created_at else None,
                "updated_at": t.updated_at.isoformat() if t.updated_at else None,
                "message": _clean_acme_output(outcome["message"]) if outcome.get("message") else None,
                "error": _clean_acme_output(t.error) if t.error else None,
            }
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
    res = upload_custom_certificate(cert, key or "", chain, fullchain, db)
    if res.get("status") != "ok":
        raise HTTPException(status_code=400, detail=res.get("message"))
    return {"status": "ok", "message": res.get("message")}


@router.post("/certificates/inspect", response_model=CertificatePreview)
def inspect_cert(
    fullchain: str = Form(...),
    key: str = Form(""),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """What a certificate is and whether the key belongs to it. Nothing is stored."""
    try:
        return describe_certificate(fullchain, key)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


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
    if cert.provider == "custom" and (c_in.fullchain or c_in.key or c_in.chain):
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
    try:
        raise_if_certificate_used(db, cert)
    except InUseError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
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
