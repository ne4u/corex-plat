"""Endpoint router."""

import csv
import io
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy.orm import Session, undefer

from ...core.config import get_settings
from ...models.models import *
from ...schemas.page_protect import *
from ...services.page_protect import *
from ..deps import get_current_user, get_db, rate_limit, require_admin, require_write

settings = get_settings()
router = APIRouter()


# Page Protect (Cloudflare Page Shield-style client-side security)
# ---------------------------------------------------------------------------


@router.get("/page-protect/settings", response_model=PageProtectSettings)
def get_page_protect_settings_route(
    db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)
):
    from ...services.page_protect import get_page_protect_settings

    return PageProtectSettings(**get_page_protect_settings(db))


@router.put("/page-protect/settings", response_model=PageProtectSettings)
def update_page_protect_settings_route(
    s_in: PageProtectSettings,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    from ...services.page_protect import update_page_protect_settings
    from ...services.settings import get_setting

    # Gate beacon injection and beacon trust behind Response Transformations —
    # the beacon JS is injected via the resp_transform filter, so neither
    # feature can work without it.
    if s_in.beacon_injection_enabled or s_in.beacon_trust_enabled:
        rt_enabled = get_setting(db, "resp_transform_enabled", str(settings.RESP_TRANSFORM_ENABLED))
        if not rt_enabled or rt_enabled.lower() not in ("true", "1", "yes"):
            raise HTTPException(
                status_code=403,
                detail="Inventory Beacon and Beacon Trust both require Response Transformations to be enabled in Global Options.",
            )
    if s_in.client_hash_enabled and not (s_in.beacon_injection_enabled and s_in.beacon_trust_enabled):
        raise HTTPException(
            status_code=400,
            detail="Client-side asset hashing requires Inventory Beacon and Beacon Trust to be enabled.",
        )
    result = update_page_protect_settings(db, s_in.model_dump())
    return PageProtectSettings(**result)


@router.get("/page-protect/policies", response_model=list[PageProtectPolicyResponse])
def list_page_protect_policies(db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)):
    return db.query(PageProtectPolicy).order_by(PageProtectPolicy.id).all()


@router.post("/page-protect/policies", response_model=PageProtectPolicyResponse)
def create_page_protect_policy(
    p: PageProtectPolicyCreate, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    existing = db.query(PageProtectPolicy).filter(PageProtectPolicy.name == p.name).first()
    if existing:
        raise HTTPException(status_code=409, detail="A policy with this name already exists")
    obj = PageProtectPolicy(**p.model_dump())
    db.add(obj)
    db.commit()
    db.refresh(obj)
    return obj


@router.put("/page-protect/policies/{pid}", response_model=PageProtectPolicyResponse)
def update_page_protect_policy(
    pid: int,
    p_in: PageProtectPolicyUpdate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    obj = db.get(PageProtectPolicy, pid)
    if not obj:
        raise HTTPException(status_code=404, detail="Policy not found")
    for k, v in p_in.model_dump(exclude_unset=True).items():
        setattr(obj, k, v)
    db.commit()
    db.refresh(obj)
    return obj


@router.delete("/page-protect/policies/{pid}")
def delete_page_protect_policy(
    pid: int, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    obj = db.get(PageProtectPolicy, pid)
    if not obj:
        raise HTTPException(status_code=404, detail="Policy not found")
    db.delete(obj)
    db.commit()
    return {"status": "ok"}


@router.get("/page-protect/reports", response_model=list[CspReportResponse])
def list_csp_reports(
    policy_id: int | None = Query(None),
    from_: datetime | None = Query(None, alias="from"),
    to: datetime | None = Query(None),
    backend: str | None = Query(None),
    violated_directive: str | None = Query(None),
    limit: int = Query(100, le=1000),
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    q = db.query(CspReport)
    if policy_id is not None:
        q = q.filter(CspReport.policy_id == policy_id)
    if from_:
        q = q.filter(CspReport.captured_at >= from_)
    if to:
        q = q.filter(CspReport.captured_at <= to)
    if backend:
        q = q.filter(CspReport.backend_name == backend)
    if violated_directive:
        q = q.filter(CspReport.violated_directive == violated_directive)
    return q.order_by(CspReport.captured_at.desc()).limit(limit).all()


@router.get("/page-protect/reports/export")
def export_csp_reports(
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    reports = db.query(CspReport).order_by(CspReport.captured_at.desc()).limit(10000).all()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "id",
            "captured_at",
            "client_ip",
            "document_uri",
            "violated_directive",
            "blocked_uri",
            "backend_name",
            "listener_name",
            "report_type",
            "disposition",
        ]
    )
    for r in reports:
        writer.writerow(
            [
                r.id,
                r.captured_at,
                r.client_ip,
                r.document_uri,
                r.violated_directive,
                r.blocked_uri,
                r.backend_name,
                r.listener_name,
                r.report_type,
                r.disposition,
            ]
        )
    output.seek(0)
    return Response(
        content=output.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=csp_reports.csv"},
    )


@router.delete("/page-protect/reports")
def clear_csp_reports(
    policy_id: int | None = Query(None),
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    q = db.query(CspReport)
    if policy_id is not None:
        q = q.filter(CspReport.policy_id == policy_id)
    count = q.delete()
    db.commit()
    return {"status": "ok", "deleted": count}


@router.get("/page-protect/scripts", response_model=list[PageProtectScriptResponse])
def list_page_protect_scripts(
    resource_type: str | None = Query(None),
    hash_changed: bool | None = Query(None),
    ignored: bool | None = Query(None),
    category: str | None = Query(None, description="Filter by analysis category"),
    risk_level: str | None = Query(None, description="Filter by analysis risk level (low|medium|high|critical)"),
    min_risk_score: int | None = Query(None, ge=0, le=100),
    review_status: str | None = Query(None, description="new (waits for a review) or approved"),
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    q = db.query(PageProtectScript).options(
        undefer(PageProtectScript.page_count), undefer(PageProtectScript.sensitive_page_count)
    )
    if review_status:
        q = q.filter(PageProtectScript.review_status == review_status)
    if resource_type:
        q = q.filter(PageProtectScript.resource_type == resource_type)
    if hash_changed is not None:
        q = q.filter(PageProtectScript.hash_changed == hash_changed)
    if ignored is not None:
        q = q.filter(PageProtectScript.ignored == ignored)
    if category:
        q = q.filter(PageProtectScript.analysis_category == category)
    if risk_level:
        q = q.filter(PageProtectScript.analysis_risk_level == risk_level)
    if min_risk_score is not None:
        q = q.filter(PageProtectScript.analysis_risk_score >= min_risk_score)
    return q.order_by(PageProtectScript.last_seen.desc()).all()


@router.post("/page-protect/scripts", response_model=PageProtectScriptResponse, status_code=201)
def create_page_protect_script(
    s_in: PageProtectScriptCreate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Manually add a URL to the script/resource inventory for hash monitoring.

    Useful when CSP is in enforce mode (no violation reports generated) or to
    proactively monitor a critical asset before it appears in traffic.
    """
    url = (s_in.url or "").strip()
    if not url or not url.startswith(("http://", "https://")):
        raise HTTPException(status_code=400, detail="URL must start with http:// or https://")
    from ...services.page_protect_grouping import compute_key

    existing = db.query(PageProtectScript).filter(PageProtectScript.url == url).first()
    if existing:
        raise HTTPException(status_code=409, detail="A script with this URL already exists")
    key = compute_key(db, url, s_in.resource_type or "script")
    grouped = db.query(PageProtectScript).filter(PageProtectScript.url_key == key).first() if key != url else None
    if grouped:
        raise HTTPException(
            status_code=409,
            detail=f"This URL is a variant of an asset that is already tracked (#{grouped.id}: {grouped.url})",
        )
    # Extract domain from URL
    domain = None
    try:
        from urllib.parse import urlparse

        parsed = urlparse(url)
        domain = parsed.hostname
    except Exception:
        pass
    from ...models.base import utcnow

    obj = PageProtectScript(
        # Whoever adds an asset knows it.
        review_status="approved",
        reviewed_at=utcnow(),
        reviewed_by=getattr(user, "username", None),
        url=url,
        url_key=key,
        resource_type=s_in.resource_type or "script",
        domain=domain,
        notes=s_in.notes,
        source="manual",
        occurrence_count=0,
        fetch_method=s_in.fetch_method or "auto",
    )
    db.add(obj)
    db.commit()
    db.refresh(obj)
    return obj


@router.post("/page-protect/scripts/consolidate", response_model=PageProtectConsolidateResponse)
def consolidate_page_protect_scripts(
    body: PageProtectConsolidateRequest,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Merge inventory rows that are variants of one asset (cache-busters, bundler hashes).

    ``dry_run`` (default) only reports what would merge. Merged rows keep their URLs as
    variants, analyses and counts carry over, and ``hash_changed`` alerts are preserved.
    """
    from ...services.page_protect_grouping import consolidate_scripts

    return consolidate_scripts(db, dry_run=body.dry_run)


@router.post("/page-protect/scripts/approve", response_model=PageProtectApproveManyResponse)
def approve_page_protect_scripts(
    body: PageProtectApproveManyRequest,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Approve several new assets at once. Those with a change to look at are left out."""
    from ...services.page_protect_review import approve_new

    ids = set(body.ids)
    approved = approve_new(db, ids, approved_by=getattr(user, "username", None), note=body.note)
    db.commit()
    return PageProtectApproveManyResponse(approved=approved, skipped=len(ids) - approved)


@router.post("/page-protect/scripts/ignore", response_model=PageProtectIgnoreManyResponse)
def ignore_page_protect_scripts(
    body: PageProtectIgnoreManyRequest,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Ignore several assets at once, or stop ignoring them (``ignored`` false).

    Ignored assets stay in the inventory, but are not checked for changes and raise no alerts.
    """
    ids = set(body.ids)
    row = PageProtectScript
    updated = (
        db.query(row)
        .filter(row.id.in_(ids), row.ignored.isnot(True) if body.ignored else row.ignored.is_(True))
        .update({row.ignored: body.ignored}, synchronize_session=False)
    )
    db.commit()
    return PageProtectIgnoreManyResponse(updated=updated, skipped=len(ids) - updated)


@router.post("/page-protect/scripts/{sid}/approve", response_model=PageProtectScriptResponse)
def approve_page_protect_script(
    sid: int,
    body: PageProtectApproveRequest,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Approve a new asset, or the changed content of a known one.

    ``hash`` and ``client_hash`` are what you looked at. If the asset has other
    content by now, nothing is approved and the answer is 409. A change
    (``hash_changed``) needs ``hash``. That visitors' browsers get other content
    (``client_hash_mismatch``) needs ``client_hash``.
    """
    from ...services.page_protect_review import ContentChanged, approve

    obj = db.get(PageProtectScript, sid)
    if not obj:
        raise HTTPException(status_code=404, detail="Script not found")
    try:
        approve(
            db,
            obj,
            approved_by=getattr(user, "username", None),
            note=body.note,
            expected_hash=body.hash,
            expected_client_hash=body.client_hash,
        )
    except ContentChanged:
        raise HTTPException(
            status_code=409,
            detail="This asset changed again since you opened it. Look at the new version first."
            if body.hash or body.client_hash
            else "This asset has changed. Look at the change first, then approve it with its hash.",
        ) from None
    db.commit()
    db.refresh(obj)
    return obj


@router.get("/page-protect/scripts/{sid}/changes", response_model=PageProtectChangesResponse)
def get_page_protect_script_changes(
    sid: int, db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)
):
    """What is different between the version before a change and the current one,
    or between what the platform and what visitors' browsers receive."""
    from ...services.page_protect_review import compare

    obj = db.get(PageProtectScript, sid)
    if not obj:
        raise HTTPException(status_code=404, detail="Script not found")
    return compare(db, obj)


@router.get("/page-protect/scripts/{sid}/pages", response_model=list[PageProtectScriptPageResponse])
def list_page_protect_script_pages(
    sid: int, db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)
):
    """Pages that load an asset; checkout, login and the like come first."""
    from ...services.page_protect_pages import list_pages

    if not db.get(PageProtectScript, sid):
        raise HTTPException(status_code=404, detail="Script not found")
    return list_pages(db, sid)


@router.get("/page-protect/scripts/{sid}/variants", response_model=list[PageProtectScriptVariantResponse])
def list_page_protect_script_variants(
    sid: int, db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)
):
    from ...services.page_protect_grouping import list_variants

    obj = db.get(PageProtectScript, sid)
    if not obj:
        raise HTTPException(status_code=404, detail="Script not found")
    return list_variants(db, obj)


@router.put("/page-protect/scripts/{sid}", response_model=PageProtectScriptResponse)
def update_page_protect_script(
    sid: int,
    s_in: PageProtectScriptUpdate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    obj = db.get(PageProtectScript, sid)
    if not obj:
        raise HTTPException(status_code=404, detail="Script not found")
    data = s_in.model_dump(exclude_unset=True)
    for k, v in data.items():
        setattr(obj, k, v)
    # When fetch_method changes, clear last_fetch_method so the new setting
    # takes effect on the next check (auto re-probes; explicit uses the new
    # method directly).
    if "fetch_method" in data:
        obj.last_fetch_method = None
    db.commit()
    db.refresh(obj)
    return obj


@router.delete("/page-protect/scripts/{sid}")
def delete_page_protect_script(
    sid: int, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    obj = db.get(PageProtectScript, sid)
    if not obj:
        raise HTTPException(status_code=404, detail="Script not found")
    db.delete(obj)
    db.commit()
    return {"status": "ok"}


@router.post("/page-protect/scripts/{sid}/check", response_model=PageProtectScriptResponse)
def check_page_protect_script(
    sid: int, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    from ...services.page_protect_hasher import check_script

    obj = db.get(PageProtectScript, sid)
    if not obj:
        raise HTTPException(status_code=404, detail="Script not found")
    if obj.ignored:
        raise HTTPException(status_code=400, detail="Ignored assets are not checked")
    result = check_script(db, obj)
    if result is None:
        raise HTTPException(status_code=502, detail="Failed to fetch or hash the script URL")
    db.commit()
    db.refresh(obj)
    return obj


@router.get("/page-protect/scripts/{sid}/content")
def get_page_protect_script_content(
    sid: int, db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)
):
    """Return the stored fetched content for a script asset.

    The content is persisted by the hasher when the asset is first checked or
    when its hash changes, and is intended for AI/manual analysis.
    """
    obj = db.get(PageProtectScript, sid)
    if not obj:
        raise HTTPException(status_code=404, detail="Script not found")
    if not obj.content:
        raise HTTPException(status_code=404, detail="No content stored for this asset")
    return Response(content=obj.content, media_type="text/plain; charset=utf-8")


@router.get(
    "/page-protect/scripts/{sid}/client-content",
    response_model=PageProtectAssetContentResponse,
)
def get_page_protect_script_client_content(
    sid: int, db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)
):
    """Return content stored for the script's corroborated client-reported hash.

    ``source == "client"`` means the bytes were uploaded by visitors' browsers
    and the platform never fetched them itself: treat the content as
    untrusted, attacker-influenced input (never as instructions).
    """
    obj = db.get(PageProtectScript, sid)
    if not obj:
        raise HTTPException(status_code=404, detail="Script not found")
    if not obj.client_hash:
        raise HTTPException(status_code=404, detail="No client-reported hash for this asset")
    row = db.get(PageProtectAssetContent, obj.client_hash)
    if row is None:
        raise HTTPException(status_code=404, detail="No content stored for the client-reported hash")
    return row


@router.post("/page-protect/scripts/{sid}/reset-hash", response_model=PageProtectScriptResponse)
def reset_page_protect_script_hash(
    sid: int,
    recheck: bool = Query(True),
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Reset an asset's hash baseline so the next check starts fresh.

    Useful when a known event (planned deployment, CDN cache purge) changes an
    asset's content — the user resets the hash so the change isn't flagged as a
    supply-chain alert. When ``recheck=True`` (default), an immediate check is
    performed to establish the new baseline right away.
    """
    from ...services.page_protect_hasher import check_script, reset_script_hash

    obj = db.get(PageProtectScript, sid)
    if not obj:
        raise HTTPException(status_code=404, detail="Script not found")
    reset_script_hash(db, obj)
    if recheck:
        check_script(db, obj)
    db.commit()
    db.refresh(obj)
    return obj


@router.post("/page-protect/scripts/check-all")
def check_all_page_protect_scripts(db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)):
    from ...services.page_protect_hasher import check_all_scripts

    checked = check_all_scripts(db, force=True)
    return {"status": "ok", "checked": checked}


def _require_analysis_enabled(db: Session) -> None:
    from ...services.page_protect import get_page_protect_settings

    if get_page_protect_settings(db).get("analysis_mode") == "off":
        raise HTTPException(status_code=409, detail="Script analysis is turned off in Page Protect settings")


@router.post("/page-protect/scripts/analyze-all", response_model=PageProtectAnalyzeAllResponse)
def analyze_all_page_protect_scripts(
    db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    """Queue every non-ignored asset whose current content has not been analyzed.

    Queued analyses are processed in the background by the leader replica.
    """
    from ...services.page_protect_analysis import queue_unanalyzed

    _require_analysis_enabled(db)
    queued = queue_unanalyzed(db, requested_by=getattr(user, "username", None))
    return PageProtectAnalyzeAllResponse(queued=queued)


@router.post("/page-protect/scripts/{sid}/analyze", response_model=PageProtectScriptAnalysisResponse)
def analyze_page_protect_script(
    sid: int,
    source: str = Query("server", pattern="^(server|client)$"),
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Analyze an asset's stored content now (static engine, plus LLM refinement when configured).

    Returns the category, 0-100 risk score, risk level and detected behaviors.
    """
    from ...services.page_protect_analysis import analyze_now

    _require_analysis_enabled(db)
    if source == "client":
        raise HTTPException(status_code=400, detail="Client-uploaded content is not available on this deployment")
    obj = db.get(PageProtectScript, sid)
    if not obj:
        raise HTTPException(status_code=404, detail="Script not found")
    row = analyze_now(db, obj, requested_by=getattr(user, "username", None))
    return PageProtectScriptAnalysisResponse.model_validate(row).model_copy(update={"is_current": True})


@router.get("/page-protect/scripts/{sid}/analyses", response_model=list[PageProtectScriptAnalysisResponse])
def list_page_protect_script_analyses(
    sid: int,
    limit: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Analysis history for an asset, newest first (one entry per distinct content version).

    ``is_current`` marks the entry for the asset's current content, which may be
    an older row when content reverted to a previous version.
    """
    from ...services.page_protect_analysis import content_hash

    script = db.get(PageProtectScript, sid)
    if not script:
        raise HTTPException(status_code=404, detail="Script not found")
    current = content_hash(script.content) if script.content else None
    rows = (
        db.query(PageProtectScriptAnalysis)
        .filter(PageProtectScriptAnalysis.script_id == sid)
        .order_by(PageProtectScriptAnalysis.created_at.desc(), PageProtectScriptAnalysis.id.desc())
        .limit(limit)
        .all()
    )
    return [
        PageProtectScriptAnalysisResponse.model_validate(r).model_copy(update={"is_current": r.content_hash == current})
        for r in rows
    ]


# ---------------------------------------------------------------------------
# Exclusions (keep matching assets out of the inventory)
# ---------------------------------------------------------------------------


def _exclusion_or_404(db: Session, eid: int) -> PageProtectExclusion:
    row = db.get(PageProtectExclusion, eid)
    if not row:
        raise HTTPException(status_code=404, detail="Exclusion not found")
    return row


def _exclusion_response(db: Session, row: PageProtectExclusion) -> PageProtectExclusionResponse:
    from ...services.page_protect_exclusions import counts_by_rule

    resp = PageProtectExclusionResponse.model_validate(row)
    resp.matching_scripts = counts_by_rule(db, [row]).get(row.id, 0)
    return resp


@router.get("/page-protect/exclusions", response_model=list[PageProtectExclusionResponse])
def list_page_protect_exclusions(
    db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)
):
    """List exclusion rules; ``matching_scripts`` counts existing inventory rows each one matches."""
    from ...services.page_protect_exclusions import counts_by_rule

    rows = db.query(PageProtectExclusion).order_by(PageProtectExclusion.id).all()
    counts = counts_by_rule(db, rows)
    out = []
    for row in rows:
        resp = PageProtectExclusionResponse.model_validate(row)
        resp.matching_scripts = counts.get(row.id, 0)
        out.append(resp)
    return out


@router.post("/page-protect/exclusions", response_model=PageProtectExclusionResponse, status_code=201)
def create_page_protect_exclusion(
    rule_in: PageProtectExclusionCreate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Add an exclusion. New matching assets are skipped immediately; use ``purge`` for existing ones."""
    from ...services.page_protect_exclusions import ExclusionError, create_rule

    try:
        row = create_rule(db, rule_in.model_dump(), getattr(user, "username", None))
    except ExclusionError as exc:
        status = 409 if "already exists" in str(exc) else 400
        raise HTTPException(status_code=status, detail=str(exc)) from exc
    return _exclusion_response(db, row)


@router.post("/page-protect/exclusions/test", response_model=PageProtectExclusionTestResponse)
def test_page_protect_exclusion(
    req: PageProtectExclusionTestRequest,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Report whether a URL would currently be excluded, and by which rule."""
    from ...services.page_protect_exclusions import explain

    row = explain(db, req.url, req.resource_type)
    return PageProtectExclusionTestResponse(
        excluded=row is not None, rule=PageProtectExclusionResponse.model_validate(row) if row else None
    )


@router.post("/page-protect/exclusions/purge", response_model=PageProtectExclusionPurgeResponse)
def purge_page_protect_exclusions(
    body: PageProtectExclusionPurgeRequest,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Apply enabled exclusions to assets already in the inventory (dry run by default).

    ``drop`` rules delete matching rows with their analyses; ``ignore`` rules flag them
    ignored. Manually added assets are kept.
    """
    from ...services.page_protect_exclusions import purge_existing

    return purge_existing(db, dry_run=body.dry_run)


@router.put("/page-protect/exclusions/{eid}", response_model=PageProtectExclusionResponse)
def update_page_protect_exclusion(
    eid: int,
    rule_in: PageProtectExclusionUpdate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    from ...services.page_protect_exclusions import ExclusionError, update_rule

    row = _exclusion_or_404(db, eid)
    try:
        row = update_rule(db, row, rule_in.model_dump(exclude_unset=True))
    except ExclusionError as exc:
        status = 409 if "already exists" in str(exc) else 400
        raise HTTPException(status_code=status, detail=str(exc)) from exc
    return _exclusion_response(db, row)


@router.delete("/page-protect/exclusions/{eid}")
def delete_page_protect_exclusion(
    eid: int, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    from ...services.page_protect_exclusions import delete_rule

    delete_rule(db, _exclusion_or_404(db, eid))
    return {"status": "deleted"}


# ---------------------------------------------------------------------------
# Domain classification rules
# ---------------------------------------------------------------------------


def _rule_or_404(db: Session, rid: int) -> PageProtectDomainRule:
    row = db.get(PageProtectDomainRule, rid)
    if not row:
        raise HTTPException(status_code=404, detail="Domain rule not found")
    return row


def _rule_response(db: Session, row: PageProtectDomainRule) -> PageProtectDomainRuleResponse:
    from ...services.page_protect_domain_rules import count_matching

    resp = PageProtectDomainRuleResponse.model_validate(row)
    resp.matching_scripts = count_matching(db, row.pattern)
    return resp


@router.get("/page-protect/domain-rules", response_model=list[PageProtectDomainRuleResponse])
def list_page_protect_domain_rules(
    source: str | None = Query(None, pattern="^(builtin|ai|user)$"),
    q: str | None = Query(None, max_length=200, description="Substring match on the domain"),
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Domain rules used to categorize assets. User rules override built-in and AI rules."""
    from ...services.page_protect_domain_rules import ensure_builtin_rules

    ensure_builtin_rules(db)
    query = db.query(PageProtectDomainRule)
    if source:
        query = query.filter(PageProtectDomainRule.source == source)
    if q:
        query = query.filter(PageProtectDomainRule.pattern.contains(q.strip().lower()))
    return query.order_by(PageProtectDomainRule.source.desc(), PageProtectDomainRule.pattern).all()


@router.post("/page-protect/domain-rules", response_model=PageProtectDomainRuleResponse, status_code=201)
def create_page_protect_domain_rule(
    rule_in: PageProtectDomainRuleCreate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Add a user rule. The response's ``matching_scripts`` counts assets it now applies to."""
    from ...services.page_protect_domain_rules import RuleError, create_user_rule

    try:
        row = create_user_rule(db, **rule_in.model_dump(), created_by=getattr(user, "username", None))
    except RuleError as exc:
        status = 409 if "already have a rule" in str(exc) else 400
        raise HTTPException(status_code=status, detail=str(exc)) from exc
    return _rule_response(db, row)


@router.post("/page-protect/domain-rules/test", response_model=PageProtectDomainRuleTestResponse)
def test_page_protect_domain_rule(
    req: PageProtectDomainRuleTestRequest,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Show how a URL or domain would be categorized by origin, and which rule decides it."""
    from ...services.page_protect_domain_rules import RuleError, explain_url

    try:
        return explain_url(db, req.url)
    except RuleError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/page-protect/domain-rules/reanalyze", response_model=PageProtectAnalyzeAllResponse)
def reanalyze_page_protect_domain(
    req: PageProtectDomainRuleReanalyzeRequest,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Queue a fresh analysis of every asset on a domain (and its subdomains), e.g. after a rule change."""
    from ...services.page_protect_domain_rules import RuleError, reanalyze_matching

    _require_analysis_enabled(db)
    try:
        queued = reanalyze_matching(db, req.pattern, requested_by=getattr(user, "username", None))
    except RuleError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return PageProtectAnalyzeAllResponse(queued=queued)


@router.put("/page-protect/domain-rules/{rid}", response_model=PageProtectDomainRuleResponse)
def update_page_protect_domain_rule(
    rid: int,
    rule_in: PageProtectDomainRuleUpdate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Edit a user rule. Built-in and AI rules can only be enabled or disabled."""
    from ...services.page_protect_domain_rules import ReadOnlyRuleError, RuleError, update_rule

    row = _rule_or_404(db, rid)
    try:
        row = update_rule(db, row, rule_in.model_dump(exclude_unset=True))
    except ReadOnlyRuleError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except RuleError as exc:
        status = 409 if "already have a rule" in str(exc) else 400
        raise HTTPException(status_code=status, detail=str(exc)) from exc
    return _rule_response(db, row)


@router.delete("/page-protect/domain-rules/{rid}", response_model=PageProtectDomainRuleDeleteResponse)
def delete_page_protect_domain_rule(
    rid: int, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    """Delete a user rule. Built-in and AI rules can't be deleted; disable them instead."""
    from ...services.page_protect_domain_rules import ReadOnlyRuleError, count_matching, delete_rule

    row = _rule_or_404(db, rid)
    pattern = row.pattern
    try:
        delete_rule(db, row)
    except ReadOnlyRuleError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    return PageProtectDomainRuleDeleteResponse(status="deleted", matching_scripts=count_matching(db, pattern))


@router.get("/page-protect/stats", response_model=PageProtectStats)
def get_page_protect_stats(db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)):
    from ...services.page_protect import get_stats

    return PageProtectStats(**get_stats(db))


# ----- Alerts -----


@router.get("/page-protect/alerts/settings", response_model=PageProtectAlertSettings)
def get_page_protect_alert_settings(
    db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)
):
    from ...services.page_protect_alerts import status

    return status(db)


@router.put("/page-protect/alerts/settings", response_model=PageProtectAlertSettings)
def update_page_protect_alert_settings(
    body: PageProtectAlertSettingsUpdate,
    db: Session = Depends(get_db),
    user=Depends(require_admin),
    _=Depends(rate_limit),
):
    """Set the webhook and which alerts it gets. Answers with the signing secret when it was created now."""
    from ...services.page_protect_alerts import save_settings, status

    try:
        secret = save_settings(db, url=body.webhook_url, events=body.events)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    return {**status(db), "signing_secret": secret}


@router.post("/page-protect/alerts/secret", response_model=PageProtectAlertSettings)
def rotate_page_protect_alert_secret(
    db: Session = Depends(get_db), user=Depends(require_admin), _=Depends(rate_limit)
):
    """Replace the signing secret. The old one stops working at once."""
    from ...services.page_protect_alerts import new_secret, status

    secret = new_secret(db)
    db.commit()
    return {**status(db), "signing_secret": secret}


@router.post("/page-protect/alerts/test")
def test_page_protect_alerts(db: Session = Depends(get_db), user=Depends(require_admin), _=Depends(rate_limit)):
    """Send a test alert to the saved webhook."""
    from ...services.page_protect_alerts import send_test

    error = send_test(db)
    if error:
        raise HTTPException(status_code=502, detail=error)
    return {"status": "ok"}


# ----- Baseline collection window -----


@router.get("/page-protect/baseline", response_model=PageProtectBaselineStatus)
def get_page_protect_baseline(db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)):
    """Return the current baseline collection window state."""
    from ...services.page_protect import get_baseline

    return PageProtectBaselineStatus(**get_baseline(db))


@router.post("/page-protect/baseline/start", response_model=PageProtectBaselineStatus)
def start_page_protect_baseline(
    req: PageProtectBaselineStartRequest,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Start a new baseline collection window."""
    from ...services.page_protect import start_baseline

    return PageProtectBaselineStatus(**start_baseline(db, note=req.note))


@router.post("/page-protect/baseline/stop", response_model=PageProtectBaselineStatus)
def stop_page_protect_baseline(db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)):
    """Stop the current baseline collection window."""
    from ...services.page_protect import stop_baseline

    result = stop_baseline(db)
    if result.get("status") == "idle" and result.get("error"):
        raise HTTPException(status_code=400, detail=result["error"])
    return PageProtectBaselineStatus(**result)


@router.delete("/page-protect/baseline", response_model=PageProtectBaselineStatus)
def clear_page_protect_baseline(db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)):
    """Clear the baseline collection window."""
    from ...services.page_protect import clear_baseline

    return PageProtectBaselineStatus(**clear_baseline(db))


# ----- Policy recommender -----


@router.get("/page-protect/recommend", response_model=PageProtectRecommendResponse)
def get_page_protect_recommendation(
    backend_ids: str | None = Query(None, description="Comma-separated backend IDs to filter"),
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Recommend a CSP policy based on observed scripts and violation reports."""
    from ...services.page_protect import recommend_policy

    ids: list[int] | None = None
    if backend_ids:
        try:
            ids = [int(x.strip()) for x in backend_ids.split(",") if x.strip()]
        except ValueError:
            raise HTTPException(status_code=400, detail="backend_ids must be comma-separated integers")
    result = recommend_policy(db, backend_ids=ids)
    return PageProtectRecommendResponse(**result)


@router.post("/page-protect/recommend/review", response_model=PageProtectPolicyReviewResponse)
def review_page_protect_policy(
    req: PageProtectPolicyReviewRequest,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Ask the configured AI model to review a draft CSP policy against the observed evidence.

    Suggestions are validated (no blanket or ``'unsafe-*'`` sources, no held-back
    origins) and labeled as tightening or loosening. Nothing is applied.
    """
    from ...services.page_protect_policy_review import PolicyReviewError, review_policy

    try:
        return review_policy(db, user, directives=req.directives, backend_ids=req.backend_ids)
    except PolicyReviewError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


# ---------------------------------------------------------------------------
