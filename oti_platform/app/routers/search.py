from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app import models
from app.auth import get_current_user
from app.database import get_db
from app.schemas import BatchSearchRequest, SearchRequest
from app.services.indicator import detect_indicator_type, normalize_indicator
from app.services.intel_service import aggregate_external, query_local_cache
from app.services.result_formatter import (
    format_batch_item,
    format_search_response,
    normalize_cache_rows,
    normalize_external_results,
)
from app.utils import add_audit_log

router = APIRouter(prefix="/api", tags=["search"])


@router.post("/search")
def api_search(
    payload: SearchRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    user = get_current_user(request, db)
    if not user:
        raise HTTPException(status_code=401, detail="unauthorized")

    indicator = normalize_indicator(payload.indicator)
    if not indicator:
        raise HTTPException(status_code=400, detail="indicator is required")

    indicator_type = detect_indicator_type(indicator)
    if indicator_type == "unknown":
        raise HTTPException(status_code=400, detail="不支持的指标格式，请输入 IP、域名、URL 或合法 HASH")

    cache_rows = query_local_cache(db, indicator)
    cache_hit = len(cache_rows) > 0

    if cache_hit:
        results = normalize_cache_rows(cache_rows)
    else:
        external_results = aggregate_external(db, indicator, indicator_type)
        results = normalize_external_results(external_results)

    response_data = format_search_response(
        indicator=indicator,
        indicator_type=indicator_type,
        raw_results=results,
        cache_hit=cache_hit,
    )

    history = models.QueryHistory(
        user_id=user.id,
        query_text=indicator,
        query_type=indicator_type,
        result_count=response_data["result_count"],
    )
    db.add(history)

    add_audit_log(
        db,
        user.id,
        "search",
        f"查询 {indicator}，类型 {indicator_type}，返回 {response_data['result_count']} 条，缓存命中={cache_hit}",
    )
    db.commit()

    return response_data


@router.post("/batch-search")
def api_batch_search(
    payload: BatchSearchRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    user = get_current_user(request, db)
    if not user:
        raise HTTPException(status_code=401, detail="unauthorized")

    output = []

    for raw_item in payload.indicators:
        indicator = normalize_indicator(raw_item)
        if not indicator:
            continue

        indicator_type = detect_indicator_type(indicator)
        if indicator_type == "unknown":
            history = models.QueryHistory(
                user_id=user.id,
                query_text=indicator,
                query_type="unknown",
                result_count=0,
            )
            db.add(history)

            output.append(
                {
                    "indicator": indicator,
                    "indicator_type": "unknown",
                    "cache_hit": False,
                    "result_count": 0,
                    "overall_severity": "unknown",
                    "overall_severity_label": "未知",
                    "error": "不支持的指标格式",
                }
            )
            continue

        cache_rows = query_local_cache(db, indicator)
        cache_hit = len(cache_rows) > 0

        if cache_hit:
            results = normalize_cache_rows(cache_rows)
        else:
            external_results = aggregate_external(db, indicator, indicator_type)
            results = normalize_external_results(external_results)

        batch_item = format_batch_item(
            indicator=indicator,
            indicator_type=indicator_type,
            raw_results=results,
            cache_hit=cache_hit,
        )

        history = models.QueryHistory(
            user_id=user.id,
            query_text=indicator,
            query_type=indicator_type,
            result_count=batch_item["result_count"],
        )
        db.add(history)

        output.append(batch_item)

    add_audit_log(
        db,
        user.id,
        "batch_search",
        f"批量查询 {len(output)} 个指标",
    )
    db.commit()

    return {"items": output}