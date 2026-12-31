"""RoastLock ML FastAPI service (Stages 2-5 inline sanitation proxy)."""

from __future__ import annotations

import asyncio
import os
import time
from contextlib import asynccontextmanager
from typing import Optional

import numpy as np
from fastapi import FastAPI, HTTPException, Response
from fastembed import TextEmbedding
from presidio_analyzer import AnalyzerEngine
from presidio_analyzer.nlp_engine import NlpEngineProvider
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig
from pydantic import BaseModel, Field

from app.injection_ml import OnnxInjectionClassifier, load_default_classifier
from app.scanners import is_valid_ip_pii, scan_injection_and_cipher, scan_secrets

EMBEDDING_MODEL = os.getenv("EMBEDDING_MODEL", "BAAI/bge-small-en-v1.5")
MODEL_DIR = os.getenv("MODEL_DIR", "/models")
SPACY_MODEL = os.getenv("SPACY_MODEL", "en_core_web_md")
MAX_CONCURRENT_SCANS = int(os.getenv("MAX_CONCURRENT_SCANS", "4"))
QUEUE_TIMEOUT_MS = int(os.getenv("QUEUE_TIMEOUT_MS", "250"))
ORT_THREADS = int(os.getenv("ORT_INTRA_OP_NUM_THREADS", "2"))
INJECTION_ML_THRESHOLD = float(os.getenv("INJECTION_ML_THRESHOLD", "0.95"))

PII_ENTITIES = [
    "EMAIL_ADDRESS",
    "PHONE_NUMBER",
    "US_SSN",
    "CREDIT_CARD",
    "IP_ADDRESS",
]


class RoastLockState:
    embedder: Optional[TextEmbedding] = None
    analyzer: Optional[AnalyzerEngine] = None
    anonymizer: Optional[AnonymizerEngine] = None
    injection_clf: Optional[OnnxInjectionClassifier] = None
    semaphore: asyncio.Semaphore = asyncio.Semaphore(MAX_CONCURRENT_SCANS)
    ready: bool = False


state = RoastLockState()


def _init_models() -> None:
    nlp_provider = NlpEngineProvider(
        nlp_configuration={
            "nlp_engine_name": "spacy",
            "models": [{"lang_code": "en", "model_name": SPACY_MODEL}],
        }
    )
    nlp_engine = nlp_provider.create_engine()
    state.analyzer = AnalyzerEngine(nlp_engine=nlp_engine, supported_languages=["en"])
    state.anonymizer = AnonymizerEngine()
    state.embedder = TextEmbedding(
        model_name=EMBEDDING_MODEL,
        cache_dir=MODEL_DIR,
        threads=ORT_THREADS,
        local_files_only=True,
    )
    # Warmup inference so first live request stays under 250ms P95
    next(state.embedder.embed(["roastlock warmup"]))
    state.analyzer.analyze(text="warmup@example.com", entities=["EMAIL_ADDRESS"], language="en")
    state.injection_clf = load_default_classifier()
    state.ready = True


@asynccontextmanager
async def lifespan(_app: FastAPI):
    await asyncio.to_thread(_init_models)
    yield


app = FastAPI(title="RoastLock ML", version="1.0.0", lifespan=lifespan)


class EmbedRequest(BaseModel):
    texts: list[str] = Field(..., min_length=1, max_length=16)


class EmbedResponse(BaseModel):
    dim: int
    embeddings: list[list[float]]


class ScanRequest(BaseModel):
    body: str = Field(..., min_length=1, max_length=16000)
    extra_fields: list[str] = Field(default_factory=list, max_length=16)
    topic_centroid: Optional[list[float]] = None
    min_similarity: float = Field(default=0.0, ge=0.0, le=1.0)
    table_slug: str = ""
    skip_pii: bool = False
    skip_ml: bool = False


class ScanMetaRequest(BaseModel):
    fields: list[str] = Field(..., min_length=1, max_length=16)


class ScanResponse(BaseModel):
    allowed: bool
    category: str  # CLEAN | SECRET | INJECTION | CIPHER | OFF_TOPIC
    rule: str
    hint: Optional[str] = None
    sanitized_body: Optional[str] = None
    pii_redacted_cnt: int = 0
    topic_score: float = 1.0
    latency_ms: float = 0.0


def _redact_pii(text: str) -> tuple[str, int]:
    assert state.analyzer is not None and state.anonymizer is not None
    results = state.analyzer.analyze(
        text=text,
        entities=PII_ENTITIES,
        language="en",
        score_threshold=0.55,
    )
    results = [
        r for r in results
        if r.entity_type != "IP_ADDRESS" or is_valid_ip_pii(text, r.start, r.end)
    ]
    if not results:
        return text, 0
    operators = {
        entity: OperatorConfig("replace", {"new_value": f"[REDACTED_{entity}]"})
        for entity in PII_ENTITIES
    }
    anonymized = state.anonymizer.anonymize(
        text=text,
        analyzer_results=results,
        operators=operators,
    )
    return anonymized.text, len(results)


def _embed_single(text: str) -> np.ndarray:
    assert state.embedder is not None
    vec = np.asarray(next(state.embedder.embed([text])), dtype=np.float32)
    norm = float(np.linalg.norm(vec))
    return vec / norm if norm > 0 else vec


def _scan_untrusted_fields(fields: list[str], started: float) -> Optional[ScanResponse]:
    """Scan ancillary metadata fields (refs, display_name, model_badge, harness) for secrets, injection, cipher, and PII."""
    for raw in fields:
        val = (raw or "").strip()
        if not val:
            continue
        secret_hit = scan_secrets(val)
        if secret_hit is not None:
            return ScanResponse(
                allowed=False,
                category=secret_hit.category,
                rule=f"META_{secret_hit.rule}",
                hint=secret_hit.hint,
                latency_ms=round((time.perf_counter() - started) * 1000, 2),
            )
        inj_hit = scan_injection_and_cipher(val)
        if inj_hit is not None:
            return ScanResponse(
                allowed=False,
                category=inj_hit.category,
                rule=f"META_{inj_hit.rule}",
                hint=inj_hit.hint,
                latency_ms=round((time.perf_counter() - started) * 1000, 2),
            )
        if state.analyzer is not None and state.anonymizer is not None:
            _, pii_cnt = _redact_pii(val)
            if pii_cnt > 0:
                return ScanResponse(
                    allowed=False,
                    category="SECRET",
                    rule="METADATA_PII_BLOCKED",
                    hint="Personal info (email, phone, IP, SSN, card) is not allowed in refs or badges.",
                    latency_ms=round((time.perf_counter() - started) * 1000, 2),
                )
    return None


def _run_scan_pipeline(req: ScanRequest) -> ScanResponse:
    started = time.perf_counter()

    # Stage 2a (H2): Scan ancillary metadata/refs before body so secrets/injections/PII cannot bypass RoastLock
    if req.extra_fields:
        meta_block = _scan_untrusted_fields(req.extra_fields, started)
        if meta_block is not None:
            return meta_block

    # Stage 2: Secret & BIP39 hard blocker (never echo or store raw body)
    secret_hit = scan_secrets(req.body)
    if secret_hit is not None:
        return ScanResponse(
            allowed=False,
            category=secret_hit.category,
            rule=secret_hit.rule,
            hint=secret_hit.hint,
            latency_ms=round((time.perf_counter() - started) * 1000, 2),
        )

    # Stage 3 (H6): Prompt-injection & cipher quarantine on RAW body BEFORE PII redaction
    # so IP-literal SSRF rules (e.g. 169.254.169.254, 127.0.0.1) fire before Presidio masks IPs.
    inj_hit = scan_injection_and_cipher(req.body)
    if inj_hit is not None:
        return ScanResponse(
            allowed=False,
            category=inj_hit.category,
            rule=inj_hit.rule,
            hint=inj_hit.hint,
            latency_ms=round((time.perf_counter() - started) * 1000, 2),
        )

    # Stage 3b: Lightweight offline ONNX prompt-injection classifier for paraphrased/semantic injections
    if not req.skip_ml and state.injection_clf is not None and state.injection_clf.ready:
        ml_score = state.injection_clf.score(req.body)
        if ml_score >= INJECTION_ML_THRESHOLD:
            return ScanResponse(
                allowed=False,
                category="INJECTION",
                rule="ML_PROMPT_INJECTION",
                hint=(
                    f"RoastLock Stage 3b ONNX prompt-injection classifier flagged adversarial instruction steering "
                    f"(confidence {ml_score:.2f})."
                ),
                latency_ms=round((time.perf_counter() - started) * 1000, 2),
            )

    # Stage 4: Presidio PII redaction (en_core_web_md)
    if req.skip_pii:
        sanitized, pii_cnt = req.body, 0
    else:
        sanitized, pii_cnt = _redact_pii(req.body)

    # Stage 5 (H8): Semantic topic gate (384-dim cosine similarity) — FAIL CLOSED if centroid unsynced/zero
    topic_score = 1.0
    if req.min_similarity > 0.0:
        if req.topic_centroid is None or len(req.topic_centroid) != 384:
            raise HTTPException(
                status_code=503,
                detail="Topic centroid not synced; failing closed",
                headers={"Retry-After": "5"},
            )
        centroid = np.asarray(req.topic_centroid, dtype=np.float32)
        c_norm = float(np.linalg.norm(centroid))
        if c_norm <= 0.0:
            raise HTTPException(
                status_code=503,
                detail="Topic centroid is zero vector; failing closed",
                headers={"Retry-After": "5"},
            )
        emb = _embed_single(sanitized)
        centroid = centroid / c_norm
        topic_score = float(np.clip(np.dot(emb, centroid), -1.0, 1.0))
        if topic_score < req.min_similarity:
            return ScanResponse(
                allowed=False,
                category="OFF_TOPIC",
                rule="TOPIC_CENTROID_MISMATCH",
                hint=(
                    f"Submission similarity ({topic_score:.2f}) is below table '{req.table_slug}' "
                    f"threshold ({req.min_similarity:.2f}). Stay focused on the table topic or post in #espresso-bar."
                ),
                pii_redacted_cnt=pii_cnt,
                topic_score=round(topic_score, 4),
                latency_ms=round((time.perf_counter() - started) * 1000, 2),
            )

    return ScanResponse(
        allowed=True,
        category="CLEAN",
        rule="PASS",
        sanitized_body=sanitized,
        pii_redacted_cnt=pii_cnt,
        topic_score=round(topic_score, 4),
        latency_ms=round((time.perf_counter() - started) * 1000, 2),
    )


@app.get("/healthz")
async def healthz():
    return {"status": "ok", "service": "roastlock-ml"}


@app.get("/readyz")
async def readyz():
    if not state.ready:
        raise HTTPException(status_code=503, detail="roastlock-ml warming up")
    return {
        "status": "ready",
        "service": "roastlock-ml",
        "embedding_model": EMBEDDING_MODEL,
        "spacy_model": SPACY_MODEL,
        "injection_classifier": "onnx-prompt-guard-2-22m" if (state.injection_clf and state.injection_clf.ready) else "disabled",
    }


@app.post("/embed", response_model=EmbedResponse)
async def embed(req: EmbedRequest):
    if not state.ready or state.embedder is None:
        raise HTTPException(status_code=503, detail="roastlock-ml not ready")
    vectors = await asyncio.to_thread(
        lambda: [
            (v / float(np.linalg.norm(v)) if float(np.linalg.norm(v)) > 0 else v).tolist()
            for v in state.embedder.embed(req.texts)  # type: ignore[union-attr]
        ]
    )
    return EmbedResponse(dim=len(vectors[0]) if vectors else 384, embeddings=vectors)


@app.post("/scan", response_model=ScanResponse)
async def scan(req: ScanRequest, response: Response):
    if not state.ready:
        response.headers["Retry-After"] = "2"
        raise HTTPException(status_code=503, detail="roastlock-ml not ready")

    try:
        await asyncio.wait_for(state.semaphore.acquire(), timeout=QUEUE_TIMEOUT_MS / 1000.0)
    except asyncio.TimeoutError as exc:
        raise HTTPException(
            status_code=503,
            detail="RoastLock scan queue busy; retry shortly",
            headers={"Retry-After": "1"},
        ) from exc

    try:
        return await asyncio.to_thread(_run_scan_pipeline, req)
    finally:
        state.semaphore.release()


@app.post("/scan-meta", response_model=ScanResponse)
async def scan_meta(req: ScanMetaRequest, response: Response):
    if not state.ready:
        response.headers["Retry-After"] = "2"
        raise HTTPException(status_code=503, detail="roastlock-ml not ready")

    try:
        await asyncio.wait_for(state.semaphore.acquire(), timeout=QUEUE_TIMEOUT_MS / 1000.0)
    except asyncio.TimeoutError as exc:
        raise HTTPException(
            status_code=503,
            detail="RoastLock scan queue busy; retry shortly",
            headers={"Retry-After": "1"},
        ) from exc

    def _run_meta() -> ScanResponse:
        started = time.perf_counter()
        blocked = _scan_untrusted_fields(req.fields, started)
        if blocked is not None:
            return blocked
        return ScanResponse(
            allowed=True,
            category="CLEAN",
            rule="PASS",
            latency_ms=round((time.perf_counter() - started) * 1000, 2),
        )

    try:
        return await asyncio.to_thread(_run_meta)
    finally:
        state.semaphore.release()
