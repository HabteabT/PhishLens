"""HTTP API and the local web interface."""

from __future__ import annotations

import time
from collections import defaultdict, deque

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from phishlens import __version__
from phishlens.config import Settings, configure_logging, load_settings
from phishlens.examples import EXAMPLES
from phishlens.labcapture import fictional_capture
from phishlens.models import AnalysisResult
from phishlens.network import InvestigationReport, investigate
from phishlens.pipeline import Pipeline
from phishlens.training import append_example


class AnalyzeRequest(BaseModel):
    content: str = Field(max_length=20000)
    input_kind: str = "auto"
    remember: bool = False
    live: bool = False


class SampleCaptureRequest(BaseModel):
    content: str = Field(default="", max_length=20000)


class TrainRequest(BaseModel):
    content: str = Field(max_length=20000)
    label: str


class RateLimiter:
    def __init__(self, per_minute: int) -> None:
        self.per_minute = per_minute
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str) -> None:
        if self.per_minute <= 0:
            return
        now = time.monotonic()
        window = self._hits[key]
        while window and now - window[0] > 60:
            window.popleft()
        if len(window) >= self.per_minute:
            raise HTTPException(status_code=429, detail="Too many checks from this address. Wait a minute and try again.")
        window.append(now)


def create_app(settings: Settings | None = None) -> FastAPI:
    configure_logging()
    active = settings if settings is not None else load_settings()
    pipeline = Pipeline(active)
    limiter = RateLimiter(active.rate_limit_per_minute)
    app = FastAPI(
        title="PhishLens",
        version=__version__,
        description="Decision-support checks for suspicious links, emails, messages, and lab captures.",
    )

    def limit(request: Request) -> None:
        host = request.client.host if request.client else "unknown"
        limiter.check(host)

    @app.middleware("http")
    async def privacy_headers(request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/api/health")
    def health() -> dict:
        return {"status": "ok"}

    @app.get("/api/meta")
    def meta() -> dict:
        return pipeline.meta()

    @app.get("/api/examples")
    def examples() -> dict:
        return {
            "note": "Fictional samples for trying the tool. They are not live attacks.",
            "examples": EXAMPLES,
        }

    @app.post("/api/analyze", response_model=AnalysisResult)
    def analyze(body: AnalyzeRequest, request: Request) -> AnalysisResult:
        limit(request)
        if body.input_kind not in {"auto", "url", "email", "message"}:
            raise HTTPException(status_code=400, detail="Choose auto, link, email, or message.")
        try:
            return pipeline.analyze(body.content, body.input_kind, body.remember, body.live)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/capture", response_model=InvestigationReport)
    async def capture(
        request: Request,
        file: UploadFile = File(...),
        content: str = Form(""),
    ) -> InvestigationReport:
        limit(request)
        blob = await file.read(8 * 1024 * 1024 + 1)
        try:
            return await run_in_threadpool(
                investigate, blob, content, pipeline, file.filename or "capture"
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/train")
    def train(body: TrainRequest, request: Request) -> dict:
        limit(request)
        if not active.allow_training:
            raise HTTPException(
                status_code=403,
                detail="Training is off. Set PHISHLENS_ALLOW_TRAINING to save a labeled example.",
            )
        try:
            count = append_example(active.training_path, body.content, body.label.strip().lower())
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"saved": True, "count": count}

    @app.post("/api/capture/sample", response_model=InvestigationReport)
    async def capture_sample(body: SampleCaptureRequest, request: Request) -> InvestigationReport:
        limit(request)
        try:
            return await run_in_threadpool(
                investigate,
                fictional_capture(),
                body.content,
                pipeline,
                "fictional-lab.pcap",
                fictional=True,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    if active.web_dir.is_dir():
        app.mount("/", StaticFiles(directory=str(active.web_dir), html=True), name="web")
    return app


app = create_app()
