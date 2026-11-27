"""The web API and dashboard."""
import hmac
from pathlib import Path, PurePosixPath

from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, UploadFile
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from sentinelai import __version__
from sentinelai.config import Settings
from sentinelai.copilot.assistant import MAX_QUESTION_LENGTH, Answer, Copilot
from sentinelai.copilot.providers import build_provider
from sentinelai.engine import scan_files
from sentinelai.files import MAX_FILE_BYTES, InputError, decode, is_supported, load_zip
from sentinelai.models import ScanResult, SourceFile
from sentinelai.reports import FORMATS
from sentinelai.scanners.dependencies import OsvClient
from sentinelai.security import SecurityMiddleware
from sentinelai.storage import ScanStore

STATIC_FOLDER = Path(__file__).parent / "static"
MAX_UPLOAD_BYTES = 10_000_000
# Extra room for JSON escaping and multipart headers.
MAX_BODY_BYTES = MAX_UPLOAD_BYTES + 1_000_000


class CodeRequest(BaseModel):
    filename: str = Field(min_length=1, max_length=200)
    code: str = Field(min_length=1, max_length=MAX_FILE_BYTES)


class QuestionRequest(BaseModel):
    question: str = Field(min_length=1, max_length=MAX_QUESTION_LENGTH)


def create_app(
    settings: Settings | None = None,
    copilot: Copilot | None = None,
    osv_client: OsvClient | None = None,
) -> FastAPI:
    settings = settings or Settings.from_env()
    copilot = copilot or Copilot(build_provider(settings))
    if osv_client is None and settings.check_dependencies:
        osv_client = OsvClient()
    store = ScanStore(settings.database_path)

    def require_api_key(x_api_key: str = Header(default="")):
        if settings.api_key and not hmac.compare_digest(
            x_api_key.encode(), settings.api_key.encode()
        ):
            raise HTTPException(401, "A valid API key is required")

    def load_scan(scan_id: str) -> ScanResult:
        result = store.get(scan_id)
        if result is None:
            raise HTTPException(404, "Scan not found")
        return result

    def run_scan(files: list[SourceFile], name: str, warnings: list[str]) -> ScanResult:
        result = scan_files(files, name, warnings, osv_client)
        store.save(result)
        return result

    api = APIRouter(prefix="/api", dependencies=[Depends(require_api_key)])

    # These handlers are plain functions, so FastAPI runs them in a thread pool and a long
    # scan does not block other requests.
    @api.post("/scans/code", status_code=201)
    def scan_code(request: CodeRequest) -> ScanResult:
        if not is_supported(request.filename):
            raise HTTPException(422, "This file type is not supported")
        source = SourceFile(path=request.filename, content=request.code)
        return run_scan([source], request.filename, [])

    @api.post("/scans/upload", status_code=201)
    def scan_upload(file: UploadFile) -> ScanResult:
        name = PurePosixPath((file.filename or "upload").replace("\\", "/")).name[:200]
        data = file.file.read(MAX_UPLOAD_BYTES + 1)
        if len(data) > MAX_UPLOAD_BYTES:
            raise HTTPException(413, "The file is larger than 10 MB")
        if name.lower().endswith(".zip"):
            try:
                files, warnings = load_zip(data)
            except InputError as error:
                raise HTTPException(422, str(error)) from error
        else:
            text = decode(data)
            if text is None or not is_supported(name) or len(data) > MAX_FILE_BYTES:
                raise HTTPException(422, "Upload a zip file or a text source file under 1 MB")
            files, warnings = [SourceFile(path=name, content=text)], []
        if not files:
            raise HTTPException(422, "No supported source files were found")
        return run_scan(files, name, warnings)

    @api.get("/scans")
    def list_scans() -> list[dict]:
        return store.recent()

    @api.get("/scans/{scan_id}")
    def get_scan(scan_id: str) -> ScanResult:
        return load_scan(scan_id)

    @api.delete("/scans/{scan_id}", status_code=204)
    def delete_scan(scan_id: str) -> None:
        if not store.delete(scan_id):
            raise HTTPException(404, "Scan not found")

    @api.get("/scans/{scan_id}/report")
    def report(scan_id: str, format: str = "md") -> Response:
        if format not in FORMATS:
            raise HTTPException(422, "Format must be md, sarif or json")
        result = load_scan(scan_id)
        build, extension, content_type = FORMATS[format]
        disposition = f'attachment; filename="sentinelai-{result.id}.{extension}"'
        return Response(
            build(result),
            media_type=content_type,
            headers={"Content-Disposition": disposition},
        )

    @api.post("/scans/{scan_id}/findings/{finding_id}/explain")
    def explain(scan_id: str, finding_id: str) -> Answer:
        result = load_scan(scan_id)
        finding = next((f for f in result.findings if f.id == finding_id), None)
        if finding is None:
            raise HTTPException(404, "Finding not found")
        return copilot.explain(finding)

    @api.post("/scans/{scan_id}/ask")
    def ask(scan_id: str, request: QuestionRequest) -> Answer:
        return copilot.ask(load_scan(scan_id), request.question)

    app = FastAPI(title="SentinelAI", version=__version__, docs_url=None, redoc_url=None)
    app.add_middleware(SecurityMiddleware, max_body_bytes=MAX_BODY_BYTES)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(settings.allowed_hosts))
    app.include_router(api)

    @app.get("/health")
    def health() -> dict:
        return {
            "status": "ok",
            "version": __version__,
            "copilot": copilot.mode,
            "auth_required": bool(settings.api_key),
        }

    @app.get("/")
    def dashboard() -> FileResponse:
        return FileResponse(STATIC_FOLDER / "index.html")

    app.mount("/static", StaticFiles(directory=STATIC_FOLDER), name="static")
    return app
