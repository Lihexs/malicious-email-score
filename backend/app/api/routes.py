from fastapi import APIRouter, Depends

from app.analysis.service import EmailAnalysisService
from app.api.schemas import AnalyzeRequest, AnalyzeResponse
from app.core.config import get_settings

router = APIRouter()


def get_analysis_service() -> EmailAnalysisService:
    return EmailAnalysisService(get_settings())


@router.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok"}


@router.post("/v1/analyze", response_model=AnalyzeResponse)
async def analyze_email(
    request: AnalyzeRequest,
    service: EmailAnalysisService = Depends(get_analysis_service),
) -> AnalyzeResponse:
    return await service.analyze(request)
