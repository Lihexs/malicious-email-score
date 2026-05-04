from app.analysis.analyzers.attachments import AttachmentAnalyzer
from app.api.schemas import AttachmentMeta


def test_dangerous_double_extension_scores_as_critical() -> None:
    attachments = [
        AttachmentMeta(
            filename="invoice.pdf.exe",
            mime_type="application/octet-stream",
            size=12_000,
        )
    ]

    result = AttachmentAnalyzer().analyze(attachments)

    evidence_types = {item.type for item in result.evidence}
    assert result.score == 40
    assert result.dangerous_attachment is True
    assert "dangerous_extension" in evidence_types
    assert "double_extension" in evidence_types


def test_macro_document_is_suspicious_but_not_auto_malicious() -> None:
    attachments = [
        AttachmentMeta(
            filename="quarterly-report.xlsm",
            mime_type="application/vnd.ms-excel",
            size=80_000,
        )
    ]

    result = AttachmentAnalyzer().analyze(attachments)

    assert result.score == 15
    assert result.dangerous_attachment is False
    assert [item for item in result.evidence if item.type == "macro_document"]


def test_safe_attachment_metadata_does_not_score() -> None:
    attachments = [AttachmentMeta(filename="receipt.pdf", mime_type="application/pdf", size=24_000)]

    result = AttachmentAnalyzer().analyze(attachments)

    assert result.score == 0
    assert result.evidence == []
    assert result.dangerous_attachment is False
