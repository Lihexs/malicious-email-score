from pathlib import PurePath

from app.analysis.enums import EvidenceCategory, Severity
from app.analysis.evidence import EvidenceBuilder
from app.analysis.models import AnalyzerResult
from app.analysis.scoring import ATTACHMENTS_CAP
from app.api.schemas import AttachmentMeta

DANGEROUS_EXTENSIONS = {".exe", ".scr", ".js", ".vbs", ".bat", ".cmd", ".ps1", ".jar", ".msi"}
MACRO_EXTENSIONS = {".docm", ".xlsm", ".pptm"}
ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".iso"}
EVIDENCE = EvidenceBuilder(EvidenceCategory.ATTACHMENTS)


AttachmentAnalysis = AnalyzerResult


class AttachmentAnalyzer:
    def analyze(self, attachments: list[AttachmentMeta]) -> AnalyzerResult:
        score = 0
        dangerous_attachment = False
        evidence = []

        for attachment in attachments:
            result = self.analyze_one(attachment)
            score += result.score
            evidence.extend(result.evidence)
            dangerous_attachment = dangerous_attachment or result.dangerous_attachment

        return AnalyzerResult(
            score=min(score, ATTACHMENTS_CAP),
            evidence=evidence,
            dangerous_attachment=dangerous_attachment,
        )

    def analyze_one(self, attachment: AttachmentMeta) -> AnalyzerResult:
        suffixes = [suffix.lower() for suffix in PurePath(attachment.filename).suffixes]
        final_suffix = suffixes[-1] if suffixes else ""
        score = 0
        dangerous_attachment = False
        evidence = []

        if final_suffix in DANGEROUS_EXTENSIONS:
            score += 30
            dangerous_attachment = True
            evidence.append(
                EVIDENCE.create(
                    signal_type="dangerous_extension",
                    severity=Severity.CRITICAL,
                    points=30,
                    message="An attachment has an executable or script extension.",
                    details={"filename": attachment.filename, "extension": final_suffix},
                )
            )

        if len(suffixes) >= 2 and final_suffix in DANGEROUS_EXTENSIONS:
            score += 10
            dangerous_attachment = True
            evidence.append(
                EVIDENCE.create(
                    signal_type="double_extension",
                    severity=Severity.CRITICAL,
                    points=10,
                    message="An attachment uses a double extension to hide an executable file.",
                    details={"filename": attachment.filename, "suffixes": suffixes},
                )
            )

        if final_suffix in MACRO_EXTENSIONS:
            score += 15
            evidence.append(
                EVIDENCE.create(
                    signal_type="macro_document",
                    severity=Severity.HIGH,
                    points=15,
                    message="An attachment is a macro-enabled Office document.",
                    details={"filename": attachment.filename, "extension": final_suffix},
                )
            )

        if final_suffix in ARCHIVE_EXTENSIONS:
            score += 6
            evidence.append(
                EVIDENCE.create(
                    signal_type="archive_attachment",
                    severity=Severity.MEDIUM,
                    points=6,
                    message="An attachment is an archive and should be opened carefully.",
                    details={"filename": attachment.filename, "extension": final_suffix},
                )
            )

        if attachment.size > 15_000_000:
            score += 3
            evidence.append(
                EVIDENCE.create(
                    signal_type="large_attachment",
                    severity=Severity.LOW,
                    points=3,
                    message="An attachment is unusually large for an email security prompt.",
                    details={"filename": attachment.filename, "size": attachment.size},
                )
            )

        return AnalyzerResult(
            score=min(score, ATTACHMENTS_CAP),
            evidence=evidence,
            dangerous_attachment=dangerous_attachment,
        )


def analyze_attachments(attachments: list[AttachmentMeta]) -> AnalyzerResult:
    return AttachmentAnalyzer().analyze(attachments)


def analyze_attachment(attachment: AttachmentMeta) -> AnalyzerResult:
    return AttachmentAnalyzer().analyze_one(attachment)
