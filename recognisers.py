"""
Custom Presidio recognisers for India-specific PII
───────────────────────────────────────────────────
• InAadhaarRecogniser  — 12-digit Aadhaar number
• InPanRecogniser      — 10-character PAN card
• InPassportRecogniser — Indian passport (A–Z + 7 digits)
• InVoterIdRecogniser  — Voter ID (3 letters + 7 digits)
"""

from presidio_analyzer import PatternRecognizer, Pattern


class InAadhaarRecogniser(PatternRecognizer):
    """
    Aadhaar: 12 digits, optionally separated by spaces or hyphens.
    First digit must NOT be 0 or 1.
    Examples: 2345 6789 0123 | 2345-6789-0123 | 234567890123
    """

    PATTERNS = [
        Pattern(
            name="aadhaar_hyphen_space",
            regex=r"\b[2-9]\d{3}[\s\-]?\d{4}[\s\-]?\d{4}\b",
            score=0.85,
        ),
    ]
    CONTEXT = ["aadhaar", "aadhar", "uid", "uidai", "unique identification"]

    def __init__(self):
        super().__init__(
            supported_entity="IN_AADHAAR",
            patterns=self.PATTERNS,
            context=self.CONTEXT,
            supported_language="en",
        )


class InPanRecogniser(PatternRecognizer):
    """
    PAN: 5 alpha + 4 digits + 1 alpha  (e.g. ABCDE1234F)
    4th character encodes taxpayer type:
      P = individual, C = company, H = HUF, F = firm, etc.
    """

    PATTERNS = [
        Pattern(
            name="pan_standard",
            regex=r"\b[A-Z]{5}[0-9]{4}[A-Z]\b",
            score=0.85,
        ),
    ]
    CONTEXT = ["pan", "permanent account number", "income tax", "it pan"]

    def __init__(self):
        super().__init__(
            supported_entity="IN_PAN",
            patterns=self.PATTERNS,
            context=self.CONTEXT,
            supported_language="en",
        )


class InPassportRecogniser(PatternRecognizer):
    """
    Indian Passport: 1 letter + 7 digits (e.g. A1234567)
    """

    PATTERNS = [
        Pattern(
            name="passport_standard",
            regex=r"\b[A-PR-WY][0-9]{7}\b",
            score=0.75,
        ),
    ]
    CONTEXT = ["passport", "passport number", "travel document"]

    def __init__(self):
        super().__init__(
            supported_entity="IN_PASSPORT",
            patterns=self.PATTERNS,
            context=self.CONTEXT,
            supported_language="en",
        )


class InVoterIdRecogniser(PatternRecognizer):
    """
    Voter ID (EPIC): 3 letters + 7 digits (e.g. ABC1234567)
    """

    PATTERNS = [
        Pattern(
            name="voter_id_standard",
            regex=r"\b[A-Z]{3}[0-9]{7}\b",
            score=0.75,
        ),
    ]
    CONTEXT = ["voter id", "voter card", "epic", "election commission"]

    def __init__(self):
        super().__init__(
            supported_entity="IN_VOTER_ID",
            patterns=self.PATTERNS,
            context=self.CONTEXT,
            supported_language="en",
        )
