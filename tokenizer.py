"""
Data Tokenization System (Hybrid: Regex + Presidio NER)

Identifies and replaces sensitive information with tokens to protect privacy.
Uses a two-pass approach:
  1. High-precision regex patterns for structured data (SSNs, credit cards, etc.)
  2. Presidio NER for free-form PII (names, addresses, organizations, etc.)

Usage:
    # Tokenize
    python tokenizer.py input.txt -o output.txt
    python tokenizer.py input.txt --json
    echo "Call me at 555-123-4567" | python tokenizer.py -

    # Detokenize
    python tokenizer.py detokenize tokenized.txt --mapping-file mapping.json

    # Batch mode
    python tokenizer.py batch file1.txt file2.txt dir/ -o output_dir/

    # Regex-only mode (skip Presidio)
    python tokenizer.py input.txt --json --no-ner

    # Only detect specific categories
    python tokenizer.py input.txt --json --entities PASSWORD,EMAIL,NER_PERSON

    # Allowlist (don't tokenize specific values)
    python tokenizer.py input.txt --json --allowlist "Microsoft" "Google"

    # As a module
    from tokenizer import Tokenizer
    t = Tokenizer()
    result = t.tokenize("My SSN is 123-45-6789")
    print(result.tokenized_text)
    print(result.mapping)
    print(result.summary())
"""

import re
import json
import sys
import os
import glob as globmod
import argparse
from dataclasses import dataclass, field
from collections import OrderedDict
from pathlib import Path

# ---------------------------------------------------------------------------
# Presidio (optional)
# ---------------------------------------------------------------------------

try:
    from presidio_analyzer import AnalyzerEngine
    _analyzer = AnalyzerEngine()
    _PRESIDIO_AVAILABLE = True
except (ImportError, Exception):
    _PRESIDIO_AVAILABLE = False
    _analyzer = None


# ---------------------------------------------------------------------------
# Pattern definitions
# ---------------------------------------------------------------------------

_PATTERNS: list[tuple[str, str, re.Pattern]] = []


def _p(category: str, label: str, pattern: str, flags: int = 0) -> None:
    _PATTERNS.append((category, label, re.compile(pattern, flags)))


# --- Government Identifiers -----------------------------------------------
_p("SSN", "Social Security Number",
   r"\b\d{3}-\d{2}-\d{4}\b")
_p("SSN", "Social Security Number (no dashes)",
   r"(?i)(?:ssn|social\s*security)[# .:]*\s*(\d{9})")

# --- Financial Information -------------------------------------------------
_p("CREDIT_CARD", "Credit Card (spaced)",
   r"\b(?:\d{4}[- ]){3}\d{4}\b")
_p("CREDIT_CARD", "Credit Card (contiguous 16)",
   r"(?<!\d)\d{16}(?!\d)")
_p("CREDIT_CARD", "AMEX (spaced)",
   r"\b\d{4}[- ]\d{6}[- ]\d{5}\b")
_p("CREDIT_CARD", "AMEX (contiguous 15)",
   r"(?<!\d)\d{15}(?!\d)")
_p("IBAN", "IBAN",
   r"\b[A-Z]{2}\d{2}[A-Z0-9]{4}\d{7}(?:[A-Z0-9]{0,18})\b")
_p("SWIFT", "SWIFT/BIC",
   r"\b[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?\b")
_p("ROUTING_NUM", "Routing Number",
   r"(?i)(?:routing[# .:]*)\b(\d{9})\b")
_p("BANK_ACCOUNT", "Bank Account Number",
   r"(?i)(?:account[# .:]*)\b(\d{8,17})\b")
_p("CRYPTO_WALLET", "Cryptocurrency Wallet",
   r"\b(?:0x[a-fA-F0-9]{40}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-zA-HJ-NP-Z0-9]{25,39})\b")

# --- Contact Information ---------------------------------------------------
_p("EMAIL", "Email Address",
   r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_p("PHONE", "Phone Number",
   r"(?<!\d)(?:\+\d{1,3}[- ]?)?\(?\d{3}\)?[- ]?\d{3}[- ]?\d{4}(?!\d)")
_p("ADDRESS", "Physical Address",
   r"\b\d{1,6}\s+[A-Z][a-zA-Z]+(?:\s+[A-Z][a-zA-Z]+)*\s+(?:St(?:reet)?|Ave(?:nue)?|Blvd|Boulevard|Dr(?:ive)?|Ln|Lane|Rd|Road|Way|Ct|Court|Pl(?:ace)?|Cir(?:cle)?|Pkwy|Parkway|Ter(?:race)?|Hwy|Highway)\.?(?:\s*(?:#|Apt\.?|Suite|Ste\.?|Unit)\s*\w+)?\b",
   re.IGNORECASE)
_p("PO_BOX", "P.O. Box",
   r"(?i)\bP\.?\s*O\.?\s*Box\s+\d+\b")

# --- IP / MAC Addresses ----------------------------------------------------
_p("IPV4", "IPv4 Address",
   r"\b(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")
_p("IPV6", "IPv6 Address",
   r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b")
_p("MAC", "MAC Address",
   r"\b[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}\b")

# --- Dates of Birth --------------------------------------------------------
_p("DOB", "Date of Birth",
   r"(?i)(?:(?:date\s*of\s*birth|dob|born|birthday|birth\s*date)[:\s]*)"
   r"(\d{1,2}[/\-\.]\d{1,2}[/\-\.]\d{2,4}"
   r"|(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|"
   r"Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|"
   r"Dec(?:ember)?)\s+\d{1,2},?\s+\d{2,4})")

# --- Medical ---------------------------------------------------------------
_p("MRN", "Medical Record Number",
   r"(?i)(?:MRN|medical\s*record)[# .:]*\s*([A-Z0-9\-]{4,20})")
_p("INSURANCE_ID", "Health Insurance ID",
   r"(?i)(?:insurance\s*(?:id|#|number|no|policy)|policy\s*(?:id|#|number|no))[# .:]*\s*([A-Z0-9\-]{4,20})")
_p("PRESCRIPTION", "Prescription Number",
   r"(?i)(?:prescription|Rx)[# .:]*\s*([A-Z0-9\-]{4,20})")
_p("MEDICARE", "Medicare/Medicaid Number",
   r"(?i)(?:medicare|medicaid)[# .:]*\s*([A-Z0-9\-]{4,20})")

# --- Account / System Info -------------------------------------------------
_p("API_KEY", "API Key",
   r"(?i)(?:api[_ ]?key|token|secret)[:\s]*['\"]?([A-Za-z0-9_\-]{20,})['\"]?")
_p("PASSWORD", "Password",
   r"(?i)(?:password|passwd|pwd|passcode|pass\s*phrase|pin\s*code)"
   r"(?:\s+(?:is|was|are|were|will\s+be|should\s+be|set\s+to|changed\s+to|reset\s+to))?\s*[:\s]*['\"]?(\S{4,})['\"]?")
_p("USERNAME", "Username (@mention)",
   r"(?<!\w)@[A-Za-z0-9_]{2,30}(?!\w)")
_p("ACCOUNT_ID", "Account/Customer/Employee ID",
   r"(?i)(?:account|customer|employee|student|member|patient)[_ ]?(?:id|#|number|no)[:\s]*([A-Z0-9\-]{4,20})")

# --- Vehicle / Property ----------------------------------------------------
_p("VIN", "Vehicle Identification Number",
   r"\b[A-HJ-NPR-Z0-9]{17}\b")
_p("LICENSE_PLATE", "License Plate",
   r"(?i)(?:license\s*plate|plate\s*(?:#|number|no)|tag\s*(?:#|number|no))[# .:]*\s*([A-Z0-9\- ]{4,10})")
_p("GPS", "GPS Coordinates",
   r"(?<!\d)[-+]?\d{1,3}\.\d{4,},\s*[-+]?\d{1,3}\.\d{4,}(?!\d)")

# --- Personal Names (heuristic) --------------------------------------------
_p("NAME", "Personal Name",
   r"(?:(?:Name|Patient|Client|Customer|Applicant)\s*:\s*|"
   r"(?:Mr|Mrs|Ms|Dr|Prof)\.?\s+)"
   r"([A-Z][a-z]{2,}(?:[ \t]+[A-Z]\.)*(?:[ \t]+[A-Z][a-z]{2,})+)")

# --- Passport / Driver's License (contextual) ------------------------------
_p("PASSPORT", "Passport Number",
   r"(?i)(?:passport)[# .:]*\s*([A-Z0-9]{6,9})")
_p("DRIVERS_LICENSE", "Driver's License",
   r"(?i)(?:driver'?s?\s*license\s*(?:#|number|no)?|DL\s*#)[# .:]*\s*([A-Z0-9\-]{5,15})")
_p("TIN", "Tax ID / EIN",
   r"(?i)(?:TIN|EIN|tax\s*id)[# .:]*\s*(\d{2}-?\d{7})")

# --- Session / Cookie / URL tokens ----------------------------------------
_p("SESSION_ID", "Session ID",
   r"(?i)(?:session[_ ]?id|sess)[:\s=]*([A-Za-z0-9_\-]{16,})")


# ---------------------------------------------------------------------------
# Presidio entity type -> tokenizer category mapping
# ---------------------------------------------------------------------------

_PRESIDIO_ENTITY_MAP = {
    "PERSON": "NER_PERSON",
    "ORGANIZATION": "NER_ORG",
    "LOCATION": "NER_LOCATION",
    "NRP": "NER_NRP",
    "DATE_TIME": "NER_DATE",
    "PHONE_NUMBER": "PHONE",
    "EMAIL_ADDRESS": "EMAIL",
    "CREDIT_CARD": "CREDIT_CARD",
    "IBAN_CODE": "IBAN",
    "US_SSN": "SSN",
    "US_DRIVER_LICENSE": "DRIVERS_LICENSE",
    "US_PASSPORT": "PASSPORT",
    "IP_ADDRESS": "IPV4",
    "MEDICAL_LICENSE": "NER_MEDICAL",
    "URL": "NER_URL",
    "US_BANK_NUMBER": "BANK_ACCOUNT",
    "US_ITIN": "TIN",
    "CRYPTO": "CRYPTO_WALLET",
}

# ---------------------------------------------------------------------------
# Human-readable category labels
# ---------------------------------------------------------------------------

_CATEGORY_LABELS = {
    "SSN": "SSN",
    "CREDIT_CARD": "Credit Card",
    "IBAN": "IBAN",
    "SWIFT": "SWIFT/BIC",
    "ROUTING_NUM": "Routing Number",
    "BANK_ACCOUNT": "Bank Account",
    "CRYPTO_WALLET": "Crypto Wallet",
    "EMAIL": "Email",
    "PHONE": "Phone",
    "ADDRESS": "Address",
    "PO_BOX": "P.O. Box",
    "IPV4": "IPv4",
    "IPV6": "IPv6",
    "MAC": "MAC Address",
    "DOB": "Date of Birth",
    "MRN": "Medical Record",
    "INSURANCE_ID": "Insurance ID",
    "PRESCRIPTION": "Prescription",
    "MEDICARE": "Medicare/Medicaid",
    "API_KEY": "API Key",
    "PASSWORD": "Password",
    "USERNAME": "Username",
    "ACCOUNT_ID": "Account ID",
    "VIN": "VIN",
    "LICENSE_PLATE": "License Plate",
    "GPS": "GPS Coordinates",
    "NAME": "Name",
    "PASSPORT": "Passport",
    "DRIVERS_LICENSE": "Driver's License",
    "TIN": "Tax ID",
    "SESSION_ID": "Session ID",
    "NER_PERSON": "Person (NER)",
    "NER_ORG": "Organization (NER)",
    "NER_LOCATION": "Location (NER)",
    "NER_NRP": "Nationality/Group (NER)",
    "NER_DATE": "Date (NER)",
    "NER_URL": "URL (NER)",
    "NER_MEDICAL": "Medical License (NER)",
}


# ---------------------------------------------------------------------------
# Result dataclass
# ---------------------------------------------------------------------------

@dataclass
class TokenizationResult:
    tokenized_text: str
    mapping: OrderedDict  # token -> original value
    category_counts: dict[str, int] = field(default_factory=dict)
    scores: dict[str, float] = field(default_factory=dict)  # token -> confidence

    def _label(self, category: str) -> str:
        return _CATEGORY_LABELS.get(category, category.replace("_", " ").title())

    def summary(self) -> str:
        if not self.category_counts:
            return "No sensitive information detected."
        parts = []
        for cat, count in sorted(self.category_counts.items()):
            label = self._label(cat)
            parts.append(f"{count} {label}{'s' if count != 1 else ''}")
        return "Tokenized " + ", ".join(parts) + "."

    def detokenize(self) -> str:
        """Restore the original text by replacing tokens with original values."""
        text = self.tokenized_text
        if text.startswith("[TOKENIZED] "):
            text = text[len("[TOKENIZED] "):]
        for token in sorted(self.mapping, key=len, reverse=True):
            text = text.replace(token, self.mapping[token])
        return text

    def detokenize_selective(self, tokens: list[str]) -> str:
        """Restore only specific tokens, keeping the rest redacted."""
        text = self.tokenized_text
        if text.startswith("[TOKENIZED] "):
            text = text[len("[TOKENIZED] "):]
        for token in sorted(tokens, key=len, reverse=True):
            if token in self.mapping:
                text = text.replace(token, self.mapping[token])
        return text

    def to_dict(self) -> dict:
        d = {
            "tokenized_data": self.tokenized_text,
            "token_mapping": dict(self.mapping),
            "summary": self.summary(),
            "category_counts": self.category_counts,
        }
        if self.scores:
            d["confidence_scores"] = self.scores
        return d


# ---------------------------------------------------------------------------
# Tokenizer
# ---------------------------------------------------------------------------

class Tokenizer:
    """Stateful tokenizer that assigns unique tokens to sensitive values."""

    def __init__(
        self,
        extra_patterns: list[tuple[str, str]] | None = None,
        use_ner: bool = True,
        ner_score_threshold: float = 0.35,
        entities: set[str] | None = None,
        allowlist: set[str] | None = None,
    ):
        """
        Args:
            extra_patterns: optional list of (category, regex_string) to add.
            use_ner: enable Presidio NER second pass.
            ner_score_threshold: minimum Presidio confidence score (0.0-1.0).
            entities: if set, only detect these categories (e.g. {"PASSWORD", "EMAIL"}).
            allowlist: values to never tokenize (e.g. {"Microsoft", "Google"}).
        """
        self.patterns = list(_PATTERNS)
        if extra_patterns:
            for cat, pat in extra_patterns:
                self.patterns.append((cat.upper(), cat, re.compile(pat)))

        self.use_ner = use_ner and _PRESIDIO_AVAILABLE
        self.ner_score_threshold = ner_score_threshold
        self.entities = {e.upper() for e in entities} if entities else None
        self.allowlist = {v.lower() for v in allowlist} if allowlist else set()

    def _is_allowed(self, value: str) -> bool:
        return value.lower() in self.allowlist

    def _category_enabled(self, category: str) -> bool:
        if self.entities is None:
            return True
        return category.upper() in self.entities

    # ---- Private: Presidio NER pass ----------------------------------------

    def _run_ner(
        self, text: str, occupied_spans: list[tuple[int, int]]
    ) -> list[tuple[int, int, str, str, float]]:
        """Run Presidio over text, skipping spans already claimed by regex.

        Returns list of (start, end, category, value, score) tuples.
        """
        if not self.use_ner or _analyzer is None:
            return []

        results = _analyzer.analyze(
            text=text,
            language="en",
            score_threshold=self.ner_score_threshold,
        )

        ner_hits: list[tuple[int, int, str, str, float]] = []
        for r in results:
            start, end = r.start, r.end
            value = text[start:end].strip()

            if len(value) < 2:
                continue

            if any(s < end and e > start for s, e in occupied_spans):
                continue

            category = _PRESIDIO_ENTITY_MAP.get(r.entity_type)
            if category is None:
                category = f"NER_{r.entity_type}"

            if not self._category_enabled(category):
                continue

            if self._is_allowed(value):
                continue

            ner_hits.append((start, end, category, value, r.score))

        return ner_hits

    # ---- Public API --------------------------------------------------------

    def tokenize(self, text: str) -> TokenizationResult:
        mapping: OrderedDict[str, str] = OrderedDict()
        value_to_token: dict[str, str] = {}
        category_counters: dict[str, int] = {}
        category_counts: dict[str, int] = {}
        scores: dict[str, float] = {}

        replacements: list[tuple[int, int, str]] = []

        # ----- Pass 1: Regex -----
        for category, _label, regex in self.patterns:
            if not self._category_enabled(category):
                continue

            for m in regex.finditer(text):
                if m.lastindex and m.lastindex >= 1:
                    value = m.group(1)
                    start, end = m.start(1), m.end(1)
                else:
                    value = m.group(0)
                    start, end = m.start(), m.end()

                if self._is_allowed(value):
                    continue

                if any(s < end and e > start for s, e, _ in replacements):
                    continue

                if value in value_to_token:
                    token = value_to_token[value]
                else:
                    category_counters.setdefault(category, 0)
                    category_counters[category] += 1
                    n = category_counters[category]
                    token = f"TOKEN_{category}_{n}"
                    value_to_token[value] = token
                    mapping[token] = value
                    scores[token] = 1.0  # regex = full confidence
                    category_counts.setdefault(category, 0)

                category_counts[category] = category_counters[category]
                replacements.append((start, end, token))

        # ----- Pass 2: Presidio NER -----
        occupied_spans = [(s, e) for s, e, _ in replacements]
        ner_hits = self._run_ner(text, occupied_spans)

        for start, end, category, value, score in ner_hits:
            if any(s < end and e > start for s, e, _ in replacements):
                continue

            if value in value_to_token:
                token = value_to_token[value]
            else:
                category_counters.setdefault(category, 0)
                category_counters[category] += 1
                n = category_counters[category]
                token = f"TOKEN_{category}_{n}"
                value_to_token[value] = token
                mapping[token] = value
                scores[token] = round(score, 3)
                category_counts.setdefault(category, 0)

            category_counts[category] = category_counters[category]
            replacements.append((start, end, token))

        # Apply replacements from end to start so indices stay valid
        replacements.sort(key=lambda r: r[0], reverse=True)
        result_text = text
        for start, end, token in replacements:
            result_text = result_text[:start] + token + result_text[end:]

        if replacements:
            result_text = "[TOKENIZED] " + result_text

        return TokenizationResult(
            tokenized_text=result_text,
            mapping=mapping,
            category_counts=category_counts,
            scores=scores,
        )


# ---------------------------------------------------------------------------
# Detokenize from files
# ---------------------------------------------------------------------------

def detokenize_from_files(tokenized_path: str, mapping_path: str) -> str:
    """Read a tokenized file and a mapping JSON, return the original text."""
    with open(tokenized_path, "r", encoding="utf-8") as f:
        text = f.read()
    with open(mapping_path, "r", encoding="utf-8") as f:
        mapping = json.load(f)

    if text.startswith("[TOKENIZED] "):
        text = text[len("[TOKENIZED] "):]

    for token in sorted(mapping, key=len, reverse=True):
        text = text.replace(token, mapping[token])
    return text


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _format_plain(result: TokenizationResult) -> str:
    lines = []
    lines.append("=" * 60)
    lines.append("TOKENIZED DATA")
    lines.append("=" * 60)
    lines.append(result.tokenized_text)
    lines.append("")
    lines.append("=" * 60)
    lines.append("TOKEN MAPPING  (store securely)")
    lines.append("=" * 60)
    for token, value in result.mapping.items():
        score_str = f"  (confidence: {result.scores[token]:.2f})" if token in result.scores else ""
        lines.append(f"  {token}: {value}{score_str}")
    lines.append("")
    lines.append("=" * 60)
    lines.append("SUMMARY")
    lines.append("=" * 60)
    lines.append(result.summary())
    if _PRESIDIO_AVAILABLE:
        lines.append("(Presidio NER: enabled)")
    else:
        lines.append("(Presidio NER: not available — regex only)")
    return "\n".join(lines)


def _collect_files(paths: list[str]) -> list[str]:
    """Expand a list of file paths and directories into a flat file list."""
    files = []
    for p in paths:
        if os.path.isdir(p):
            for ext in ("*.txt", "*.csv", "*.json", "*.log", "*.md", "*.xml", "*.html", "*.yaml", "*.yml"):
                files.extend(globmod.glob(os.path.join(p, "**", ext), recursive=True))
        elif os.path.isfile(p):
            files.append(p)
        else:
            # Try glob pattern
            expanded = globmod.glob(p, recursive=True)
            files.extend(f for f in expanded if os.path.isfile(f))
    return sorted(set(files))


def _add_common_flags(parser: argparse.ArgumentParser) -> None:
    """Add flags shared by tokenize and batch subcommands."""
    parser.add_argument("--json", action="store_true", help="Output in JSON format.")
    parser.add_argument("--no-ner", action="store_true", help="Disable Presidio NER.")
    parser.add_argument(
        "--ner-threshold", type=float, default=0.35,
        help="Minimum Presidio confidence score (0.0-1.0).",
    )
    parser.add_argument(
        "--entities",
        help="Comma-separated categories to detect (e.g. PASSWORD,EMAIL,NER_PERSON).",
    )
    parser.add_argument(
        "--allowlist", nargs="*", default=[],
        help="Values to never tokenize (e.g. --allowlist Microsoft Google).",
    )
    parser.add_argument(
        "--extra-pattern", nargs=2, metavar=("CATEGORY", "REGEX"),
        action="append",
        help="Add a custom pattern. Repeatable.",
    )


def _build_tokenizer(args: argparse.Namespace) -> Tokenizer:
    """Build a Tokenizer from parsed CLI args."""
    entities = set(args.entities.split(",")) if args.entities else None
    extra = [(c, r) for c, r in args.extra_pattern] if args.extra_pattern else None
    return Tokenizer(
        extra_patterns=extra,
        use_ner=not args.no_ner,
        ner_score_threshold=args.ner_threshold,
        entities=entities,
        allowlist=set(args.allowlist) if args.allowlist else None,
    )


def _cmd_detokenize(args: argparse.Namespace) -> None:
    result = detokenize_from_files(args.input, args.mapping_file)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(result)
        print(f"Detokenized output written to {args.output}")
    else:
        print(result)


def _cmd_batch(args: argparse.Namespace) -> None:
    files = _collect_files(args.inputs)
    if not files:
        print("No files found.", file=sys.stderr)
        sys.exit(1)

    tokenizer = _build_tokenizer(args)
    os.makedirs(args.output_dir, exist_ok=True)
    combined_mapping: dict[str, str] = {}

    for fpath in files:
        with open(fpath, "r", encoding="utf-8") as f:
            text = f.read()
        result = tokenizer.tokenize(text)

        out_name = Path(fpath).stem + ".tokenized" + Path(fpath).suffix
        out_path = os.path.join(args.output_dir, out_name)

        if args.json:
            output = json.dumps(result.to_dict(), indent=2)
        else:
            output = result.tokenized_text

        with open(out_path, "w", encoding="utf-8") as f:
            f.write(output)

        combined_mapping.update(result.mapping)
        print(f"  {fpath} -> {out_path} ({result.summary()})")

    mapping_path = os.path.join(args.output_dir, "_mapping.json")
    with open(mapping_path, "w", encoding="utf-8") as f:
        json.dump(combined_mapping, f, indent=2)
    print(f"\nBatch complete: {len(files)} files processed.")
    print(f"Combined mapping written to {mapping_path}")


def _cmd_tokenize(args: argparse.Namespace) -> None:
    if args.input == "-":
        text = sys.stdin.read()
    else:
        with open(args.input, "r", encoding="utf-8") as f:
            text = f.read()

    tokenizer = _build_tokenizer(args)
    result = tokenizer.tokenize(text)

    if args.json:
        output = json.dumps(result.to_dict(), indent=2)
    else:
        output = _format_plain(result)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(output)
        print(f"Tokenized output written to {args.output}")
    else:
        print(output)

    if args.mapping_file:
        with open(args.mapping_file, "w", encoding="utf-8") as f:
            json.dump(dict(result.mapping), f, indent=2)
        print(f"Token mapping written to {args.mapping_file}")


def main() -> None:
    # Detect subcommand before parsing so that the default (tokenize) works
    # without requiring a subcommand keyword.
    subcmds = {"detokenize", "batch"}
    using_subcmd = len(sys.argv) > 1 and sys.argv[1] in subcmds

    if using_subcmd and sys.argv[1] == "detokenize":
        parser = argparse.ArgumentParser(description="Restore original text.")
        parser.add_argument("_cmd")  # consume "detokenize"
        parser.add_argument("input", help="Tokenized file path.")
        parser.add_argument("--mapping-file", required=True)
        parser.add_argument("-o", "--output")
        _cmd_detokenize(parser.parse_args())

    elif using_subcmd and sys.argv[1] == "batch":
        parser = argparse.ArgumentParser(description="Tokenize multiple files.")
        parser.add_argument("_cmd")  # consume "batch"
        parser.add_argument("inputs", nargs="+", help="Files, dirs, or globs.")
        parser.add_argument("-o", "--output-dir", required=True)
        _add_common_flags(parser)
        _cmd_batch(parser.parse_args())

    else:
        parser = argparse.ArgumentParser(
            description="Tokenize sensitive information in text data."
        )
        parser.add_argument("input", help="Input file path, or '-' for stdin.")
        parser.add_argument("-o", "--output")
        parser.add_argument("--mapping-file", help="Write mapping to separate file.")
        _add_common_flags(parser)
        args = parser.parse_args()
        _cmd_tokenize(args)


if __name__ == "__main__":
    main()
