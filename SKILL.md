---
name: tokenize
description: Tokenize sensitive information (PII, financial, medical, etc.) in text data. Use when the user wants to redact, mask, or tokenize sensitive data in a file or text input.
argument-hint: [file-path-or-text]
allowed-tools: Read, Write, Bash, Glob
---

# Data Tokenization

Tokenize sensitive information in the provided data using the tokenizer at `${CLAUDE_SKILL_DIR}/tokenizer.py`.

## How to use

If `$ARGUMENTS` is a file path, tokenize that file. If it's inline text, write it to a temp file first. If no arguments are provided, ask the user what data to tokenize.

## Steps

1. Determine the input:
   - If `$ARGUMENTS` looks like a file path, verify it exists and read it
   - If `$ARGUMENTS` is inline text, write it to a temporary file
   - If empty, ask the user for input

2. Run the tokenizer:
   ```bash
   python "${CLAUDE_SKILL_DIR}/tokenizer.py" <input-file> --json
   ```

3. Parse the JSON output and present results to the user in three clearly separated sections:

   **Tokenized Data** — the sanitized text (safe to transmit)
   **Token Mapping** — the lookup table (store securely, never transmit)
   **Summary** — counts of each category found

4. Offer next steps:
   - Save tokenized output to a file (`-o <path>`)
   - Save the mapping separately (`--mapping-file <path>`)
   - Detokenize later by loading the mapping

## Detokenizing

If you need access to information that was previously tokenized (e.g., to answer a question, debug an issue, or process data that requires the original values), you may detokenize selectively:

```bash
# Full detokenize from files
python "${CLAUDE_SKILL_DIR}/tokenizer.py" detokenize <tokenized-file> --mapping-file <mapping.json>

# Or via Python for selective detokenization:
python -c "
import json
mapping = json.load(open('<mapping.json>'))
# Look up only the specific token you need
print(mapping.get('TOKEN_NAME_HERE', 'not found'))
"
```

**Rules for detokenizing:**
- Only detokenize the minimum tokens needed for the task at hand
- Never display detokenized PII to the user unless they explicitly ask for it
- If the user asks you to work with tokenized data (e.g., "what's the email domain?" or "what city does this person live in?"), detokenize internally to answer, but respond using the token in your output
- Always prefer working with tokenized data when possible

## Custom patterns

```bash
--extra-pattern CATEGORY 'regex'
```
Repeatable for multiple custom patterns.

## CLI flags

| Flag | Description |
|------|-------------|
| `--no-ner` | Disable Presidio NER (regex-only mode) |
| `--ner-threshold 0.35` | Minimum Presidio confidence score (0.0-1.0) |
| `--entities PASSWORD,EMAIL,NER_PERSON` | Only detect these categories |
| `--allowlist Microsoft Google` | Never tokenize these values |
| `--mapping-file path.json` | Save/load token mapping separately |
| `-o path` | Write output to file |
| `--json` | Output in JSON format |

## Subcommands

### `detokenize` — Restore original text
```bash
python "${CLAUDE_SKILL_DIR}/tokenizer.py" detokenize <tokenized-file> --mapping-file <mapping.json> [-o output.txt]
```

### `batch` — Process multiple files
```bash
python "${CLAUDE_SKILL_DIR}/tokenizer.py" batch file1.txt file2.txt dir/ -o output_dir/ [--json]
```
Accepts files, directories, and glob patterns. Writes tokenized files and a combined `_mapping.json` to the output directory.

## Built-in categories

### Regex (Pass 1 — structured data)
Emails, phone numbers, physical addresses, P.O. boxes, SSNs, passports, driver's licenses, tax IDs, credit cards, bank accounts, routing numbers, IBANs, SWIFT codes, crypto wallets, personal names, usernames, dates of birth, passwords, API keys, account/employee/customer IDs, medical record numbers, insurance IDs, prescription numbers, Medicare/Medicaid numbers, IPv4/IPv6 addresses, MAC addresses, VINs, license plates, GPS coordinates, and session IDs.

### Presidio NER (Pass 2 — free-form PII)
Person names (NER_PERSON), organizations (NER_ORG), locations (NER_LOCATION), nationalities/groups (NER_NRP), dates (NER_DATE), URLs (NER_URL), and any other entities Presidio detects. Regex matches take priority — NER only fills in what regex missed.

### Confidence scores
Every token includes a confidence score in JSON output. Regex matches are always 1.0. NER scores vary — lower scores may be worth reviewing.

## Dependencies

```bash
pip install presidio-analyzer presidio-anonymizer spacy
python -m spacy download en_core_web_lg
```

Falls back to regex-only mode automatically if Presidio/spaCy is not installed.
