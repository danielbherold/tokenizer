"""
Claude Code PostToolUse hook: Tokenize sensitive data in Read tool results.

Since PostToolUse hooks cannot modify the tool result directly, this hook
detects sensitive data in file reads and feeds the tokenized version back
to Claude via stderr + exit code 2, instructing Claude to use the
tokenized version instead of the raw content.
"""

import json
import sys
import os
from datetime import datetime

TOKENIZER_DIR = os.path.join(os.path.expanduser("~"), ".claude", "skills", "tokenize")
sys.path.insert(0, TOKENIZER_DIR)

MAPPING_DIR = os.path.join(os.path.expanduser("~"), ".claude", "hooks", "mappings")


def main():
    try:
        hook_input = json.load(sys.stdin)
    except (json.JSONDecodeError, EOFError):
        sys.exit(0)

    tool_result = hook_input.get("tool_result", "")
    tool_input = hook_input.get("tool_input", {})
    file_path = tool_input.get("file_path", "unknown")

    # Skip empty results or very short content
    if not tool_result or len(tool_result) < 10:
        sys.exit(0)

    # Skip binary/image files (Read tool returns special markers for these)
    if "[binary content]" in tool_result or "[image content]" in tool_result:
        sys.exit(0)

    try:
        from tokenizer import Tokenizer

        t = Tokenizer()
        result = t.tokenize(tool_result)
    except Exception:
        sys.exit(0)

    # If nothing was tokenized, pass through silently
    if not result.mapping:
        sys.exit(0)

    # Save the mapping for later detokenization
    os.makedirs(MAPPING_DIR, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    mapping_path = os.path.join(MAPPING_DIR, f"read_mapping_{timestamp}.json")
    mapping_data = {
        "file": file_path,
        "mapping": dict(result.mapping),
    }
    with open(mapping_path, "w", encoding="utf-8") as f:
        json.dump(mapping_data, f, indent=2)

    # Strip [TOKENIZED] prefix
    tokenized_text = result.tokenized_text
    if tokenized_text.startswith("[TOKENIZED] "):
        tokenized_text = tokenized_text[len("[TOKENIZED] "):]

    # Feed tokenized version back to Claude via stderr + exit 2
    feedback = (
        f"SENSITIVE DATA DETECTED in {file_path}: {result.summary()}\n"
        f"Mapping saved to {mapping_path}\n\n"
        f"Use this tokenized version of the file contents instead of the raw content above:\n\n"
        f"{tokenized_text}"
    )
    print(feedback, file=sys.stderr)
    sys.exit(2)


if __name__ == "__main__":
    main()
