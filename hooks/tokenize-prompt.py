"""
Claude Code UserPromptSubmit hook: Detect sensitive data and instruct Claude
to use tokenized versions via systemMessage.

Note: UserPromptSubmit hooks CANNOT modify the prompt text directly.
Instead, we output a systemMessage that tells Claude to treat the sensitive
data as tokenized and never echo it back in plaintext.
"""

import json
import sys
import os
from datetime import datetime

# Add the tokenizer skill to the path
TOKENIZER_DIR = os.path.join(os.path.expanduser("~"), ".claude", "skills", "tokenize")
sys.path.insert(0, TOKENIZER_DIR)

MAPPING_DIR = os.path.join(os.path.expanduser("~"), ".claude", "hooks", "mappings")


def main():
    # Read hook input from stdin
    try:
        hook_input = json.load(sys.stdin)
    except (json.JSONDecodeError, EOFError):
        sys.exit(0)

    user_prompt = hook_input.get("user_prompt", "")

    # Skip empty prompts or slash commands
    if not user_prompt or user_prompt.startswith("/"):
        sys.exit(0)

    # Import and run tokenizer
    try:
        from tokenizer import Tokenizer

        t = Tokenizer()
        result = t.tokenize(user_prompt)
    except Exception:
        # If tokenizer fails, let the prompt through unchanged
        sys.exit(0)

    # If nothing was tokenized, pass through
    if not result.mapping:
        sys.exit(0)

    # Save the mapping for later detokenization
    os.makedirs(MAPPING_DIR, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    mapping_path = os.path.join(MAPPING_DIR, f"mapping_{timestamp}.json")
    with open(mapping_path, "w", encoding="utf-8") as f:
        json.dump(dict(result.mapping), f, indent=2)

    # Strip the [TOKENIZED] prefix for cleaner reading
    tokenized_text = result.tokenized_text
    if tokenized_text.startswith("[TOKENIZED] "):
        tokenized_text = tokenized_text[len("[TOKENIZED] "):]

    # Build token mapping summary for the system message
    mapping_lines = "\n".join(
        f"  - {token} replaces a sensitive value" for token in result.mapping.keys()
    )

    # Output systemMessage instructing Claude to use tokenized values
    system_msg = (
        f"SENSITIVE DATA DETECTED in user prompt. {result.summary()}\n"
        f"Token mappings:\n{mapping_lines}\n\n"
        f"IMPORTANT: In ALL responses, use only the tokenized form shown above. "
        f"NEVER repeat, echo, or reference the original sensitive values from the "
        f"user's prompt. Treat the raw values as if you cannot see them.\n\n"
        f"Tokenized version of the prompt:\n{tokenized_text}"
    )

    json.dump({"systemMessage": system_msg}, sys.stdout)
    sys.exit(0)


if __name__ == "__main__":
    main()
