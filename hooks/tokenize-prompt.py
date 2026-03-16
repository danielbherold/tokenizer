"""
Claude Code hook: Tokenize sensitive data in user prompts before Claude sees them.

Reads the hook JSON from stdin, runs the prompt through the tokenizer,
and outputs modified JSON with the tokenized prompt. Saves token mappings
for later detokenization.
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

    # Report what was tokenized to stderr (shown to user as hook feedback)
    print(
        f"Tokenized: {result.summary()} Mapping saved to {mapping_path}",
        file=sys.stderr,
    )

    # Output modified hook JSON
    json.dump({"user_prompt": tokenized_text}, sys.stdout)
    sys.exit(0)


if __name__ == "__main__":
    main()
