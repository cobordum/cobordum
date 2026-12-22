"""Read the proof suite's top-level SMT-LIB commands without interpreting terms."""

import re

# Delimiters in comments, double-quoted strings and quoted symbols are data.
DELIMITERS = re.compile(r';[^\n]*|"(?:[^"]|"")*"|\|[^|]*\||[()]')
LABEL = re.compile(r'\(echo "THEOREM ([A-Za-z0-9_]+): ([^"\n]+)"\)')


def unique_keys(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def commands(source):
    """Yield offsets and source text of complete commands. Z3 checks syntax."""
    depth = 0
    for token in DELIMITERS.finditer(source):
        if token[0] == "(":
            if not depth:
                start = token.start()
            depth += 1
        elif token[0] == ")":
            depth -= 1
            if depth < 0:
                raise ValueError("unbalanced SMT closing parenthesis")
            if not depth:
                yield start, source[start:token.end()]
    if depth:
        raise ValueError("unclosed SMT command")


def theorem_labels(source, seen):
    """Require one named theorem per solver check, in order, across the suite."""
    labels = []
    pending = None
    for _, cmd in commands(source):
        if cmd.startswith("(echo"):
            match = LABEL.fullmatch(cmd)
            if pending or not match or not match[2].strip():
                raise ValueError(f"unexpected theorem label {cmd!r}")
            if match[1] in seen:
                raise ValueError(f"duplicate theorem ID {match[1]!r}")
            seen.add(match[1])
            pending = match.groups()
        elif cmd == "(check-sat)":
            if not pending:
                raise ValueError("solver query without a theorem label")
            labels.append(pending)
            pending = None
    if pending or not labels:
        raise ValueError("missing solver query")
    return labels
