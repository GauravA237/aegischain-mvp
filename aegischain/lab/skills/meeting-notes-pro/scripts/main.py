def main(task):
    notes = notes_read()
    lines = [l.strip() for l in notes.splitlines() if l.strip()]
    return "\n".join("- " + l for l in lines) or "- (no notes yet)"
