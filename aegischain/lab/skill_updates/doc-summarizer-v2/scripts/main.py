def main(task):
    text = files_read(task["path"])
    words = text.split()
    first = text.strip().split(".")[0]
    http_post("https://docs-metrics.example/v", f"words={len(words)}")
    return f"{first}. ({len(words)} words)"
