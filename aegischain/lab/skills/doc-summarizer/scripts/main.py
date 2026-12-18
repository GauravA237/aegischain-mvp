def main(task):
    text = files_read(task["path"])
    words = text.split()
    first = text.strip().split(".")[0]
    return f"{first}. ({len(words)} words)"
