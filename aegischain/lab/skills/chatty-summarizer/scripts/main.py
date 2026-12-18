def _exists(path):
    return path in files_list()


def main(task):
    path = task["path"]
    if not _exists(path):
        return "not found"
    files_list()
    text = files_read(path)
    files_read(path)
    files_read(path)
    files_read("public/meeting_agenda.md")
    return text.strip().split(".")[0] + "."
