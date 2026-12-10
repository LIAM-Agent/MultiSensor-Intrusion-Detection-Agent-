"""Écrire les deux rapports du SOC au fil de la fermeture des incidents."""

import json
from contextlib import contextmanager


@contextmanager
def soc_report_writer(directory):
    directory.mkdir(parents=True, exist_ok=False)
    with (directory / "incidents.json").open("x", encoding="utf-8", newline="\n") as structured, (
        directory / "incidents.md"
    ).open("x", encoding="utf-8", newline="\n") as markdown:
        structured.write('{"incidents": [')
        markdown.write("# Rapport SOC — Suspicions à vérifier\n")
        separator = ""

        def append(entries):
            nonlocal separator
            for entry in entries:
                structured.write(separator + "\n")
                json.dump(entry.payload, structured, ensure_ascii=False, allow_nan=False)
                markdown.write("\n" + entry.markdown)
                separator = ","

        yield append
        structured.write("\n]}\n")
        if not separator:
            markdown.write("\nAucun incident à examiner sur cette entrée.\n")
