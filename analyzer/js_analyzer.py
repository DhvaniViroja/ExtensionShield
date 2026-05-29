import os

SUSPICIOUS_KEYWORDS = [

    "eval(",
    "document.write",
    "XMLHttpRequest",
    "fetch(",
    "atob(",
    "btoa(",
    "unescape(",
    "Function(",
    "setTimeout(",
    "setInterval(",
    "innerHTML",
    "base64"
]


def analyze_js(extension_path):

    findings = []

    for dirpath, dirnames, filenames in os.walk(extension_path):

        for filename in filenames:

            if filename.endswith(".js"):

                filepath = os.path.join(
                    dirpath,
                    filename
                )

                try:

                    with open(
                        filepath,
                        "r",
                        encoding="utf-8",
                        errors="ignore"
                    ) as f:

                        content = f.read()

                    found = []

                    for keyword in SUSPICIOUS_KEYWORDS:

                        if keyword in content:

                            found.append(keyword)

                    if found:

                        findings.append({

                            "file": filename,

                            "keywords": found
                        })

                except:
                    pass

    return findings