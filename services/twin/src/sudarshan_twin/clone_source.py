"""DT-1/DT-2 — which repos may be cloned, and which refs may be asked for.

Both values come from the caller of `POST /repos`, and the worker acts on them with our
GitHub token. So the server is not something a caller may choose: whoever runs it would
be sent the token. The checks run twice, at registration (a clear 400) and again just
before git (rows stored before this check existed, or written another way).
"""

from __future__ import annotations

import re

# `\Z`, not `$`: `$` also matches before a trailing newline.
_GITHUB_REPO = re.compile(
    r"\Ahttps://github\.com/[A-Za-z0-9][A-Za-z0-9_-]*/(?!\.{1,2}\Z)[A-Za-z0-9._-]+\Z"
)

# Never first: `-` makes an option (git reads those after positional arguments too), `+`
# a forced refspec. Never anywhere: `:` splits a refspec, and git forbids the rest in a
# branch name. Other letters, such as `é` or `#`, are ordinary branch names.
_REF = re.compile(r"\A(?![-+])(?!.*\.\.)[^\x00-\x20\x7f~^:?*\[\\]{1,255}\Z")


class CloneSourceRefused(ValueError):
    """Not a GitHub repo URL, or not a ref git can only read as a name."""


def check_clone_source(*, url: str, ref: str) -> None:
    # The messages do not repeat the value: a URL can carry a credential.
    if not _GITHUB_REPO.match(url):
        raise CloneSourceRefused(
            "the clone URL must look like https://github.com/<owner>/<repo>"
        )
    if not _REF.match(ref):
        raise CloneSourceRefused("the branch or commit is not a valid git name")
