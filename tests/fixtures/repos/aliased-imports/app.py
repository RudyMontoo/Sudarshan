"""DT-5 fixture: every Python import/call shape the extractor resolves.

Not a runnable program — never executed, only parsed (DT-5's whole point). `a` and `f`
are defined just so ruff's own lint (which runs over every `.py` file, fixtures
included) does not flag them as undefined; tree-sitter never evaluates them.
"""

import xml.etree.ElementTree as ET
from typing import Any
from xml.etree import ElementTree

import yaml
import yaml as y
from yaml import load
from yaml import load as l

a: Any = None
f: Any = None

yaml.load(a, yaml.SafeLoader)
y.load(a, yaml.SafeLoader)
ET.parse(f)
load(a, yaml.SafeLoader)
l(a, yaml.SafeLoader)
ElementTree.parse(f)
