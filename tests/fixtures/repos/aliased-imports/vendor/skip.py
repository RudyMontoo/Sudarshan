"""Under `vendor/`: the walk must never descend here (DT-5 §Edge cases)."""

from typing import Any

import yaml

a: Any = None

yaml.load(a, yaml.SafeLoader)
