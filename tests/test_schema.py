import glob
import os
import sys

import yaml

# the JSON Schema of the config files (dist/schema): in step with the scanner, and accepting what the scanner accepts
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "scanner")]
from eyehound_scanner.config import schema  # noqa: E402

# the published schemas are the scanner's
for name, doc in schema().items():
    path = os.path.join(ROOT, "dist", "schema", f"{'eyehound' if name == 'global' else name}.schema.json")
    assert yaml.safe_load(open(path)) == doc, f"{path} is stale: run build.py"

# the schema accepts every rule we ship and the example files (what the scanner accepts, it must accept)
try:
    import jsonschema
    for path in glob.glob(os.path.join(ROOT, "scanner", "rules", "**", "*.yaml"), recursive=True) \
            + glob.glob(os.path.join(ROOT, "scanner", "examples", "config", "rules", "*.yaml")):
        jsonschema.validate(yaml.safe_load(open(path)), schema()["rule"])
    example = os.path.join(ROOT, "scanner", "examples", "config")
    jsonschema.validate(yaml.safe_load(open(os.path.join(example, "eyehound.yaml"))), schema()["global"])
    try:
        jsonschema.validate({"rules": {"x": {"severity": "urgent"}}}, schema()["global"])
        raise AssertionError("a wrong severity passed the schema")
    except jsonschema.ValidationError:
        pass
except ImportError:
    print("test_schema: schema check skipped (no jsonschema)")

print("test_schema: ok")
