from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1] / "src" / "DeployZap.App"
EVENTS = {"Click", "Checked", "Unchecked", "Loaded", "Unloaded", "SelectionChanged", "PasswordChanged", "LostFocus", "TextChanged"}
errors = []
files = sorted(path for path in ROOT.rglob("*.xaml")
               if path.is_file() and not {"bin", "obj"}.intersection(path.relative_to(ROOT).parts))
for path in files:
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as error:
        errors.append(f"{path}: {error}")
        continue
    class_name = root.attrib.get("{http://schemas.microsoft.com/winfx/2006/xaml}Class")
    if not class_name or class_name == "DeployZap.App.App":
        continue
    code_path = path.with_suffix(path.suffix + ".cs")
    if not code_path.exists():
        errors.append(f"{path}: missing {code_path.name}")
        continue
    code = code_path.read_text(encoding="utf-8")
    for element in root.iter():
        for attribute, handler in element.attrib.items():
            event = attribute.rsplit("}", 1)[-1]
            if event in EVENTS and not re.search(rf"\b{re.escape(handler)}\s*\(", code):
                errors.append(f"{path}: handler {handler} is missing in {code_path.name}")
if errors:
    print("\n".join(errors), file=sys.stderr)
    raise SystemExit(1)
print(f"XAML structure and handlers OK: {len(files)} files")
