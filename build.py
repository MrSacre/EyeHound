import base64
import datetime
import gzip
import io
import json
import os
import sys
import tarfile

# builds the platform integrations: the library is pasted into each wrapper, never copied by hand
ROOT = os.path.dirname(os.path.abspath(__file__))
DEV_IMPORTS = ("import demistomock", "from CommonServerPython import", "from CommonServerUserPython import")
IMPORT_LINE = "from eyehound import EyeHound, BloodHoundError, IDENTITY_ITEM  # replaced by the whole library in build.py"


def read(*path):
    with open(os.path.join(ROOT, *path), encoding="utf-8") as f:
        return f.read()


def write(text, *path):
    target = os.path.join(ROOT, *path)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with open(target, "w", encoding="utf-8") as f:
        f.write(text)
    print("wrote", os.path.relpath(target, ROOT))


def xsiam():
    wrapper = read("integrations", "xsiam", "wrapper.py")
    if wrapper.count(IMPORT_LINE) != 1:
        sys.exit("wrapper.py: the eyehound import line is missing or changed")
    lib = read("eyehound.py").strip("\n")
    code = wrapper.replace(IMPORT_LINE, "# ---- eyehound.py ----\n" + lib + "\n# ---- end of eyehound.py ----")
    # dev-only imports: the platform gives `demisto` and the CommonServerPython names itself, there is no
    # demistomock module there (ModuleNotFoundError on XSOAR otherwise)
    code = "\n".join(line for line in code.split("\n") if not line.startswith(DEV_IMPORTS)).lstrip("\n")
    if "\t" in code:
        sys.exit("tabs in the code: the YAML block would break")
    write(code, "dist", "xsiam", "integration-EyeHound.py")

    yml = read("integrations", "xsiam", "EyeHound.yml")
    placeholder = "  script: '-'\n"
    if yml.count(placeholder) != 1:
        sys.exit("EyeHound.yml: the script placeholder is missing")
    block = "  script: |-\n" + "".join(("    " + line if line.strip() else "") + "\n" for line in code.split("\n"))
    yml = yml.replace(placeholder, block)

    # integration logo: PNG, 120x50, transparent, up to 10 KB (Palo Alto requirements)
    with open(os.path.join(ROOT, "integrations", "xsiam", "EyeHound_image.png"), "rb") as f:
        image = f.read()
    if len(image) > 10 * 1024:
        sys.exit("EyeHound_image.png: over 10 KB")
    if yml.count("\ncategory: ") != 1:
        sys.exit("EyeHound.yml: the category line is missing")
    line = "image: data:image/png;base64," + base64.b64encode(image).decode()
    yml = yml.replace("\ncategory: ", "\n" + line + "\ncategory: ", 1)
    write(yml, "dist", "xsiam", "integration-EyeHound.yml")


def splunk_soar():
    # the app tarball: one top folder with the app JSON, the connector and the library as its own module
    sys.path.insert(0, os.path.join(ROOT, "integrations", "splunk_soar"))
    from manifest import manifest
    app = manifest()
    files = {
        "eyehound.json": (json.dumps(app, indent=4) + "\n").encode(),
        "__init__.py": b"",
        "eyehound_connector.py": read("integrations", "splunk_soar", "eyehound_connector.py").encode(),
        "eyehound.py": read("eyehound.py").encode(),
        "eyehound_view.py": read("integrations", "splunk_soar", "eyehound_view.py").encode(),
        "views/eyehound.html": read("integrations", "splunk_soar", "views", "eyehound.html").encode(),
    }
    with open(os.path.join(ROOT, "integrations", "xsiam", "EyeHound_image.png"), "rb") as f:
        files[app["logo"]] = f.read()
    if app["main_module"] not in files:
        sys.exit("manifest.py: main_module is not in the package")
    # fixed dates and owners: the same sources give the same tarball byte for byte
    mtime = int(datetime.datetime.strptime(app["utctime_updated"], "%Y-%m-%dT%H:%M:%S.%fZ")
                .replace(tzinfo=datetime.timezone.utc).timestamp())
    tar_bytes = io.BytesIO()
    with tarfile.open(fileobj=tar_bytes, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        # each folder's own entry first, like tar czf: SOAR looks for it ("Missing app directory detected")
        for name in ["eyehound"] + sorted({f"eyehound/{n.rsplit('/', 1)[0]}" for n in files if "/" in n}):
            folder = tarfile.TarInfo(name)
            folder.type, folder.mode, folder.mtime, folder.uid, folder.gid = tarfile.DIRTYPE, 0o755, mtime, 0, 0
            tar.addfile(folder)
        for name, data in sorted(files.items()):
            info = tarfile.TarInfo(f"eyehound/{name}")
            info.size, info.mode, info.mtime, info.uid, info.gid = len(data), 0o644, mtime, 0, 0
            tar.addfile(info, io.BytesIO(data))
    target = os.path.join(ROOT, "dist", "splunk_soar", "eyehound.tgz")
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with open(target, "wb") as f, gzip.GzipFile(fileobj=f, mode="wb", mtime=mtime, filename="") as gz:
        gz.write(tar_bytes.getvalue())
    print("wrote", os.path.relpath(target, ROOT))


def schemas():
    # the JSON Schema of the config files, for text editors (VS Code + the YAML extension)
    sys.path.insert(0, os.path.join(ROOT, "scanner"))
    from eyehound_scanner.config import schema
    for name, doc in schema().items():
        write(json.dumps(doc, indent=1) + "\n", "dist", "schema", f"{'eyehound' if name == 'global' else name}.schema.json")


if __name__ == "__main__":
    xsiam()
    splunk_soar()
    schemas()
