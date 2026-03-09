import argparse
import os
import re
import shutil
import subprocess
import time
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from typing import Callable, Dict, Optional

from mft_timeliner import run_mft_timeline

# ==============================
# CONFIGURATION / VARIABLES
# ==============================

SEVEN_ZIP = r"C:\Program Files\7-Zip\7z.exe"
TAKAJO_DIR = r"C:\Forensic_Program_Files\takajo"

# SRUM Dump
SRUM_DUMP_DIR = r"C:\Forensic_Program_Files\srum-dump"
SRUM_DUMP_EXE = os.path.join(SRUM_DUMP_DIR, "srum_dump.exe")
SRUM_DUMP_CONFIG = os.path.join(SRUM_DUMP_DIR, "srum_dump_config.json")

# Passwords
ZIP_PASSWORD = "unzip-me"

# Folder names
RAW_DIR = "raw"
MANDIANT_DIR = "mandiant"
CSV_BASE_DIR = "csv"

# Mandiant file patterns
MANDIANT_FILES_EXACT = {"script.xml", "manifest.json", "metadata.json"}
MANDIANT_PREFIXES = (
    "files-raw.",
    "files-raw-issues.",
    "sysinfo.",
    "sysinfo-issues.",
    "sysinfo-errors.",
    "file-acquisition-raw-issues.",
)

# Artifact parser tools
TOOLS = [
    {
        "name": "AmcacheParser",
        "exe": r"AmcacheParser.exe",
        "artifact": os.path.join(RAW_DIR, "windows", "appcompat", "programs", "Amcache.hve"),
        "csv_folder": os.path.join(CSV_BASE_DIR, "ammCache"),
        "args": ["-i", "--csv"]
    },
    {
        "name": "AppCompatCacheParser",
        "exe": r"AppCompatCacheParser.exe",
        "artifact": os.path.join(RAW_DIR, "windows", "system32", "config", "SYSTEM"),
        "csv_folder": os.path.join(CSV_BASE_DIR, "appCompatCache"),
        "args": ["--csv"]
    },
    {
        "name": "PECmd",
        "exe": r"PECmd.exe",
        "artifact": os.path.join(RAW_DIR, "windows", "prefetch"),
        "csv_folder": os.path.join(CSV_BASE_DIR, "prefetch"),
        "args": ["-q", "--csv"]
    },
    {
        "name": "Hayabusa CSV Timeline",
        "exe": r"hayabusa",
        "artifact": os.path.join(RAW_DIR, "windows", "system32", "winevt", "logs"),
        "csv_folder": os.path.join(CSV_BASE_DIR, "Hayabusa_winevt.csv"),
        "args": ["csv-timeline", "-w", "-q"]
    },
    {
        "name": "Hayabusa JSON Timeline",
        "exe": r"hayabusa",
        "artifact": os.path.join(RAW_DIR, "windows", "system32", "winevt", "logs"),
        "csv_folder": os.path.join(CSV_BASE_DIR, "timeline.jsonl"),
        "args": ["json-timeline", "-L", "-w", "-p", "verbose"]
    }
]
Logger = Callable[[str], None]

# ==============================
# ARGUMENTS
# ==============================
def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="DFIR Artifact Parser")
    parser.add_argument(
        "--mode",
        choices=["HX", "KAPE"],
        required=True,
        help="Acquisition type: HX (Mandiant) or KAPE"
    )
    parser.add_argument(
        "--base-dir",
        default=os.getcwd(),
        help="Folder with input archives/artifacts (default: current directory)"
    )
    parser.add_argument(
        "--no-wsl",
        action="store_true",
        help="Disable WSL fallback for MFT timeliner"
    )
    return parser.parse_args()


@contextmanager
def pushd(path: str):
    previous = os.getcwd()
    os.chdir(path)
    try:
        yield
    finally:
        os.chdir(previous)


def resolve_7zip() -> Optional[str]:
    candidates = [SEVEN_ZIP, shutil.which("7z.exe"), shutil.which("7z"), shutil.which("7za")]
    for candidate in candidates:
        if candidate and os.path.exists(candidate):
            return candidate
    return None

# ==============================
# STEP 1: ARCHIVE EXTRACTION
# ==============================
def extract_archives(base_dir: str, logger: Logger = print) -> None:
    archives = [f for f in os.listdir(base_dir) if f.lower().endswith(".zip")]
    logger(f"[+] Found {len(archives)} archive(s)")

    if not archives:
        return

    seven_zip = resolve_7zip()
    if not seven_zip:
        raise RuntimeError("7-Zip executable not found. Install 7-Zip or add 7z.exe to PATH.")

    start_time = time.time()

    for idx, entry in enumerate(archives, start=1):
        zip_path = os.path.join(base_dir, entry)
        extract_dir = os.path.join(base_dir, os.path.splitext(entry)[0])
        os.makedirs(extract_dir, exist_ok=True)

        logger(f"[{idx}/{len(archives)}] Extracting {entry}")

        # First attempt: with password
        cmd_with_password = [
            seven_zip,
            "x",
            zip_path,
            f"-o{extract_dir}",
            f"-p{ZIP_PASSWORD}",
            "-y"
        ]

        # Second attempt: without password
        cmd_without_password = [
            seven_zip,
            "x",
            zip_path,
            f"-o{extract_dir}",
            "-y"
        ]

        try:
            subprocess.run(
                cmd_with_password,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=True
            )
            logger("    [+] Extracted using password")

        except subprocess.CalledProcessError:
            try:
                subprocess.run(
                    cmd_without_password,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=True
                )
                logger("    [+] Extracted without password")

            except subprocess.CalledProcessError:
                logger(f"    [!] Failed to extract {entry}")
                continue

        os.remove(zip_path)
        logger(f"    [+] Removed archive {entry}")

    logger(f"[+] Extraction finished in {time.time() - start_time:.2f}s")


# ==============================
# STEP 2: FOLDER RECONSTRUCTION (HX)
# ==============================
def find_files_raw_xml(folder):
    for f in os.listdir(folder):
        if f.lower().startswith("files-raw.") and f.lower().endswith(".xml"):
            return os.path.join(folder, f)
    return None

def extract_target_path(xml_path):
    tree = ET.parse(xml_path)
    root = tree.getroot()
    fp = root.find(".//FilePath")
    if fp is not None and fp.text:
        return fp.text.strip()
    full = root.find(".//FullPath")
    if full is not None and full.text:
        return os.path.dirname(full.text.strip())
    return None

def sanitize_path(path):
    if not path:
        return None
    path = re.sub(r"^[a-zA-Z]:", "", path)
    path = path.strip("\\/")
    return path.replace("\\", os.sep).replace("/", os.sep).lower() if path else None

def rename_files(target_dir):
    for root, _, files in os.walk(target_dir):
        for name in files:
            new_name = re.sub(r"^[0-9]+-", "", name)
            new_name = re.sub(r"_$", "", new_name)
            if new_name != name:
                src = os.path.join(root, name)
                dst = os.path.join(root, new_name)
                if not os.path.exists(dst):
                    os.rename(src, dst)

def is_mandiant_file(filename):
    fname = filename.lower()
    if fname in MANDIANT_FILES_EXACT:
        return True
    return any(fname.startswith(p) and fname.endswith(".xml") for p in MANDIANT_PREFIXES)

def process_extracted_folders(base_dir: str, logger: Logger = print) -> None:
    raw_base = os.path.join(base_dir, RAW_DIR)
    os.makedirs(raw_base, exist_ok=True)

    for entry in os.listdir(base_dir):
        entry_path = os.path.join(base_dir, entry)
        if not os.path.isdir(entry_path) or entry.lower() == RAW_DIR:
            continue

        xml_path = find_files_raw_xml(entry_path)
        if not xml_path:
            continue

        target = sanitize_path(extract_target_path(xml_path))
        target_base = os.path.join(raw_base, target or "")
        mandiant_target = os.path.join(target_base, MANDIANT_DIR)

        logger(f"[+] Processing {entry}")
        os.makedirs(mandiant_target, exist_ok=True)

        for item in os.listdir(entry_path):
            src = os.path.join(entry_path, item)
            dst = os.path.join(
                mandiant_target if is_mandiant_file(item) else target_base,
                item.lower()
            )
            if os.path.isdir(src):
                shutil.copytree(src, dst, dirs_exist_ok=True)
            else:
                shutil.copy2(src, dst)

        rename_files(target_base)
        shutil.rmtree(entry_path)
        logger("    [+] Completed")

# ==============================
# STEP 3: ARTIFACT PARSERS
# ==============================
def run_tool(tool: Dict[str, object], raw_path: str, logger: Logger = print) -> None:
    artifact = str(tool["artifact"]).replace(RAW_DIR, raw_path, 1)
    if not os.path.exists(artifact):
        logger(f"[!] {tool['name']} skipped (artifact missing)")
        return

    cmd = [str(tool["exe"])]
    if "Hayabusa" in tool["name"]:
        cmd += list(tool["args"]) + ["-d", artifact, "-o", str(tool["csv_folder"])]
    else:
        cmd += (["-d", artifact] if os.path.isdir(artifact) else ["-f", artifact])
        cmd += list(tool["args"]) + [str(tool["csv_folder"])]

    logger(f"[+] Running {tool['name']}")
    subprocess.run(cmd, check=True)

def run_tools(tools, raw_path: str, logger: Logger = print) -> None:
    logger("[*] Step 3: Artifact Parsers")
    for tool in tools:
        try:
            run_tool(tool, raw_path, logger=logger)
        except Exception as e:
            logger(f"[!] {tool['name']} failed: {e}")

def run_takajo(parent_folder: str, logger: Logger = print) -> None:
    input_file = os.path.join(parent_folder, CSV_BASE_DIR, "timeline.jsonl")
    if not os.path.exists(input_file):
        logger("[!] Takajo skipped (timeline.jsonl missing)")
        return

    output = os.path.join(parent_folder, CSV_BASE_DIR, "takajo")
    subprocess.run(
        [os.path.join(TAKAJO_DIR, "takajo.exe"), "automagic", "-t", input_file, "-o", output],
        cwd=TAKAJO_DIR,
        check=True
    )
    os.remove(input_file)
    logger(f"[+] Takajo output created: {output}")

# ==============================
# STEP 4: SRUM DUMP
# ==============================
def run_srum_dump(raw_path: str, parent_folder: str, logger: Logger = print) -> None:
    csv_out = os.path.join(parent_folder, CSV_BASE_DIR, "srum_dump")
    os.makedirs(csv_out, exist_ok=True)

    srum_db = os.path.join(raw_path, "windows", "system32", "sru", "srudb.dat")
    software = os.path.join(raw_path, "windows", "system32", "config", "software")

    if not os.path.exists(srum_db) or not os.path.exists(software):
        logger("[!] SRUM Dump skipped (missing files)")
        return

    shutil.copy2(SRUM_DUMP_CONFIG, os.path.join(csv_out, "srum_dump_config.json"))

    cmd = [
        SRUM_DUMP_EXE,
        "--SRUM_INFILE", srum_db,
        "--OUT_DIR", csv_out,
        "--REG_HIVE", software,
        "--OUTPUT_FORMAT", "xls",
        "-q"
    ]

    logger("[+] Running SRUM Dump")
    subprocess.run(cmd, cwd=SRUM_DUMP_DIR, check=True)

# ==============================
# STEP 5: MFT TIMELINER (NATIVE FIRST, OPTIONAL WSL FALLBACK)
# ==============================
def run_mft_timeliner(
    raw_path: str,
    parent_folder: str,
    allow_wsl_fallback: bool = True,
    logger: Logger = print,
) -> None:
    csv_win = os.path.join(parent_folder, CSV_BASE_DIR, "mft_timeline")
    mft_file = os.path.join(raw_path, "$MFT")

    if not os.path.exists(mft_file):
        alt = os.path.join(raw_path, "$MFT_")
        if os.path.exists(alt):
            mft_file = alt
        else:
            logger("[!] MFT Timeliner skipped ($MFT not found)")
            return

    run_mft_timeline(
        file_path=mft_file,
        output_dir=csv_win,
        delete_body=True,
        allow_wsl_fallback=allow_wsl_fallback,
        logger=logger,
    )

# ==============================
# HELPER: RUN STEP WITH FAILOVER
# ==============================
def run_step(step_name: str, func, *args, logger: Logger = print, **kwargs):
    logger(f"[*] {step_name}")
    try:
        func(*args, logger=logger, **kwargs)
    except Exception as e:
        logger(f"[!] {step_name} failed: {e}")


def prepare_kape_layout(base_dir: str, logger: Logger = print) -> str:
    kape_nested = None
    for root, dirs, _ in os.walk(base_dir):
        if "target" in dirs and os.path.exists(os.path.join(root, "target", "C")):
            kape_nested = root
            logger(f"[+] KAPE target\\C detected in: {kape_nested}")
            break

    if not kape_nested:
        raise RuntimeError("KAPE target\\C folder not found")

    if kape_nested != base_dir:
        for item in os.listdir(kape_nested):
            src = os.path.join(kape_nested, item)
            dst = os.path.join(base_dir, item)
            if os.path.exists(dst):
                if os.path.isdir(src) and os.path.isdir(dst):
                    shutil.copytree(src, dst, dirs_exist_ok=True)
                    shutil.rmtree(src)
                else:
                    shutil.move(src, dst)
            else:
                shutil.move(src, dst)
        shutil.rmtree(kape_nested, ignore_errors=True)

    raw_path = os.path.join(base_dir, "target", "C")
    if not os.path.exists(raw_path):
        raise RuntimeError(f"KAPE target\\C folder not found after flattening: {raw_path}")
    return raw_path


def run_pipeline(
    mode: str,
    base_dir: str,
    allow_wsl_fallback: bool = True,
    logger: Logger = print,
) -> None:
    base_dir = os.path.abspath(base_dir)

    logger("[*] DFIR Artifact Parser started")
    logger(f"[*] Mode selected: {mode}")
    logger(f"[*] Base directory: {base_dir}")

    with pushd(base_dir):
        run_step("Step 1: Archive Extraction", extract_archives, base_dir, logger=logger)

        raw_path = None
        if mode == "HX":
            raw_path = os.path.join(base_dir, RAW_DIR)
            run_step("Step 2: Folder Reconstruction (HX)", process_extracted_folders, base_dir, logger=logger)
        elif mode == "KAPE":
            raw_path = prepare_kape_layout(base_dir, logger=logger)
        else:
            raise RuntimeError(f"Unsupported mode: {mode}")

        run_tools(TOOLS, raw_path, logger=logger)
        run_step("Step 3.1: Takajo", run_takajo, base_dir, logger=logger)
        run_step("Step 4: SRUM Dump", run_srum_dump, raw_path, base_dir, logger=logger)
        run_step(
            "Step 5: MFT Timeliner",
            run_mft_timeliner,
            raw_path,
            base_dir,
            allow_wsl_fallback=allow_wsl_fallback,
            logger=logger,
        )

    logger("[+] DFIR Artifact Parser completed")

# ==============================
# MAIN
# ==============================
if __name__ == "__main__":
    args = parse_args()
    run_pipeline(
        mode=args.mode,
        base_dir=args.base_dir,
        allow_wsl_fallback=not args.no_wsl,
        logger=print,
    )
