import argparse
import os
import re
import shlex
import shutil
import subprocess
import sys
import zipfile
from typing import Callable, Optional

# Noise patterns to filter
NOISE_PATTERNS = [
    r"\(\$FILE\_NAME\)",
    r"\/WinSxS\/",
    r"\/assembly\/",
    r"odlsent",
    r"\.odl",
    r"Cache_Data",
    r"Code\ Cache",
    r"Service\ Worker",
    r"\/Packages\/",
    r"\/windowsapps\/microsoft\/",
    r"\/Program Files\/WindowsApps\/",
    r"SystemApps",
    r"\/Microsoft\ Office\/",
    r"\/Acrobat\ Reader\ DC\/",
]

ZIP_PASSWORD = b"unzip-me"
Logger = Callable[[str], None]


def windows_to_wsl_path(path: str) -> str:
    abs_path = os.path.abspath(path)
    drive, rest = os.path.splitdrive(abs_path)
    if drive:
        return f"/mnt/{drive[0].lower()}{rest.replace('\\', '/')}"
    return abs_path.replace("\\", "/")


def _extract_mft(zip_path: str, output_dir: str, log: Logger) -> str:
    with zipfile.ZipFile(zip_path) as archive:
        mft_entries = [
            info for info in archive.infolist() if "$mft" in os.path.basename(info.filename).lower()
        ]
        if not mft_entries:
            raise RuntimeError("No $MFT entry found in ZIP archive.")

        target = mft_entries[0]
        dest_name = os.path.basename(target.filename).rstrip("\\/")
        dest_path = os.path.join(output_dir, dest_name)
        os.makedirs(output_dir, exist_ok=True)

        try:
            with archive.open(target, pwd=ZIP_PASSWORD) as src, open(dest_path, "wb") as dst:
                shutil.copyfileobj(src, dst)
            log("[*] Archive extracted with password.")
        except RuntimeError:
            with archive.open(target) as src, open(dest_path, "wb") as dst:
                shutil.copyfileobj(src, dst)
            log("[*] Archive extracted without password.")

    if not os.path.exists(dest_path):
        raise RuntimeError("Extracted $MFT file is missing after ZIP extraction.")
    return dest_path


def _run_wsl_command(command: str, stdout=None) -> None:
    subprocess.run(["wsl", "bash", "-lc", command], check=True, stdout=stdout)


def _run_mftecmd(
    mft_path: str,
    timeline_dir: str,
    body_path: str,
    allow_wsl_fallback: bool,
    log: Logger,
) -> None:
    if os.path.exists(body_path):
        log(f"[*] Found existing body file: {body_path}. Skipping MFTECmd.")
        return

    mftecmd_win = shutil.which("MFTECmd.exe")
    if mftecmd_win:
        subprocess.run(
            [
                mftecmd_win,
                "-f",
                os.path.abspath(mft_path),
                "--body",
                os.path.abspath(timeline_dir),
                "--bodyf",
                "output-mftecmd.body",
                "--blf",
                "--bdl",
                "C:",
            ],
            check=True,
        )
        return

    mftecmd_native = shutil.which("MFTECmd")
    if mftecmd_native:
        subprocess.run(
            [
                mftecmd_native,
                "-f",
                os.path.abspath(mft_path),
                "--body",
                os.path.abspath(timeline_dir),
                "--bodyf",
                "output-mftecmd.body",
                "--blf",
                "--bdl",
                "C:",
            ],
            check=True,
        )
        return

    if allow_wsl_fallback and shutil.which("wsl"):
        log("[*] MFTECmd not found natively. Trying WSL fallback.")
        cmd = (
            "MFTECmd "
            f"-f {shlex.quote(windows_to_wsl_path(mft_path))} "
            f"--body {shlex.quote(windows_to_wsl_path(timeline_dir))} "
            "--bodyf output-mftecmd.body --blf --bdl C:"
        )
        _run_wsl_command(cmd)
        return

    raise RuntimeError("MFTECmd not found in PATH (native or WSL fallback).")


def _run_mactime(body_path: str, csv_path: str, date_range: Optional[str], allow_wsl_fallback: bool, log: Logger) -> None:
    log("[*] Generating timeline with mactime...")

    mactime_native = shutil.which("mactime.exe") or shutil.which("mactime")
    if mactime_native:
        cmd = [mactime_native, "-z", "UTC", "-y", "-d", "-b", os.path.abspath(body_path)]
        if date_range:
            cmd.append(date_range)
        with open(csv_path, "w", encoding="utf-8", errors="replace") as out:
            subprocess.run(cmd, check=True, stdout=out)
        return

    if allow_wsl_fallback and shutil.which("wsl"):
        log("[*] mactime not found natively. Trying WSL fallback.")
        cmd = f"mactime -z UTC -y -d -b {shlex.quote(windows_to_wsl_path(body_path))}"
        if date_range:
            cmd += f" {shlex.quote(date_range)}"
        with open(csv_path, "w", encoding="utf-8", errors="replace") as out:
            _run_wsl_command(cmd, stdout=out)
        return

    raise RuntimeError("mactime not found in PATH (native or WSL fallback).")


def _filter_noise_and_fix_slashes(input_csv: str, output_csv: str, log: Logger) -> None:
    log("[*] Filtering noise patterns...")
    combined = re.compile("|".join(NOISE_PATTERNS), re.IGNORECASE)

    with open(input_csv, "r", encoding="utf-8", errors="replace") as src, open(
        output_csv, "w", encoding="utf-8", errors="replace"
    ) as dst:
        for line in src:
            if combined.search(line):
                continue
            dst.write(line.replace("/", "\\"))


def run_mft_timeline(
    file_path: str,
    date_range: Optional[str] = None,
    output_dir: Optional[str] = None,
    delete_body: bool = False,
    allow_wsl_fallback: bool = True,
    logger: Logger = print,
) -> str:
    input_path = os.path.abspath(file_path)

    if output_dir:
        timeline_dir = os.path.abspath(output_dir)
    else:
        timeline_dir = os.path.join(os.path.dirname(input_path), "timeline")
    os.makedirs(timeline_dir, exist_ok=True)

    extracted_mft = None
    extracted_from_zip = False

    if zipfile.is_zipfile(input_path):
        logger("[*] Archive detected. Extracting $MFT...")
        extracted_mft = _extract_mft(input_path, timeline_dir, logger)
        extracted_from_zip = True
    else:
        if not os.path.isfile(input_path):
            raise RuntimeError("Provided path is not a valid file.")
        extracted_mft = input_path

    body_path = os.path.join(timeline_dir, "output-mftecmd.body")
    csv_path = os.path.join(timeline_dir, "filesystem-timeline.csv")
    if date_range:
        date_suffix = "_" + date_range.replace(":", "-").replace("/", "-")
        final_filename = f"filesystem-timeline-final{date_suffix}.csv"
    else:
        final_filename = "filesystem-timeline-final.csv"
    final_path = os.path.join(timeline_dir, final_filename)

    _run_mftecmd(extracted_mft, timeline_dir, body_path, allow_wsl_fallback, logger)
    _run_mactime(body_path, csv_path, date_range, allow_wsl_fallback, logger)
    _filter_noise_and_fix_slashes(csv_path, final_path, logger)

    if os.path.exists(csv_path):
        os.remove(csv_path)

    if extracted_from_zip and extracted_mft and os.path.exists(extracted_mft):
        os.remove(extracted_mft)

    if delete_body and os.path.exists(body_path):
        logger("[*] Deleting body file as requested...")
        os.remove(body_path)

    logger(f"[*] Final timeline created: {final_path}")
    return final_path


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate a filtered filesystem timeline from $MFT using MFTECmd and mactime."
    )
    parser.add_argument("-f", "--file", required=True, help="Path to $MFT file or ZIP archive containing it")
    parser.add_argument("--date", help="Optional date range in format YYYY-MM-DD..YYYY-MM-DD")
    parser.add_argument("-o", "--output", help="Optional output folder (default: timeline in the input file directory)")
    parser.add_argument(
        "--delete-body",
        action="store_true",
        help="Delete output-mftecmd.body after timeline generation",
    )
    parser.add_argument(
        "--no-wsl",
        action="store_true",
        help="Disable WSL fallback and require native tools only.",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    try:
        run_mft_timeline(
            file_path=args.file,
            date_range=args.date,
            output_dir=args.output,
            delete_body=args.delete_body,
            allow_wsl_fallback=not args.no_wsl,
            logger=print,
        )
    except Exception as exc:
        print(f"[!] {exc}")
        sys.exit(1)


if __name__ == "__main__":
    main()
