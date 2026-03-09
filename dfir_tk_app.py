import os
import queue
import threading
import tkinter as tk
import traceback
from tkinter import filedialog, messagebox, ttk

from dfir_artifact_parser import run_pipeline
from mft_timeliner import run_mft_timeline


class DFIRTkApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("DFIR Automation Console")
        self.geometry("1120x760")
        self.minsize(980, 680)
        self.configure(bg="#0D1B2A")

        self.log_queue: "queue.Queue[tuple[str, str]]" = queue.Queue()
        self.worker: threading.Thread | None = None

        self._build_style()
        self._build_ui()
        self.after(100, self._drain_queue)

    def _build_style(self) -> None:
        style = ttk.Style(self)
        style.theme_use("clam")

        style.configure("App.TFrame", background="#0D1B2A")
        style.configure("Card.TFrame", background="#13263C")
        style.configure("Header.TFrame", background="#10273F")

        style.configure("Title.TLabel", background="#10273F", foreground="#F2F8FF", font=("Segoe UI Semibold", 20))
        style.configure("Subtitle.TLabel", background="#10273F", foreground="#B6CAE0", font=("Segoe UI", 10))

        style.configure("Field.TLabel", background="#13263C", foreground="#DCE8F4", font=("Segoe UI", 10))
        style.configure("Status.TLabel", background="#0D1B2A", foreground="#B7C9DE", font=("Segoe UI", 10))

        style.configure("Primary.TButton", font=("Segoe UI Semibold", 10), padding=(12, 8))
        style.configure("Secondary.TButton", font=("Segoe UI", 9), padding=(10, 6))

        style.configure("TNotebook", background="#0D1B2A", borderwidth=0)
        style.configure("TNotebook.Tab", background="#1C3651", foreground="#D4E3F2", padding=(16, 9), font=("Segoe UI", 10))
        style.map(
            "TNotebook.Tab",
            background=[("selected", "#244A70"), ("active", "#2A557F")],
            foreground=[("selected", "#FFFFFF"), ("active", "#FFFFFF")],
        )

        style.configure(
            "TEntry",
            fieldbackground="#0C1A2A",
            foreground="#E7F0FA",
            bordercolor="#3A5E82",
            lightcolor="#3A5E82",
            darkcolor="#3A5E82",
        )
        style.configure(
            "TCombobox",
            fieldbackground="#0C1A2A",
            foreground="#E7F0FA",
            bordercolor="#3A5E82",
            lightcolor="#3A5E82",
            darkcolor="#3A5E82",
        )
        style.configure("Horizontal.TProgressbar", troughcolor="#1A2D44", background="#41B883")

    def _build_ui(self) -> None:
        root = ttk.Frame(self, style="App.TFrame", padding=14)
        root.pack(fill="both", expand=True)

        header = ttk.Frame(root, style="Header.TFrame", padding=(16, 14))
        header.pack(fill="x")
        ttk.Label(header, text="DFIR Toolkit UI", style="Title.TLabel").pack(anchor="w")
        ttk.Label(
            header,
            text="Native Windows first. WSL fallback is optional per task.",
            style="Subtitle.TLabel",
        ).pack(anchor="w", pady=(4, 0))

        workspace = ttk.Frame(root, style="App.TFrame")
        workspace.pack(fill="both", expand=True, pady=(12, 10))

        self.notebook = ttk.Notebook(workspace)
        self.notebook.pack(fill="both", expand=True)

        self._build_parser_tab()
        self._build_mft_tab()

        log_card = ttk.Frame(root, style="Card.TFrame", padding=10)
        log_card.pack(fill="both", expand=True)

        log_top = ttk.Frame(log_card, style="Card.TFrame")
        log_top.pack(fill="x")
        ttk.Label(log_top, text="Execution Log", style="Field.TLabel").pack(side="left")
        ttk.Button(log_top, text="Clear", style="Secondary.TButton", command=self._clear_log).pack(side="right")

        text_container = ttk.Frame(log_card, style="Card.TFrame")
        text_container.pack(fill="both", expand=True, pady=(8, 0))
        self.log_text = tk.Text(
            text_container,
            bg="#081321",
            fg="#D5E6F8",
            insertbackground="#D5E6F8",
            relief="flat",
            padx=8,
            pady=8,
            wrap="word",
            font=("Consolas", 10),
        )
        self.log_text.pack(side="left", fill="both", expand=True)
        scroll = ttk.Scrollbar(text_container, orient="vertical", command=self.log_text.yview)
        scroll.pack(side="right", fill="y")
        self.log_text.configure(yscrollcommand=scroll.set)
        self.log_text.tag_configure("error", foreground="#FF8A80")
        self.log_text.tag_configure("ok", foreground="#80F0AF")
        self.log_text.tag_configure("info", foreground="#C9D9EA")

        status_row = ttk.Frame(root, style="App.TFrame")
        status_row.pack(fill="x", pady=(8, 0))
        self.status_var = tk.StringVar(value="Idle")
        ttk.Label(status_row, textvariable=self.status_var, style="Status.TLabel").pack(side="left")
        self.progress = ttk.Progressbar(status_row, mode="indeterminate", length=220)
        self.progress.pack(side="right")

    def _build_parser_tab(self) -> None:
        tab = ttk.Frame(self.notebook, style="Card.TFrame", padding=14)
        self.notebook.add(tab, text="Artifact Parser")

        self.parser_base_dir = tk.StringVar(value=os.getcwd())
        self.parser_mode = tk.StringVar(value="HX")
        self.parser_no_wsl = tk.BooleanVar(value=False)

        ttk.Label(tab, text="Input Base Folder", style="Field.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Entry(tab, textvariable=self.parser_base_dir, width=86).grid(row=1, column=0, sticky="ew", pady=(3, 8))
        ttk.Button(tab, text="Browse", style="Secondary.TButton", command=self._pick_parser_base_dir).grid(
            row=1, column=1, padx=(8, 0), sticky="ew"
        )

        ttk.Label(tab, text="Mode", style="Field.TLabel").grid(row=2, column=0, sticky="w")
        mode_box = ttk.Combobox(tab, values=["HX", "KAPE"], textvariable=self.parser_mode, width=18, state="readonly")
        mode_box.grid(row=3, column=0, sticky="w", pady=(3, 10))

        ttk.Checkbutton(tab, text="Disable WSL fallback (native tools only)", variable=self.parser_no_wsl).grid(
            row=4, column=0, sticky="w"
        )

        self.parser_run_btn = ttk.Button(tab, text="Run Artifact Parser", style="Primary.TButton", command=self._run_parser)
        self.parser_run_btn.grid(row=5, column=0, sticky="w", pady=(14, 0))

        tab.columnconfigure(0, weight=1)

    def _build_mft_tab(self) -> None:
        tab = ttk.Frame(self.notebook, style="Card.TFrame", padding=14)
        self.notebook.add(tab, text="MFT Timeliner")

        self.mft_file = tk.StringVar()
        self.mft_output = tk.StringVar()
        self.mft_date = tk.StringVar()
        self.mft_delete_body = tk.BooleanVar(value=True)
        self.mft_no_wsl = tk.BooleanVar(value=False)

        ttk.Label(tab, text="$MFT or ZIP File", style="Field.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Entry(tab, textvariable=self.mft_file, width=86).grid(row=1, column=0, sticky="ew", pady=(3, 8))
        ttk.Button(tab, text="Browse", style="Secondary.TButton", command=self._pick_mft_file).grid(
            row=1, column=1, padx=(8, 0), sticky="ew"
        )

        ttk.Label(tab, text="Output Folder (optional)", style="Field.TLabel").grid(row=2, column=0, sticky="w")
        ttk.Entry(tab, textvariable=self.mft_output, width=86).grid(row=3, column=0, sticky="ew", pady=(3, 8))
        ttk.Button(tab, text="Browse", style="Secondary.TButton", command=self._pick_mft_output).grid(
            row=3, column=1, padx=(8, 0), sticky="ew"
        )

        ttk.Label(tab, text="Date Range (optional: YYYY-MM-DD..YYYY-MM-DD)", style="Field.TLabel").grid(
            row=4, column=0, sticky="w"
        )
        ttk.Entry(tab, textvariable=self.mft_date, width=38).grid(row=5, column=0, sticky="w", pady=(3, 8))

        ttk.Checkbutton(tab, text="Delete output-mftecmd.body after run", variable=self.mft_delete_body).grid(
            row=6, column=0, sticky="w"
        )
        ttk.Checkbutton(tab, text="Disable WSL fallback (native tools only)", variable=self.mft_no_wsl).grid(
            row=7, column=0, sticky="w", pady=(4, 0)
        )

        self.mft_run_btn = ttk.Button(tab, text="Run MFT Timeliner", style="Primary.TButton", command=self._run_mft)
        self.mft_run_btn.grid(row=8, column=0, sticky="w", pady=(14, 0))

        tab.columnconfigure(0, weight=1)

    def _pick_parser_base_dir(self) -> None:
        path = filedialog.askdirectory(title="Select base folder")
        if path:
            self.parser_base_dir.set(path)

    def _pick_mft_file(self) -> None:
        path = filedialog.askopenfilename(
            title="Select $MFT or ZIP",
            filetypes=[("MFT and ZIP", "*$MFT*;*.zip"), ("All files", "*.*")],
        )
        if path:
            self.mft_file.set(path)

    def _pick_mft_output(self) -> None:
        path = filedialog.askdirectory(title="Select output folder")
        if path:
            self.mft_output.set(path)

    def _run_parser(self) -> None:
        base_dir = self.parser_base_dir.get().strip()
        if not base_dir or not os.path.isdir(base_dir):
            messagebox.showerror("Invalid folder", "Please select a valid base folder.")
            return

        self._start_worker(
            self._task_parser,
            self.parser_mode.get(),
            base_dir,
            self.parser_no_wsl.get(),
        )

    def _run_mft(self) -> None:
        mft_file = self.mft_file.get().strip()
        if not mft_file or not os.path.exists(mft_file):
            messagebox.showerror("Invalid file", "Please select a valid $MFT or ZIP file.")
            return

        output = self.mft_output.get().strip() or None
        if output and not os.path.isdir(output):
            messagebox.showerror("Invalid output folder", "Selected output folder does not exist.")
            return

        date_range = self.mft_date.get().strip() or None

        self._start_worker(
            self._task_mft,
            mft_file,
            output,
            date_range,
            self.mft_delete_body.get(),
            self.mft_no_wsl.get(),
        )

    def _start_worker(self, target, *args) -> None:
        if self.worker and self.worker.is_alive():
            messagebox.showinfo("Busy", "Another task is still running.")
            return

        self._set_busy(True)
        self.worker = threading.Thread(target=self._task_wrapper, args=(target, args), daemon=True)
        self.worker.start()

    def _task_wrapper(self, task, args) -> None:
        try:
            task(*args)
            self.log_queue.put(("done", "Completed"))
        except Exception as exc:
            details = "".join(traceback.format_exception(exc))
            self.log_queue.put(("error", f"{exc}\n{details}"))

    def _task_parser(self, mode: str, base_dir: str, no_wsl: bool) -> None:
        self.log_queue.put(("status", "Running artifact parser..."))
        run_pipeline(
            mode=mode,
            base_dir=base_dir,
            allow_wsl_fallback=not no_wsl,
            logger=self._queue_logger,
        )

    def _task_mft(
        self,
        mft_file: str,
        output_dir: str | None,
        date_range: str | None,
        delete_body: bool,
        no_wsl: bool,
    ) -> None:
        self.log_queue.put(("status", "Running MFT timeliner..."))
        final_path = run_mft_timeline(
            file_path=mft_file,
            date_range=date_range,
            output_dir=output_dir,
            delete_body=delete_body,
            allow_wsl_fallback=not no_wsl,
            logger=self._queue_logger,
        )
        self.log_queue.put(("log", f"[+] Output: {final_path}"))

    def _queue_logger(self, message: str) -> None:
        self.log_queue.put(("log", message))

    def _drain_queue(self) -> None:
        while True:
            try:
                event, payload = self.log_queue.get_nowait()
            except queue.Empty:
                break

            if event == "log":
                tag = "info"
                if "[!]" in payload:
                    tag = "error"
                elif "[+]" in payload:
                    tag = "ok"
                self.log_text.insert("end", payload + "\n", tag)
                self.log_text.see("end")
            elif event == "status":
                self.status_var.set(payload)
            elif event == "done":
                self.status_var.set("Idle")
                self._set_busy(False)
            elif event == "error":
                self.log_text.insert("end", payload + "\n", "error")
                self.log_text.see("end")
                self.status_var.set("Failed")
                self._set_busy(False)
                messagebox.showerror("Task failed", "Execution failed. Check log output for details.")

        self.after(100, self._drain_queue)

    def _set_busy(self, busy: bool) -> None:
        state = "disabled" if busy else "normal"
        self.parser_run_btn.configure(state=state)
        self.mft_run_btn.configure(state=state)

        if busy:
            self.progress.start(9)
            self.status_var.set("Working...")
        else:
            self.progress.stop()
            if self.status_var.get() != "Failed":
                self.status_var.set("Idle")

    def _clear_log(self) -> None:
        self.log_text.delete("1.0", "end")


def main() -> None:
    app = DFIRTkApp()
    app.mainloop()


if __name__ == "__main__":
    main()
