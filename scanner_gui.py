"""Simple window for network_scanner.py. Keep both files in the same folder."""
import os
import queue
import subprocess
import sys
import threading
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import messagebox, scrolledtext, ttk

FOLDER = Path(__file__).resolve().parent
SCANNER = FOLDER / "network_scanner.py"
DASHBOARD = FOLDER / "network_dashboard.html"


class ScannerApp:
    def __init__(self, root):
        self.root = root
        self.process = None
        self.lines = queue.Queue()
        root.title("Network Scanner")
        root.geometry("800x560")

        bar = ttk.Frame(root, padding=8)
        bar.pack(fill="x")
        ttk.Label(bar, text="Monitor (seconds):").pack(side="left")
        self.duration = tk.StringVar(value="60")
        ttk.Spinbox(bar, from_=10, to=3600, increment=10, width=6,
                    textvariable=self.duration).pack(side="left", padx=6)
        self.start_button = ttk.Button(bar, text="Start scan", command=self.start)
        self.start_button.pack(side="left", padx=4)
        self.stop_button = ttk.Button(bar, text="Stop", command=self.stop,
                                      state="disabled")
        self.stop_button.pack(side="left", padx=4)
        ttk.Button(bar, text="Open dashboard",
                   command=self.open_dashboard).pack(side="left", padx=4)

        self.status = tk.StringVar(value="Ready")
        ttk.Label(root, textvariable=self.status, padding=(8, 0)).pack(anchor="w")
        self.output = scrolledtext.ScrolledText(root, font=("Consolas", 10))
        self.output.pack(fill="both", expand=True, padx=8, pady=8)

        root.protocol("WM_DELETE_WINDOW", self.close)

    def start(self):
        if not SCANNER.exists():
            messagebox.showerror("Missing file", f"Cannot find {SCANNER}")
            return
        seconds = self.duration.get().strip()
        if not seconds.isdigit() or int(seconds) < 1:
            messagebox.showerror("Invalid time", "Enter a whole number of seconds.")
            return

        self.output.delete("1.0", "end")
        self.process = subprocess.Popen(
            [sys.executable, "-u", str(SCANNER),
             "--duration", seconds, "--no-prompt"],
            cwd=FOLDER,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            env={**os.environ, "PYTHONIOENCODING": "utf-8"},
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        self.stopped = False
        self.start_button.config(state="disabled")
        self.stop_button.config(state="normal")
        self.status.set("Scanning...")
        threading.Thread(target=self.read_output, daemon=True).start()
        self.root.after(100, self.show_output)

    def read_output(self):
        """Runs in the background so the window stays responsive."""
        for line in self.process.stdout:
            self.lines.put(line)
        self.process.wait()
        self.lines.put(None)

    def show_output(self):
        while not self.lines.empty():
            line = self.lines.get()
            if line is None:
                self.finished()
                return
            self.output.insert("end", line)
            self.output.see("end")
        self.root.after(100, self.show_output)

    def finished(self):
        self.start_button.config(state="normal")
        self.stop_button.config(state="disabled")
        if self.stopped:
            self.status.set("Stopped. This scan was not saved.")
        elif self.process.returncode == 0:
            self.status.set("Finished. Check the results below.")
        else:
            self.status.set("The scan failed. See the messages below.")

    def stop(self):
        if self.process and self.process.poll() is None:
            self.stopped = True
            self.process.terminate()

    def open_dashboard(self):
        if DASHBOARD.exists():
            webbrowser.open(DASHBOARD.as_uri())
        else:
            messagebox.showinfo("No dashboard", "Run a complete scan first.")

    def close(self):
        self.stop()
        self.root.destroy()


if __name__ == "__main__":
    window = tk.Tk()
    ScannerApp(window)
    window.mainloop()
