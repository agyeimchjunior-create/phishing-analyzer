import tkinter as tk
from tkinter import messagebox, filedialog
try:
    import customtkinter as ctk
except ModuleNotFoundError:
    print("Missing dependency: customtkinter is required to run this app.")
    print("Install it with: pip install customtkinter")
    raise
import re
from analyzer import analyze as analyze_message
import threading
import time
from datetime import datetime
import json
import os
import webbrowser
from urllib.parse import urlparse

# Optional PDF export library
try:
    from reportlab.lib.pagesizes import letter
    from reportlab.pdfgen import canvas
    HAS_REPORTLAB = True
except Exception:
    HAS_REPORTLAB = False


class PhishingAnalyzerApp(ctk.CTk):
    """
    Phishing Awareness Analyzer

    Single-file CustomTkinter app that demonstrates a SOC-style dashboard for
    analyzing messages for phishing indicators. Uses a rule-based engine to
    detect keywords, URLs, requests for credentials, urgency language and
    simple fake-domain heuristics.

    The app is intentionally beginner-friendly and organized using OOP.
    """

    def __init__(self):
        super().__init__()

        # ---------- App Window & Theme ----------
        self.title("Phishing Awareness Analyzer")
        self.geometry("1100x720")
        self.minsize(900, 600)
        ctk.set_appearance_mode("Dark")
        # Use a custom accent color dictionary (neon yellow)
        try:
            ctk.set_default_color_theme({
                "color_primary": "#FFD700",
                "color_secondary": "#1f6aa5",
            })
        except Exception:
            # older versions accept string theme names only
            pass

        # Colors
        self.bg_color = "#0D0D0D"
        self.accent = "#FFD700"

        # ---------- Data & Persistence ----------
        self.suspicious_keywords = [
            "urgent", "verify", "login", "suspended", "password",
            "account locked", "otp", "click here",
        ]

        self.stats_file = os.path.join(os.path.dirname(__file__), "stats.json")
        self.stats = self._load_stats()

        # Internal state
        self.current_flags = []
        self.analysis_timestamp = None

        # ---------- Layout configuration ----------
        self.grid_columnconfigure(0, weight=2)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        # Left: Message Analysis Panel
        left_frame = ctk.CTkFrame(self, fg_color=self.bg_color)
        left_frame.grid(row=0, column=0, sticky="nsew", padx=12, pady=12)
        left_frame.grid_rowconfigure(2, weight=1)

        title = ctk.CTkLabel(left_frame, text="📧 Message Analysis", font=ctk.CTkFont(size=20, weight="bold"), text_color=self.accent)
        title.grid(row=0, column=0, sticky="w", pady=(6, 6))

        # Optional sender entry (helps detect spoofing)
        sender_frame = ctk.CTkFrame(left_frame, fg_color="#111111")
        sender_frame.grid(row=1, column=0, sticky="ew", pady=(0, 6))
        sender_frame.grid_columnconfigure(1, weight=1)
        s_label = ctk.CTkLabel(sender_frame, text="Sender (optional):", width=140)
        s_label.grid(row=0, column=0, padx=6, pady=6)
        self.sender_entry = ctk.CTkEntry(sender_frame, placeholder_text="e.g. support@bank-example.com")
        self.sender_entry.grid(row=0, column=1, padx=6, pady=6, sticky="ew")

        # Text area for message
        self.textbox = ctk.CTkTextbox(left_frame, wrap="word", height=420, fg_color="#111111")
        self.textbox.grid(row=2, column=0, sticky="nsew", pady=(6, 6))

        # Buttons (Analyze, Clear, Export)
        btn_frame = ctk.CTkFrame(left_frame, fg_color="#111111")
        btn_frame.grid(row=3, column=0, sticky="ew")
        btn_frame.grid_columnconfigure((0, 1, 2, 3), weight=1)

        self.analyze_btn = ctk.CTkButton(btn_frame, text="Analyze", fg_color=self.accent, hover_color="#e5be00", command=self.start_analysis)
        self.analyze_btn.grid(row=0, column=0, padx=6, pady=8, sticky="ew")

        self.clear_btn = ctk.CTkButton(btn_frame, text="Clear", command=self.clear_all)
        self.clear_btn.grid(row=0, column=1, padx=6, pady=8, sticky="ew")

        self.export_btn = ctk.CTkButton(btn_frame, text="Export Report", command=self.export_report)
        self.export_btn.grid(row=0, column=2, padx=6, pady=8, sticky="ew")

        # animated loading label
        self.loading_label = ctk.CTkLabel(btn_frame, text="", text_color=self.accent)
        self.loading_label.grid(row=0, column=3, padx=6, pady=8)

        # Right: Dashboard panels
        right_frame = ctk.CTkFrame(self, fg_color=self.bg_color)
        right_frame.grid(row=0, column=1, sticky="nsew", padx=12, pady=12)
        right_frame.grid_rowconfigure((0, 1, 2), weight=1)

        # Risk Meter
        meter_frame = ctk.CTkFrame(right_frame, fg_color="#111111")
        meter_frame.grid(row=0, column=0, sticky="nsew", pady=(0, 6))
        meter_frame.grid_columnconfigure(0, weight=1)
        m_label = ctk.CTkLabel(meter_frame, text="🛡️ Risk Score", font=ctk.CTkFont(size=18, weight="bold"), text_color=self.accent)
        m_label.grid(row=0, column=0, pady=6)

        # Create a Canvas for a radial gauge. Using CTkCanvas isn't necessary but works.
        self.gauge = tk.Canvas(meter_frame, width=220, height=220, highlightthickness=0, bg=self.bg_color)
        self.gauge.grid(row=1, column=0, pady=6)
        self.gauge_percent_label = ctk.CTkLabel(meter_frame, text="0%", font=ctk.CTkFont(size=22, weight="bold"))
        self.gauge_percent_label.grid(row=2, column=0, pady=6)
        self.threat_label = ctk.CTkLabel(meter_frame, text="Threat Level: Safe", text_color="#66ff66")
        self.threat_label.grid(row=3, column=0, pady=(0, 6))

        # Red Flags Panel
        flags_frame = ctk.CTkFrame(right_frame, fg_color="#111111")
        flags_frame.grid(row=1, column=0, sticky="nsew", pady=(0, 6))
        f_label = ctk.CTkLabel(flags_frame, text="🚩 Red Flags", font=ctk.CTkFont(size=16, weight="bold"), text_color=self.accent)
        f_label.grid(row=0, column=0, sticky="w", pady=6, padx=6)
        self.flags_box = ctk.CTkTextbox(flags_frame, height=140, fg_color="#0f0f0f", state="disabled")
        self.flags_box.grid(row=1, column=0, sticky="nsew", padx=6, pady=6)

        # Indicators / Dashboard
        indicators_frame = ctk.CTkFrame(right_frame, fg_color="#111111")
        indicators_frame.grid(row=2, column=0, sticky="nsew")
        i_label = ctk.CTkLabel(indicators_frame, text="📊 Phishing Indicators", font=ctk.CTkFont(size=16, weight="bold"), text_color=self.accent)
        i_label.grid(row=0, column=0, sticky="w", pady=6, padx=6)

        self.indicators = {}
        rows = [
            "Suspicious Keywords Count", "Suspicious Links Count", "Fake Domain Status",
            "Urgency Level", "Requests Personal Information", "Spoofed Sender Likelihood",
        ]
        for i, rname in enumerate(rows, start=1):
            lbl = ctk.CTkLabel(indicators_frame, text=f"{rname}: 0", anchor="w")
            lbl.grid(row=i, column=0, sticky="ew", padx=8, pady=4)
            self.indicators[rname] = lbl

        # Bottom: Recommendations and Safety Tips
        bottom_frame = ctk.CTkFrame(self, fg_color="#0b0b0b")
        bottom_frame.grid(row=1, column=0, columnspan=2, sticky="ew", padx=12, pady=(0, 12))
        bottom_frame.grid_columnconfigure((0, 1), weight=1)

        rec_frame = ctk.CTkFrame(bottom_frame, fg_color="#111111")
        rec_frame.grid(row=0, column=0, sticky="nsew", padx=(0, 6), pady=12)
        rec_label = ctk.CTkLabel(rec_frame, text="Recommendations", font=ctk.CTkFont(size=14, weight="bold"), text_color=self.accent)
        rec_label.grid(row=0, column=0, sticky="w", pady=6, padx=6)
        self.rec_box = ctk.CTkTextbox(rec_frame, height=120, fg_color="#0f0f0f", state="disabled")
        self.rec_box.grid(row=1, column=0, sticky="nsew", padx=6, pady=6)

        tips_frame = ctk.CTkFrame(bottom_frame, fg_color="#111111")
        tips_frame.grid(row=0, column=1, sticky="nsew", padx=(6, 0), pady=12)
        tips_label = ctk.CTkLabel(tips_frame, text="Safety Tips", font=ctk.CTkFont(size=14, weight="bold"), text_color=self.accent)
        tips_label.grid(row=0, column=0, sticky="w", pady=6, padx=6)
        tips = [
            "Verify sender address", "Hover before clicking links", "Avoid sharing passwords",
            "Report suspicious messages", "Think before you click",
        ]
        tips_text = "\n".join([f"• {t}" for t in tips])
        tips_box = ctk.CTkLabel(tips_frame, text=tips_text, justify="left")
        tips_box.grid(row=1, column=0, sticky="w", padx=6, pady=6)

        # Status bar and stats
        status_frame = ctk.CTkFrame(self, fg_color="#070707")
        status_frame.grid(row=2, column=0, columnspan=2, sticky="ew")
        status_frame.grid_columnconfigure(1, weight=1)
        self.status_label = ctk.CTkLabel(status_frame, text="Ready", fg_color="#070707")
        self.status_label.grid(row=0, column=0, sticky="w", padx=8, pady=6)

        self.stats_label = ctk.CTkLabel(status_frame, text=self._get_stats_text(), anchor="e")
        self.stats_label.grid(row=0, column=1, sticky="e", padx=8, pady=6)

        # initial draw
        self._draw_gauge(0)

    # ----------------- Persistence -----------------
    def _load_stats(self):
        default = {"total": 0, "safe": 0, "suspicious": 0, "malicious": 0}
        try:
            if os.path.exists(self.stats_file):
                with open(self.stats_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    return {**default, **data}
        except Exception:
            pass
        return default

    def _save_stats(self):
        try:
            with open(self.stats_file, "w", encoding="utf-8") as f:
                json.dump(self.stats, f, indent=2)
        except Exception:
            pass

    def _get_stats_text(self):
        return f"Analyses: {self.stats['total']}  •  Safe: {self.stats['safe']}  •  Suspicious: {self.stats['suspicious']}  •  Malicious: {self.stats['malicious']}"

    # ----------------- Analysis Flow -----------------
    def start_analysis(self):
        """Begin analysis in a background thread so the UI stays responsive."""
        message = self.textbox.get("1.0", "end").strip()
        if not message:
            messagebox.showinfo("No message", "Please paste a message to analyze.")
            return

        # disable analyze and show animation
        self.analyze_btn.configure(state="disabled")
        self._animate_loading(True)
        threading.Thread(target=self._analyze_background, args=(message,), daemon=True).start()

    def _analyze_background(self, message):
        # small simulated delay to show animation
        time.sleep(0.5)
        result = analyze_message(message, sender=self.sender_entry.get().strip())
        # schedule UI update on the main thread
        self.after(10, lambda: self._update_ui_after_analysis(result))

    def _animate_loading(self, enable=True):
        # simple animated dots in the loading label
        if enable:
            self.loading = True

            def loop(i=0):
                if getattr(self, 'loading', False):
                    dots = '.' * (i % 4)
                    self.loading_label.configure(text=f"Analyzing{dots}")
                    self.after(350, lambda: loop(i+1))

            loop()
        else:
            self.loading = False
            self.loading_label.configure(text="")

    # ----------------- UI Update after analysis -----------------
    def _update_ui_after_analysis(self, result):
        # Stop animation and re-enable analyze button
        self._animate_loading(False)
        self.analyze_btn.configure(state="normal")

        # Update gauge
        self._draw_gauge(result['score'], result['color'])
        self.gauge_percent_label.configure(text=f"{result['score']}%")
        self.threat_label.configure(text=f"Threat Level: {result['level']}", text_color=result['color'])

        # Flags
        self.flags_box.configure(state="normal")
        self.flags_box.delete("1.0", "end")
        if result['flags']:
            for f in result['flags']:
                self.flags_box.insert("end", f"• {f}\n")
        else:
            self.flags_box.insert("end", "No immediate red flags detected.\n")
        self.flags_box.configure(state="disabled")

        # Indicators
        self.indicators["Suspicious Keywords Count"].configure(text=f"Suspicious Keywords Count: {len(result['keywords'])}")
        self.indicators["Suspicious Links Count"].configure(text=f"Suspicious Links Count: {len(result['urls'])}")
        fake_status = "Yes" if result['fake_domains'] or result['ip_links'] else "No"
        self.indicators["Fake Domain Status"].configure(text=f"Fake Domain Status: {fake_status}")
        urgency_level = "High" if len(result['urgency_found']) > 0 else "Low"
        self.indicators["Urgency Level"].configure(text=f"Urgency Level: {urgency_level}")
        self.indicators["Requests Personal Information"].configure(text=f"Requests Personal Information: {len(result['creds_found'])>0}")
        self.indicators["Spoofed Sender Likelihood"].configure(text=f"Spoofed Sender Likelihood: {result['spoof_likelihood']}")

        # Recommendations
        self.rec_box.configure(state="normal")
        self.rec_box.delete("1.0", "end")
        for r in result['recommendations']:
            self.rec_box.insert("end", f"• {r}\n")
        self.rec_box.configure(state="disabled")

        # timestamp and status
        self.analysis_timestamp = result['timestamp']
        self.status_label.configure(text=f"Last analyzed: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

        # Update stats and persist
        self.stats['total'] += 1
        if result['category'] == 'safe':
            self.stats['safe'] += 1
        elif result['category'] == 'suspicious':
            self.stats['suspicious'] += 1
        else:
            self.stats['malicious'] += 1
        self._save_stats()
        self.stats_label.configure(text=self._get_stats_text())

    # ----------------- Gauge rendering -----------------
    def _draw_gauge(self, percent, color="#66ff66"):
        """Draw a simple radial gauge on the canvas (percent 0-100)."""
        self.gauge.delete("all")
        w = 220
        h = 220
        pad = 12
        start = 90
        extent = - (percent / 100.0) * 360

        # background ring
        self.gauge.create_oval(pad, pad, w-pad, h-pad, outline="#1a1a1a", width=18)
        # colored arc representing risk
        self.gauge.create_arc(pad, pad, w-pad, h-pad, start=start, extent=extent, style='arc', outline=color, width=18)
        # percentage text in center
        self.gauge.create_text(w/2, h/2, text=f"{percent}%", fill="#ffffff", font=(None, 18, 'bold'))

    # ----------------- Export / Reporting -----------------
    def export_report(self):
        """Export the current analysis to TXT or PDF (PDF requires reportlab)."""
        text = self.textbox.get("1.0", "end").strip()
        if not text:
            messagebox.showinfo("No message", "Nothing to export. Analyze a message first.")
            return
        # run analysis to include freshest results in report
        result = analyze_message(text, sender=self.sender_entry.get().strip())
        report = self._compose_report(text, result)

        filetypes = [("Text File", "*.txt")]
        if HAS_REPORTLAB:
            filetypes.insert(0, ("PDF File", "*.pdf"))

        path = filedialog.asksaveasfilename(defaultextension='.txt', filetypes=filetypes)
        if not path:
            return

        try:
            if path.lower().endswith('.pdf'):
                if not HAS_REPORTLAB:
                    messagebox.showwarning("Missing package", "PDF export requires reportlab. Falling back to TXT.")
                    path = path[:-4] + '.txt'
                else:
                    self._export_pdf(path, report)
                    messagebox.showinfo("Exported", f"Report exported to {path}")
                    return

            # TXT export
            with open(path, 'w', encoding='utf-8') as f:
                f.write(report)
            messagebox.showinfo("Exported", f"Report exported to {path}")
        except Exception as e:
            messagebox.showerror("Export failed", str(e))

    def _compose_report(self, text, result):
        lines = []
        lines.append("Phishing Awareness Analyzer Report")
        lines.append(f"Timestamp: {result['timestamp']}")
        lines.append("")
        lines.append("Original Message:")
        lines.append(text)
        lines.append("")
        lines.append(f"Risk Score: {result['score']}%")
        lines.append(f"Threat Level: {result['level']}")
        lines.append("")
        lines.append("Red Flags:")
        if result['flags']:
            for f in result['flags']:
                lines.append(f"- {f}")
        else:
            lines.append("- None detected")
        lines.append("")
        lines.append("Recommendations:")
        for r in result['recommendations']:
            lines.append(f"- {r}")
        return "\n".join(lines)

    def _export_pdf(self, path, report_text):
        # Very small PDF writer using reportlab
        c = canvas.Canvas(path, pagesize=letter)
        width, height = letter
        x = 40
        y = height - 40
        for line in report_text.split('\n'):
            c.drawString(x, y, line)
            y -= 14
            if y < 40:
                c.showPage()
                y = height - 40
        c.save()

    # ----------------- Misc -----------------
    def clear_all(self):
        self.textbox.delete('1.0', 'end')
        self.sender_entry.delete(0, 'end')
        self.flags_box.configure(state='normal')
        self.flags_box.delete('1.0', 'end')
        self.flags_box.configure(state='disabled')
        self.rec_box.configure(state='normal')
        self.rec_box.delete('1.0', 'end')
        self.rec_box.configure(state='disabled')
        self._draw_gauge(0)
        self.gauge_percent_label.configure(text="0%")
        self.threat_label.configure(text="Threat Level: Safe", text_color="#66ff66")


def main():
    # Check for CustomTkinter availability
    try:
        app = PhishingAnalyzerApp()
        app.mainloop()
    except Exception as e:
        print("Failed to start application:", e)


if __name__ == '__main__':
    main()
