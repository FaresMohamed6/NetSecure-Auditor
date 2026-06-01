import socket
import threading
import subprocess
import tkinter as tk
from tkinter import ttk
from tkinter.scrolledtext import ScrolledText
from datetime import datetime
import psutil
import webbrowser

COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "TELNET",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    3306: "MYSQL",
    3389: "RDP"
}


class NetSecureAuditor:

    def __init__(self, root):
        self.root = root
        self.root.title("NetSecure Auditor")
        self.root.configure(bg="#0d1117")
        
        screen_width = self.root.winfo_screenwidth()
        screen_height = self.root.winfo_screenheight()
        
        window_width = int(screen_width * 0.85)
        window_height = int(screen_height * 0.85)
        
        position_top = int((screen_height / 2) - (window_height / 2))
        position_right = int((screen_width / 2) - (window_width / 2))
        
        self.root.geometry(f"{window_width}x{window_height}+{position_right}+{position_top}")
        self.root.minsize(1000, 700)
        
        self.root.grid_rowconfigure(4, weight=1)
        self.root.grid_columnconfigure(0, weight=1)

        self.is_running = False
        self.stop_requested = False

        title = tk.Label(
            root,
            text="NetSecure Auditor",
            font=("Consolas", 26, "bold"),
            fg="#58a6ff",
            bg="#0d1117"
        )
        title.grid(row=0, column=0, pady=(15, 5), sticky="n")

        subtitle = tk.Label(
            root,
            text="Python-Based Network Security & Reconnaissance Tool",
            font=("Consolas", 11),
            fg="#8b949e",
            bg="#0d1117"
        )
        subtitle.grid(row=1, column=0, pady=(0, 10), sticky="n")

        self.placeholder = "Enter Target IP"
        self.target_entry = tk.Entry(
            root,
            width=40,
            font=("Consolas", 13),
            bg="#161b22",
            fg="gray",
            insertbackground="white",
            relief="flat",
            justify="center"
        )
        self.target_entry.grid(row=2, column=0, pady=10, ipady=6)
        self.target_entry.insert(0, self.placeholder)
        self.target_entry.bind("<FocusIn>", self.clear_placeholder)
        self.target_entry.bind("<FocusOut>", self.restore_placeholder)

        interface_frame = tk.Frame(root, bg="#0d1117")
        interface_frame.grid(row=3, column=0, pady=5)
        
        interface_label = tk.Label(
            interface_frame,
            text="Network Interface: ",
            font=("Consolas", 10, "bold"),
            fg="#58a6ff",
            bg="#0d1117"
        )
        interface_label.pack(side=tk.LEFT, padx=5)
        
        self.interface_combo = ttk.Combobox(
            interface_frame,
            width=35,
            font=("Consolas", 10),
            state="readonly"
        )
        self.interface_combo.pack(side=tk.LEFT, padx=5)
        self.load_interfaces()

        button_frame = tk.Frame(root, bg="#0d1117")
        button_frame.grid(row=4, column=0, pady=10, sticky="n")

        button_style = {
            "font": ("Consolas", 10, "bold"),
            "bg": "#161b22",
            "fg": "#58a6ff",
            "activebackground": "#21262d",
            "activeforeground": "white",
            "relief": "flat",
            "width": 16,
            "height": 2,
            "cursor": "hand2"
        }

        stop_button_style = button_style.copy()
        stop_button_style.update({"fg": "#ff7b72", "activeforeground": "#ff7b72", "width": 14})

        self.btn_analysis = tk.Button(button_frame, text="Device Analysis", command=self.start_device_analysis_thread, **button_style)
        self.btn_analysis.grid(row=0, column=0, padx=4, pady=5)

        self.btn_scan = tk.Button(button_frame, text="Port Scanner", command=self.start_scan_thread, **button_style)
        self.btn_scan.grid(row=0, column=1, padx=4, pady=5)

        self.btn_discovery = tk.Button(button_frame, text="Network Discovery", command=self.start_discovery_thread, **button_style)
        self.btn_discovery.grid(row=0, column=2, padx=4, pady=5)

        self.btn_stop = tk.Button(button_frame, text="Stop Process", command=self.stop_process, **stop_button_style)
        self.btn_stop.grid(row=0, column=3, padx=4, pady=5)

        self.btn_clear = tk.Button(button_frame, text="Clear Output", command=self.clear_output, **button_style)
        self.btn_clear.grid(row=0, column=4, padx=4, pady=5)

        self.btn_about = tk.Button(button_frame, text="About", command=self.about_window, **button_style)
        self.btn_about.grid(row=0, column=5, padx=4, pady=5)

        self.output = ScrolledText(
            root,
            font=("Consolas", 10),
            bg="#010409",
            fg="#c9d1d9",
            insertbackground="white",
            relief="flat"
        )
        self.output.grid(row=5, column=0, padx=20, pady=10, sticky="nsew")
        self.root.grid_rowconfigure(5, weight=1) 
        self.output.config(state=tk.DISABLED)

        self.output.tag_config("header", foreground="#58a6ff", font=("Consolas", 11, "bold"))
        self.output.tag_config("success", foreground="#7ee787", font=("Consolas", 10, "bold"))
        self.output.tag_config("error", foreground="#ff7b72", font=("Consolas", 10, "bold"))
        self.output.tag_config("info", foreground="#d2a8ff")
        self.output.tag_config("accent", foreground="#ffa657", font=("Consolas", 10, "bold"))

        footer = tk.Label(
            root,
            text="Powered by Fares Mohamed | Version 1.0",
            font=("Consolas", 9),
            fg="#8b949e",
            bg="#0d1117"
        )
        footer.grid(row=6, column=0, pady=10, sticky="s")

    def lock_gui_running(self):
        self.is_running = True
        self.stop_requested = False
        self.btn_analysis.config(state=tk.DISABLED)
        self.btn_scan.config(state=tk.DISABLED)
        self.btn_discovery.config(state=tk.DISABLED)
        self.btn_clear.config(state=tk.DISABLED)
        self.btn_about.config(state=tk.DISABLED)
        self.target_entry.config(state=tk.DISABLED)
        self.interface_combo.config(state=tk.DISABLED)
        self.btn_stop.config(state=tk.NORMAL)

    def unlock_gui_finished(self):
        self.is_running = False
        self.stop_requested = False
        self.btn_analysis.config(state=tk.NORMAL)
        self.btn_scan.config(state=tk.NORMAL)
        self.btn_discovery.config(state=tk.NORMAL)
        self.btn_clear.config(state=tk.NORMAL)
        self.btn_about.config(state=tk.NORMAL)
        self.target_entry.config(state=tk.NORMAL)
        self.interface_combo.config(state=tk.NORMAL)

    def stop_process(self):
        if self.is_running:
            self.stop_requested = True
            self.write_output("\n[!] Stop request sent. Terminating active process immediately...", "error")
            self.btn_stop.config(state=tk.DISABLED)
        else:
            self.write_output("[*] No active processes are currently running.", "info")

    def clear_placeholder(self, event):
        if self.target_entry.get() == self.placeholder:
            self.target_entry.delete(0, tk.END)
            self.target_entry.config(fg="#c9d1d9")

    def restore_placeholder(self, event):
        if not self.target_entry.get():
            self.target_entry.insert(0, self.placeholder)
            self.target_entry.config(fg="gray")

    def write_output(self, text, tag=None):
        self.output.config(state=tk.NORMAL)
        if tag:
            self.output.insert(tk.END, text + "\n", tag)
        else:
            self.output.insert(tk.END, text + "\n")
        self.output.see(tk.END)
        self.output.config(state=tk.DISABLED)

    def clear_output(self):
        self.output.config(state=tk.NORMAL)
        self.output.delete(1.0, tk.END)
        self.output.config(state=tk.DISABLED)

    def load_interfaces(self):
        interfaces = []
        addrs = psutil.net_if_addrs()
        for interface in addrs:
            interfaces.append(interface)
        self.interface_combo['values'] = interfaces
        if interfaces:
            self.interface_combo.current(0)

    def get_selected_interface_ip(self):
        selected = self.interface_combo.get()
        addrs = psutil.net_if_addrs()
        if selected in addrs:
            for addr in addrs[selected]:
                if addr.family == socket.AF_INET:
                    return addr.address
        return None

    def get_mac_address(self, ip):
        try:
            subprocess.run(["ping", "-n", "1", "-w", "200", ip], stdout=subprocess.DEVNULL)
            arp_output = subprocess.check_output("arp -a", shell=True).decode()
            lines = arp_output.splitlines()
            for line in lines:
                if ip in line:
                    words = line.split()
                    for word in words:
                        if "-" in word and len(word) >= 17:
                            return word.upper()
        except:
            pass
        return "NOT FOUND"

    def create_custom_report(self, process_name, target, details, is_interrupted=False):
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_target = str(target).replace(".", "_").replace("/", "-").strip()
        filename = f"{process_name}_{safe_target}_{timestamp}.txt"
        
        try:
            with open(filename, "w", encoding="utf-8") as report:
                report.write("==================================================\n")
                report.write("               NETSECURE AUDITOR REPORT           \n")
                report.write("==================================================\n")
                report.write(f"Operation Type : {process_name.replace('_', ' ').upper()}\n")
                report.write(f"Target/Scope   : {target}\n")
                report.write(f"Execution Time : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                
                if is_interrupted:
                    report.write("Execution Status: [⚠️ TERMINATED/STOPPED BY USER]\n")
                else:
                    report.write("Execution Status: [✅ COMPLETED SUCCESSFULLY]\n")
                    
                report.write("--------------------------------------------------\n\n")
                report.write("[*] LOGGED DETAILS & CAPTURED DATA:\n")
                report.write(details)
                report.write("\n\n==================================================\n")
                report.write("Powered by Fares Mohamed | Network Security System\n")
                report.write("==================================================\n")
            
            self.write_output(f"[+] Operational log saved independently: {filename}", "info")
        except Exception as e:
            self.write_output(f"[ERROR] Failed to write file log: {str(e)}", "error")

    def start_device_analysis_thread(self):
        self.clear_output()
        target = self.target_entry.get()
        if target == self.placeholder or not target.strip():
            self.write_output("[ERROR] Please enter a valid Target IP.", "error")
            return
        
        self.lock_gui_running()
        thread = threading.Thread(target=self.device_information, args=(target,))
        thread.daemon = True
        thread.start()

    def device_information(self, target):
        report_details = ""
        is_interrupted = False
        try:
            self.write_output(f"\n[*] Launching Device Analysis on: {target}...", "info")
            
            ping = subprocess.run(
                ["ping", "-n", "1", "-w", "1500", target],
                stdout=subprocess.PIPE,
                text=True
            )

            if self.stop_requested:
                is_interrupted = True
                self.write_output("[!] Process stopped by user.", "error")
                report_details += "Operation stopped by user during primary ping test.\n"
                return

            if ping.returncode != 0:
                self.write_output(f"[ERROR] Host {target} is unreachable or down.", "error")
                report_details += f"Host {target} was flagged as UNREACHABLE or DOWN during initialization.\n"
                return

            latency = "Unknown"
            try:
                output = ping.stdout
                for line in output.splitlines():
                    if "TTL=" in line:
                        latency = line.split("time=")[1].split("ms")[0].strip() + " ms"
            except:
                pass

            try:
                hostname = socket.gethostbyaddr(target)[0]
            except:
                hostname = "Unknown"

            mac_address = self.get_mac_address(target)
            device_type = "Unknown"
            hostname_lower = hostname.lower()

            if "galaxy" in hostname_lower: device_type = "Samsung Android Device"
            elif "iphone" in hostname_lower: device_type = "Apple iPhone"
            elif "windows" in hostname_lower: device_type = "Windows Machine"
            elif "ubuntu" in hostname_lower: device_type = "Linux Machine"
            elif "cisco" in hostname_lower: device_type = "Cisco Router/Switch"

            open_ports = []
            for port in COMMON_PORTS:
                if self.stop_requested:
                    is_interrupted = True
                    self.write_output("[!] Process stopped by user during port audit.", "error")
                    report_details += "Operation was brutally cut short by the operator during common-port scanning.\n"
                    break
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(0.2)
                    result = sock.connect_ex((target, port))
                    if result == 0:
                        open_ports.append(f"{port} ({COMMON_PORTS[port]})")
                    sock.close()
                except:
                    pass

            current_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            report_details += f"Target IP       : {target}\n"
            report_details += f"Hostname        : {hostname}\n"
            report_details += f"MAC Address     : {mac_address}\n"
            report_details += f"Device Type     : {device_type}\n"
            report_details += f"Latency         : {latency}\n"
            report_details += f"Status          : ONLINE\n"
            report_details += f"Detected Ports  : {', '.join(open_ports) if open_ports else 'None Detected'}\n"

            self.write_output("\n+" + "="*55 + "+", "header")
            self.write_output(f"|            AUDIT REPORT FOR: {target:<24} |", "header")
            self.write_output("+" + "="*55 + "+", "header")
            self.write_output(f"| Target IP       : {target:<37} |")
            self.write_output(f"| Hostname        : {hostname:<37} |")
            self.write_output(f"| MAC Address     : {mac_address:<37} |")
            self.write_output(f"| Device Type     : {device_type:<37} |")
            self.write_output(f"| Latency         : {latency:<37} |")
            self.write_output(f"| Status          : {'ONLINE':<37} |", "success")
            self.write_output(f"| Last Scan Time  : {current_time:<37} |")
            
            ports_str = ", ".join(open_ports) if open_ports else "None Detected"
            if len(ports_str) > 35:
                ports_str = ports_str[:32] + "..."
            self.write_output(f"| Open Ports      : {ports_str:<37} |", "accent")
            self.write_output("+" + "-"*55 + "+\n", "header")
        finally:
            if report_details:
                self.create_custom_report("Device_Analysis", target, report_details, is_interrupted)
            self.unlock_gui_finished()

    def start_scan_thread(self):
        self.clear_output()
        target = self.target_entry.get()
        if target == self.placeholder or not target.strip():
            self.write_output("[ERROR] Please enter a valid Target IP.", "error")
            return
        
        self.lock_gui_running()
        thread = threading.Thread(target=self.port_scan, args=(target,))
        thread.daemon = True
        thread.start()

    def scan_port(self, target, port):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.2)
            result = sock.connect_ex((target, port))
            sock.close()
            if result == 0:
                service = COMMON_PORTS.get(port, "Unknown Service")
                return (port, service)
        except:
            pass
        return None

    def port_scan(self, target):
        report_details = ""
        is_interrupted = False
        try:
            start_time = datetime.now()

            self.write_output("="*60, "header")
            self.write_output(f" Launching Port Scan Against: {target}", "header")
            self.write_output(" Range: Ports 1 - 1024 | Real-Time Tracker Enabled", "info")
            self.write_output("="*60 + "\n", "header")

            self.write_output("[*] Scanning starting...", "info")
            
            open_ports = []
            for port in range(1, 1025):
                if self.stop_requested:
                    is_interrupted = True
                    self.write_output("\n[!] Port scanning terminated by user.", "error")
                    report_details += f"\n[⚠️] Scan interrupted by user at port {port}.\n"
                    break

                if port % 10 == 0 or port == 1024:
                    self.output.config(state=tk.NORMAL)
                    self.output.delete("end-2c linestart", "end-1c")
                    self.output.config(state=tk.DISABLED)
                    self.write_output(f"[*] Live Progress: Scanning Port [{port}/1024] ... Please wait", "info")
                    self.root.update_idletasks()

                res = self.scan_port(target, port)
                if res:
                    open_ports.append(res)
                    report_details += f"Port: {res[0]} -> Service: {res[1]}\n"
                    self.output.config(state=tk.NORMAL)
                    self.output.insert("end-2c linestart", f"[+] OPEN PORT: {res[0]} -> Service: {res[1]}\n", "success")
                    self.output.config(state=tk.DISABLED)

            end_time = datetime.now()
            duration = (end_time - start_time).total_seconds()

            summary = f"\nTarget Host   : {target}\nTotal Open    : {len(open_ports)} Ports\nDuration      : {duration:.2f} Seconds\n"
            report_details += f"\n--- SCAN SUMMARY ---\n{summary}"

            self.write_output("\n" + "="*40, "header")
            self.write_output("          SCAN SUMMARY", "header")
            self.write_output("="*40, "header")
            self.write_output(f" Target Host   : {target}")
            self.write_output(f" Total Open    : {len(open_ports)} Ports", "success" if open_ports else None)
            self.write_output(f" Duration      : {duration:.2f} Seconds")
            self.write_output("="*40 + "\n", "header")

        finally:
            if not report_details.strip():
                report_details = "No open ports discovered in range 1-1024."
            self.create_custom_report("Port_Scanner", target, report_details, is_interrupted)
            self.unlock_gui_finished()

    def start_discovery_thread(self):
        self.clear_output()
        self.lock_gui_running()
        thread = threading.Thread(target=self.network_discovery)
        thread.daemon = True
        thread.start()

    def network_discovery(self):
        report_details = ""
        is_interrupted = False
        local_ip = self.get_selected_interface_ip()
        if not local_ip:
            self.write_output("[ERROR] No valid interface or active IP selected.", "error")
            self.unlock_gui_finished()
            return
            
        network = ".".join(local_ip.split(".")[:3])
        
        try:
            self.write_output("="*75, "header")
            self.write_output(f" Starting Network Discovery Tracker on Subnet: {network}.0/24", "header")
            self.write_output(" Live Mapping Network Host Devices... Please wait.", "info")
            self.write_output("="*75 + "\n", "header")

            table_header = f"| {'IP Address':<18} | {'MAC Address':<20} | {'Hostname / Device Label':<28} |"
            separator = "+" + "-"*20 + "+" + "-"*22 + "+" + "-"*30 + "+"
            
            self.write_output(separator, "header")
            self.write_output(table_header, "header")
            self.write_output(separator, "header")

            active_hosts = 0
            report_details += f"Scanned Local Subnet: {network}.0/24\n"
            report_details += f"{separator}\n{table_header}\n{separator}\n"

            for i in range(1, 255):
                if self.stop_requested:
                    is_interrupted = True
                    self.write_output(separator, "header")
                    self.write_output("\n[!] Network discovery terminated by user.", "error")
                    report_details += f"\n[⚠️] Scan aborted by user at IP node: {network}.{i}\n"
                    break

                ip = f"{network}.{i}"
                
                if i % 5 == 0:
                    self.root.title(f"NetSecure Auditor - Scanning Subnet: {ip}...")
                    self.root.update_idletasks()

                try:
                    response = subprocess.run(
                        ["ping", "-n", "1", "-w", "100", ip],
                        stdout=subprocess.DEVNULL
                    )

                    if response.returncode == 0:
                        active_hosts += 1
                        try:
                            hostname = socket.gethostbyaddr(ip)[0]
                        except:
                            hostname = "Unknown"

                        if len(hostname) > 26:
                            hostname = hostname[:23] + "..."

                        mac = self.get_mac_address(ip)
                        
                        row = f"| {ip:<18} | {mac:<20} | {hostname:<28} |"
                        report_details += f"{row}\n"
                        self.write_output(row, "success")
                except:
                    pass

            report_details += f"{separator}\nTotal Active Devices Located: {active_hosts}\n"
            self.write_output(separator, "header")
            self.write_output(f"\n[+] Mapping Completed successfully.", "success")
            self.write_output(f"[+] Total Active Online Devices Found: {active_hosts}\n", "accent")
        finally:
            self.create_custom_report("Network_Discovery", f"{network}_0-24", report_details, is_interrupted)
            self.unlock_gui_finished()
            self.root.title("NetSecure Auditor")

    def open_link(self, url):
        webbrowser.open_new(url)

    def about_window(self):
        about = tk.Toplevel(self.root)
        about.title("About NetSecure Auditor")
        about.geometry("760x650")
        about.configure(bg="#0d1117")
        about.resizable(False, False)

        title = tk.Label(
            about,
            text="NetSecure Auditor",
            font=("Consolas", 20, "bold"),
            fg="#58a6ff",
            bg="#0d1117"
        )
        title.pack(pady=(20, 2))

        version_label = tk.Label(
            about,
            text="Version 1.0",
            font=("Consolas", 11, "bold"),
            fg="#ffa657",
            bg="#0d1117"
        )
        version_label.pack(pady=(0, 10))

        info = tk.Label(
            about,
            text="""
Developer:
Fares Mohamed

Field:
Network Security & Python Development

Features:
• Device Analysis (Enhanced Table Output)
• Port Scanning (Real-Time Terminal View)
• Network Discovery (Live Active Mapping)
• MAC Detection & Vendor Fingerprinting
• Automated External Reporting System (Per-Process Logging)
""",
            justify="left",
            font=("Consolas", 10),
            fg="#c9d1d9",
            bg="#0d1117"
        )
        info.pack(pady=10)

        links = [
            ("GitHub", "https://github.com/FaresMohamed6"),
            ("LinkedIn", "https://www.linkedin.com/in/faresmohamed5"),
            ("Telegram", "https://t.me/FaressMohamed11"),
            ("WhatsApp", "https://wa.me/201033463740"),
            ("X (Twitter)", "https://x.com/FERSKA432007"),
            ("Linktree", "https://linktr.ee/Faresmohamed11")
        ]

        for text, url in links:
            link = tk.Label(
                about,
                text=text,
                fg="#58a6ff",
                bg="#0d1117",
                cursor="hand2",
                font=("Consolas", 11, "underline")
            )
            link.pack(pady=5)
            link.bind("<Button-1>", lambda e, url=url: self.open_link(url))


if __name__ == "__main__":
    root = tk.Tk()
    app = NetSecureAuditor(root)
    root.mainloop()