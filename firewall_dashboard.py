import tkinter as tk
from tkinter import ttk, messagebox
import threading
import time
from scapy.all import sniff, IP, TCP, UDP
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
import ttkbootstrap as tb

# ---------------- Firewall Configuration ---------------- #
# Expanded blocked IPs and ports for better testing
blocked_ips = [
    "127.0.0.1",          # localhost
    "192.168.1.1",        # common router IP
    "8.8.8.8",            # Google DNS (for test)
    "10.0.0.1"            # local private network test
]

# More common and test ports (mix of TCP and UDP)
blocked_ports = [
    20, 21, 22, 23,       # FTP, SSH, Telnet
    25, 53, 67, 68,       # Email, DNS, DHCP
    80, 110, 143, 443,    # Web (HTTP/HTTPS, IMAP)
    8080, 8888, 3306, 5000, 5432  # Common app/server ports
]

packet_log = []
running = False

# ---------------- Packet Filtering ---------------- #
def packet_filter(pkt):
    if not running:
        return False

    if IP in pkt:
        src = pkt[IP].src
        dst = pkt[IP].dst
        # Detect protocol type
        proto = "TCP" if TCP in pkt else "UDP" if UDP in pkt else "Other"

        # Detect source/destination port for both TCP and UDP
        port = pkt[TCP].sport if TCP in pkt else pkt[UDP].sport if UDP in pkt else 0

        # Apply Firewall Rules
        if src in blocked_ips or dst in blocked_ips or port in blocked_ports:
            action = "BLOCKED"
        else:
            action = "ALLOWED"

        # Log the entry (time, src, dst, proto, port, action)
        log_entry = (time.strftime("%H:%M:%S"), src, dst, proto, str(port), action)
        packet_log.append(log_entry)

        # Update GUI Table
        root.after(0, lambda: update_table(log_entry))

        # Print debug info (optional)
        print(f"SRC={src}, DST={dst}, PROTO={proto}, PORT={port}, ACTION={action}")

# ---------------- Table Update ---------------- #
def update_table(log_entry):
    color = "green" if log_entry[5] == "ALLOWED" else "red"
    table.insert("", "end", values=log_entry, tags=(color,))
    table.tag_configure("green", foreground="lightgreen")
    table.tag_configure("red", foreground="salmon")
    table.yview_moveto(1)

# ---------------- Firewall Control ---------------- #
def run_sniffer():
    # sniff both TCP and UDP for better variety
    sniff(filter="ip", prn=packet_filter, store=False, stop_filter=lambda x: not running)

def start_firewall():
    global running
    if not running:
        running = True
        status_label.config(text="🟢 Firewall Running", foreground="lightgreen")
        threading.Thread(target=run_sniffer, daemon=True).start()
    else:
        messagebox.showinfo("Firewall", "Firewall is already running!")

def stop_firewall():
    global running
    if running:
        running = False
        status_label.config(text="🔴 Firewall Stopped", foreground="red")
        messagebox.showinfo("Firewall", "Firewall stopped successfully!")
    else:
        messagebox.showinfo("Firewall", "Firewall is not running!")

def clear_logs():
    for row in table.get_children():
        table.delete(row)
    packet_log.clear()

# ---------------- Data Visualization ---------------- #
def show_charts():
    if not packet_log:
        messagebox.showwarning("Charts", "No data to display yet!")
        return

    protocols = {"TCP": 0, "UDP": 0, "Other": 0}
    actions = {"ALLOWED": 0, "BLOCKED": 0}

    for log in packet_log:
        proto = log[3]
        action = log[5]
        protocols[proto] = protocols.get(proto, 0) + 1
        actions[action] += 1

    fig, ax = plt.subplots(1, 2, figsize=(8, 4))
    fig.suptitle("📊 Firewall Traffic Overview", fontsize=14, fontweight="bold")

    # Pie chart for protocol distribution
    ax[0].pie(protocols.values(), labels=protocols.keys(), autopct='%1.1f%%', startangle=90)
    ax[0].set_title("Protocols Distribution")

    # Bar chart for allowed vs blocked
    ax[1].bar(actions.keys(), actions.values(), color=["lightgreen", "salmon"])
    ax[1].set_title("Allowed vs Blocked Packets")

    win = tk.Toplevel(root)
    win.title("📊 Traffic Charts")
    win.geometry("850x450")
    canvas = FigureCanvasTkAgg(fig, master=win)
    canvas.get_tk_widget().pack(fill="both", expand=True)
    canvas.draw()
    plt.close(fig)

# ---------------- GUI Setup ---------------- #
root = tb.Window(themename="cyborg")
root.title("🔥 Advanced Python Firewall Dashboard")
root.geometry("1000x650")

# Header
header_frame = ttk.Frame(root)
header_frame.pack(fill="x", pady=10)
ttk.Label(header_frame, text="🛡️ Firewall Dashboard",
          font=("Segoe UI", 18, "bold")).pack()

status_label = ttk.Label(root, text="🔴 Firewall Stopped",
                         font=("Arial", 12, "bold"), foreground="red")
status_label.pack(pady=5)

# Buttons
btn_frame = ttk.Frame(root)
btn_frame.pack(pady=8)

style = {"bootstyle": "primary-outline", "width": 18}
ttk.Button(btn_frame, text="🚀 Start Firewall", command=start_firewall, **style).grid(row=0, column=0, padx=6)
ttk.Button(btn_frame, text="⛔ Stop Firewall", command=stop_firewall, **style).grid(row=0, column=1, padx=6)
ttk.Button(btn_frame, text="🧹 Clear Logs", command=clear_logs, **style).grid(row=0, column=2, padx=6)
ttk.Button(btn_frame, text="📊 Show Charts", command=show_charts, **style).grid(row=0, column=3, padx=6)

# Table for logs
columns = ("Time", "Source", "Destination", "Protocol", "Port", "Action")
table_frame = ttk.Frame(root)
table_frame.pack(fill="both", expand=True, padx=10, pady=10)

table = ttk.Treeview(table_frame, columns=columns, show="headings", height=20)
for col in columns:
    table.heading(col, text=col)
    table.column(col, width=150, anchor="center")

scrollbar = ttk.Scrollbar(table_frame, orient="vertical", command=table.yview)
table.configure(yscrollcommand=scrollbar.set)
scrollbar.pack(side="right", fill="y")
table.pack(fill="both", expand=True)

# Footer
ttk.Label(root, text="© 2025 Python Firewall | Developed by project pioneers",
          font=("Arial", 9), foreground="gray").pack(pady=5)

root.mainloop()
