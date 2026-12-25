import socket
from datetime import datetime, timedelta
import os
import re
from urllib.parse import unquote_plus

# Rich design
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.live import Live
from rich.layout import Layout
from rich.markup import escape

# Configuration
HOST = '127.0.0.1'
PORT = 8080
MAX_ATTEMPTS = 5
TIME_WINDOW_SECONDS = 10
CLIENT_TIMEOUT_SECONDS = 1 # A silent client must not block the others
MAX_EVENTS = 100 # The dashboard shows the last 10

# Script Memory
ip_history = {}
recent_events = [] # Liste for mos recent logs
console = Console()

def check_brute_force(ip):
    now = datetime.now()
    if ip not in ip_history:
        ip_history[ip] = [now]
        return False
    ip_history[ip].append(now)
    threshold_time = now - timedelta(seconds=TIME_WINDOW_SECONDS)
    ip_history[ip] = [t for t in ip_history[ip] if t > threshold_time]
    
    if len(ip_history[ip]) > MAX_ATTEMPTS:
        return True
    return False

def inspect_payload(payload):
    # Decode twice: attackers hide payloads behind single or double URL encoding
    payload = unquote_plus(unquote_plus(payload))
    payload_upper = payload.upper()
    if re.search(r"\bSELECT\b[\s\S]+?\bFROM\b", payload_upper):
        return "CRITICAL", "SQL injection / Injection SQL (SELECT...FROM)"
    if "OR 1=1" in payload_upper or "' OR '" in payload_upper:
        return "CRITICAL", "SQL injection / Injection SQL (OR 1=1)"
    if "../" in payload or "..\\" in payload or "/etc/passwd" in payload:
        return "CRITICAL", "Path traversal / Traversée de répertoires"
    if "WP-ADMIN" in payload_upper or ".ENV" in payload_upper:
        return "WARNING", "Reconnaissance: sensitive path / chemin sensible"
    return "INFO", "Normal traffic / Trafic normal"

def generate_dashboard():
    """
    Génère l'interface graphique du Dashboard à l'aide de Rich
    """
    # 1. Dashboard
    table = Table(title="📊 Live Traffic / Trafic en direct", expand=True)
    table.add_column("Time\nHorodatage", justify="center", style="cyan", no_wrap=True)
    table.add_column("Source", justify="center", style="magenta", no_wrap=True)
    table.add_column("Severity\nSévérité", justify="center", no_wrap=True)
    # One line per event, so that the newest ones always stay on screen
    table.add_column("Description / Request\nDescription / Requête", style="white", no_wrap=True, overflow="ellipsis", ratio=1)

    last_alert = "No critical alert so far.\nAucune alerte critique pour le moment."
    alert_style = "green"

    # Displays the last 10 events
    for event in recent_events[-10:]:
        timestamp, src, status, msg = event
        msg = escape(msg) # Network text must not be read as Rich markup
        
        if status == "CRITICAL":
            status_render = "[bold red]CRITICAL[/bold red]"
            last_alert = f"🚨 CRITICAL ALERT / ALERTE MAXIMALE - from / depuis {src}\n{msg}"
            alert_style = "bold red"
        elif status == "WARNING":
            status_render = "[bold orange3]WARNING[/bold orange3]"
            # Do not overwrite a critical alert
            if alert_style != "bold red":
                last_alert = f"⚠️ SUSPICIOUS BEHAVIOR / COMPORTEMENT SUSPECT\n{msg}"
                alert_style = "bold orange3"
        else:
            status_render = "[green]INFO[/green]"

        table.add_row(timestamp, src, status_render, msg)

    # 2. global Layout
    layout = Layout()
    layout.split_column(
        Layout(Panel(table, border_style="blue")),
        Layout(Panel(last_alert, title="📢 SOC Alert Center / Centre d'Alerte SOC", border_style=alert_style), size=5)
    )
    return layout

def handle_client(conn, addr, live):
    client_ip = addr[0]
    conn.settimeout(CLIENT_TIMEOUT_SECONDS)
    data = conn.recv(1024)
    if not data:
        return

    payload = data.decode('utf-8', errors='ignore')
    first_line = payload.split('\n')[0].strip()
    timestamp = datetime.now().strftime('%H:%M:%S')

    # Analyses
    is_brute_forcing = check_brute_force(client_ip)
    status, message = inspect_payload(payload)

    # Event registering logic: a critical attack always wins over the brute-force alert
    if status == "CRITICAL":
        event_data = (timestamp, f"{client_ip}:{addr[1]}", "CRITICAL", f"{message} -> {first_line}")
    elif is_brute_forcing:
        event_data = (timestamp, client_ip, "WARNING", f"Brute force detected / Force brute détectée ({len(ip_history[client_ip])} req/{TIME_WINDOW_SECONDS}s)")
    elif status == "WARNING":
        event_data = (timestamp, f"{client_ip}:{addr[1]}", "WARNING", f"{message} -> {first_line}")
    else:
        event_data = (timestamp, f"{client_ip}:{addr[1]}", "INFO", first_line)

    # Local list adding
    recent_events.append(event_data)
    del recent_events[:-MAX_EVENTS]

    # Console update
    live.update(generate_dashboard())

    response = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nEvenement traite."
    conn.sendall(response.encode('utf-8'))

def start_ids():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((HOST, PORT))
        s.listen()
        
        # Erase existing terminal
        os.system('cls' if os.name == 'nt' else 'clear')
        console.print(Panel.fit("[bold r]🛡️ MICRO-IDS & SOC DASHBOARD EN ÉCOUTE[/bold r]", border_style="red"))
        
        # real-time display
        with Live(generate_dashboard(), refresh_per_second=2) as live:
            while True:
                conn, addr = s.accept()
                try:
                    with conn:
                        handle_client(conn, addr, live)
                except OSError:
                    continue # Silent or disconnected client

if __name__ == "__main__":
    try:
        start_ids()
    except KeyboardInterrupt:
        console.print("\n[bold yellow][*] Fermeture du SOC Dashboard.[/bold yellow]")
