from flask import Flask, render_template, request, redirect, url_for
from collections import Counter
import os
import requests
import smtplib
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

app = Flask(__name__)

LOG_FILE = "logs/server.log"

# -----------------------------
# Email Alert
# -----------------------------
def send_alert(message):
    try:
        sender = "your_email@gmail.com"
        password = "your_app_password"

        server = smtplib.SMTP("smtp.gmail.com", 587)
        server.starttls()
        server.login(sender, password)

        server.sendmail(sender, sender, message)
        server.quit()

    except Exception as e:
        print("Email alert failed:", e)

# -----------------------------
# Get IP Location
# -----------------------------
def get_location(ip):
    try:
        url = f"http://ip-api.com/json/{ip}"
        response = requests.get(url).json()

        if response["status"] == "success":
            return {
                "ip": ip,
                "lat": response["lat"],
                "lon": response["lon"],
                "country": response["country"]
            }
    except:
        pass
    return None

# -----------------------------
# Analyze Logs
# -----------------------------
def analyze_logs():

    if not os.path.exists(LOG_FILE):
        return [], 0, 0, [], {}

    with open(LOG_FILE) as f:
        logs = f.readlines()

    failed = 0
    success = 0
    failed_ips = []

    for line in logs:

        if "failed" in line.lower():
            failed += 1
            ip = line.split()[-1]
            failed_ips.append(ip)

        if "success" in line.lower():
            success += 1

    counter = Counter(failed_ips)

    alerts = []
    locations = []

    for ip, count in counter.items():

        if count >= 3:
            alerts.append(f"⚠ Possible brute force attack from {ip}")

            loc = get_location(ip)
            if loc:
                locations.append(loc)

        if count >= 5:
            send_alert(f"SECURITY ALERT: {ip} attempted {count} failed logins")

    return alerts, failed, success, locations, counter

# -----------------------------
# Real Time Log Monitor
# -----------------------------
class LogHandler(FileSystemEventHandler):

    def on_modified(self, event):

        if event.src_path.endswith("server.log"):
            print("Log updated")
            analyze_logs()

def start_monitor():

    event_handler = LogHandler()
    observer = Observer()

    observer.schedule(event_handler, "logs", recursive=False)
    observer.start()

    return observer

# -----------------------------
# Dashboard
# -----------------------------
@app.route("/")
def dashboard():

    alerts, failed, success, locations, counter = analyze_logs()

    top_ips = counter.most_common(5)

    return render_template(
        "dashboard.html",
        alerts=alerts,
        failed=failed,
        success=success,
        locations=locations,
        top_ips=top_ips
    )

# -----------------------------
# Upload Log
# -----------------------------
@app.route("/upload", methods=["POST"])
def upload():

    file = request.files.get("logfile")

    if file:

        content = file.read().decode("utf-8").splitlines()

        with open(LOG_FILE, "a") as f:
            for line in content:
                f.write(line + "\n")

    return redirect(url_for("dashboard"))

# -----------------------------
# Run App
# -----------------------------
if __name__ == "__main__":

    if not os.path.exists("logs"):
        os.makedirs("logs")

    observer = start_monitor()

    try:
        app.run(debug=True)
    finally:
        observer.stop()
        observer.join()