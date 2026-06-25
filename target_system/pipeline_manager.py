import subprocess
import os
import time
import shutil
from datetime import datetime

LIVE_PCAP_DIR = "/app/live_pcaps"
PROCESS_DIR = "/app/process_pcaps"
CSV_DIR = "/data/csv_output"

CIC_TARGET_DIR = "/app/CICFlowMeter-master/target"
JAR_NAME = "CICFlowMeterV3-0.0.4-SNAPSHOT.jar"
NATIVE_LIB_PATH = "/app/CICFlowMeter-master/jnetpcap/linux/jnetpcap-1.4.r1425"
MAIN_CLASS = "cic.cs.unb.ca.ifm.CICFlowMeter"

CAPTURE_DURATION = 5    # Capture duration per chunk (seconds)
INTERFACE = "eth0"      # Docker network interface

os.makedirs(LIVE_PCAP_DIR, exist_ok=True)
os.makedirs(PROCESS_DIR, exist_ok=True)
os.makedirs(CSV_DIR, exist_ok=True)

print("[PIPELINE] Starting live network sniffing with tshark...")
print(f"[CONFIG] Interface: {INTERFACE} | Capture Duration: {CAPTURE_DURATION}s")

def get_packet_count(pcap_path):
    try:
        output = subprocess.check_output(["capinfos", "-c", "-M", "-T", pcap_path], text=True)
        lines = output.strip().split("\n")
        if len(lines) >= 2:
            return int(lines[1].split("\t")[1].strip())
    except Exception:
        pass
    return 0

try:
    while True:
        timestamp = datetime.now().strftime("%Y%m%d%H%M%S")
        pcap_file = f"chunk_{timestamp}.pcap"
        pcap_path = os.path.join(LIVE_PCAP_DIR, pcap_file)

        tshark_cmd = [
            "tshark",
            "-i", INTERFACE,
            "-a", f"duration:{CAPTURE_DURATION}",
            "-f", "not broadcast and not multicast and not arp",
            "-w", pcap_path
        ]

        print(f"\n[CAPTURE] Capturing traffic for {CAPTURE_DURATION}s -> {pcap_file}")
        result = subprocess.run(
            tshark_cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )

        if os.path.exists(pcap_path):
            pkt_count = get_packet_count(pcap_path)
            if pkt_count > 0:
                capture_end = time.time()
                process_file = f"{capture_end}_chunk.pcap"
                process_path = os.path.join(PROCESS_DIR, process_file)
                shutil.move(pcap_path, process_path)

                print(f"[PROCESS] Processing chunk: {process_file} ({pkt_count} packets)")

                java_cmd = [
                    "java",
                    f"-Djava.library.path={NATIVE_LIB_PATH}",
                    "-cp", JAR_NAME,
                    MAIN_CLASS,
                    f"{PROCESS_DIR}/", f"{CSV_DIR}/"
                ]
                
                print("[JAVA] Extracting features with CICFlowMeter...")
                
                subprocess.run(
                    java_cmd, 
                    cwd=CIC_TARGET_DIR, 
                    stdout=subprocess.DEVNULL, 
                    stderr=subprocess.DEVNULL
                )
                
                print(f"[SUCCESS] Features saved to {CSV_DIR}")

                os.remove(process_path)
            else:
                print(f"[CAPTURE] Ignoring empty chunk: {pcap_file}")
                os.remove(pcap_path)
        else:
            print("[CAPTURE] No traffic captured in this interval.")

except KeyboardInterrupt:
    print("\n[SYSTEM] Stopping pipeline...")