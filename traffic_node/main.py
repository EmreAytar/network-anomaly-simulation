from fastapi import FastAPI, BackgroundTasks, HTTPException
import subprocess
import os

app = FastAPI()

current_process = None

@app.get("/")
def read_root():
    return {"status": "Running", "device_type": "Traffic Node"}

def run_tcpreplay(pcap_path: str, interface: str = "eth0"):
    global current_process
    
    import socket
    try:
        my_ip = socket.gethostbyname(socket.gethostname())
    except:
        my_ip = "10.10.0.4"
        
    cmd = ["tcpreplay-edit", "-i", interface, "--mtu-trunc", "--fixhdrlen", "--multiplier=1.0", pcap_path]

    try:
        print(f"[TCPREPLAY] Started replaying {pcap_path} on {interface}")
        current_process = subprocess.Popen(cmd)
        current_process.wait() # Wait for the process to finish
        print(f"[TCPREPLAY] Finished replaying {pcap_path}")
    except Exception as e:
        print(f"[ERROR] Failed to run tcpreplay: {e}")
    finally:
        current_process = None

@app.post("/start")
def start_traffic(pcap_filename: str, background_tasks: BackgroundTasks):
    global current_process
    
    pcap_path = os.path.join("/data/pcaps", pcap_filename)
    
    if not os.path.exists(pcap_path):
        raise HTTPException(status_code=404, detail=f"PCAP file not found: {pcap_path}")
    
    stop_traffic()

    current_process = "STARTING"

    background_tasks.add_task(run_tcpreplay, pcap_path)
    
    return {"status": "Started", "file": pcap_filename}

@app.post("/stop")
def stop_traffic():
    global current_process
    
    os.system("pkill -9 tcpreplay-edit || killall -9 tcpreplay-edit || true")
    
    if current_process is not None:
        if current_process != "STARTING":
            try:
                current_process.kill() # sends SIGKILL
            except Exception:
                pass
        current_process = None
        return {"status": "Stopped"}
        
    return {"status": "Traffic stopped via fallback (was not tracked)"}