from fastapi import FastAPI
import pandas as pd
import numpy as np
import joblib
import os
import time
import asyncio
from collections import deque
from datetime import datetime

app = FastAPI()

CSV_DIR = "/data/csv_output"
PROCESSED_DIR = "/app/processed_csvs"

import socket
try:
    ATTACKER_IPS = [
        socket.gethostbyname("attacker_device"),
        "192.168.1.193", "192.168.1.205", "192.168.1.195"
    ]
except Exception:
    ATTACKER_IPS = ["10.10.0.4", "192.168.1.193", "192.168.1.205", "192.168.1.195"]

os.makedirs(PROCESSED_DIR, exist_ok=True)

MULTICLASS_LABELS = {
    0: "Benign",
    1: "Bruteforce",
    2: "DDoS",
    3: "DoS",
    4: "Malware",
    5: "MitM",
    6: "Recon",
    7: "Web"
}

DROP_COLUMNS = [
    'Flow ID', 'Src IP', 'Source IP', 'Dst IP', 'Destination IP',
    'Src Port', 'Source Port', 'Dst Port', 'Destination Port',
    'Timestamp', 'Label', 'Target'
]

print("[AI_ENGINE] Loading models...")

def load_xgboost_model(path):
    try:
        loaded = joblib.load(path)
        if isinstance(loaded, dict) and "model" in loaded:
            print(f"[AI_ENGINE] ✓ Extracted model from dictionary for {path}")
            return loaded["model"], loaded.get("features", None)
        print(f"[AI_ENGINE] ✓ Model loaded successfully from {path}")
        features = None
        if hasattr(loaded, "feature_names_in_"):
            features = list(loaded.feature_names_in_)
        return loaded, features
    except Exception as e:
        print(f"[ERROR] Model at {path} could not be loaded: {e}")
        return None, None

binary_model, model_features = load_xgboost_model("/app/binary_model.pkl")
multiclass_model, _ = load_xgboost_model("/app/multiclass_model.pkl")

monitoring_pool = deque(maxlen=10)

MAX_RECENT_FLOWS = 50
MAX_ALARM_HISTORY = 100

metrics = {
    "TP": 0,
    "TN": 0,
    "FP": 0,
    "FN": 0,
    "total_flows": 0,
    "accuracy": 0.0,
    "system_latency": 0.0,
    "active_mode": "binary",
    "current_alarm": "green",
    "red_alarm_count": 0,
    "yellow_alarm_count": 0,
    "attack_type_counts": {},
    "recent_flows": [],
    "alarm_history": []
}

current_traffic_state = "mixed"

def preprocess_dataframe(df):
    """
    Data cleaning steps from training:
    1. Strip whitespace from columns
    2. Drop identity columns
    3. Coerce remaining to numeric
    4. inf/NaN -> 0
    """
    df.columns = df.columns.str.strip()

    src_ips = df['Src IP'].copy() if 'Src IP' in df.columns else pd.Series(['unknown'] * len(df))

    existing_drops = [col for col in DROP_COLUMNS if col in df.columns]
    df_clean = df.drop(columns=existing_drops)

    for col in df_clean.columns:
        df_clean[col] = pd.to_numeric(df_clean[col], errors='coerce')

    df_clean.replace([np.inf, -np.inf], np.nan, inplace=True)
    df_clean.fillna(0, inplace=True)

    global model_features
    if model_features is not None:
        df_clean = df_clean.reindex(columns=model_features, fill_value=0)

    return df_clean, src_ips

def update_confusion_matrix(actual, predicted):
    global metrics
    metrics["total_flows"] += 1

    if actual == 1 and predicted == 1:
        metrics["TP"] += 1
    elif actual == 0 and predicted == 0:
        metrics["TN"] += 1
    elif actual == 0 and predicted == 1:
        metrics["FP"] += 1
    elif actual == 1 and predicted == 0:
        metrics["FN"] += 1

    total = metrics["TP"] + metrics["TN"] + metrics["FP"] + metrics["FN"]
    if total > 0:
        metrics["accuracy"] = round((metrics["TP"] + metrics["TN"]) / total * 100, 2)

def evaluate_alarm(attack_probability):
    """
    Hybrid alarm mechanism:
    - Red: Attack probability >= 85% -> immediate red alarm
    - Yellow: Attack prob 60%-85% -> add to monitor pool,
               if 4+ suspicious in last 10 flows -> yellow alarm
    - Green: Attack probability < 60%
    """
    global metrics, monitoring_pool

    alarm_level = "green"

    if attack_probability >= 0.85:
        alarm_level = "red"
        monitoring_pool.append(True)
        metrics["red_alarm_count"] += 1
        metrics["current_alarm"] = "red"
        metrics["alarm_history"].append({
            "time": datetime.now().isoformat(),
            "level": "red",
            "probability": round(attack_probability * 100, 2),
            "detail": f"Critical threat! Attack probability: {round(attack_probability * 100, 2)}%"
        })

    elif attack_probability >= 0.60:
        monitoring_pool.append(True)

        suspicious_count = sum(monitoring_pool)
        if suspicious_count >= 4:
            alarm_level = "yellow"
            metrics["yellow_alarm_count"] += 1
            metrics["current_alarm"] = "yellow"
            metrics["alarm_history"].append({
                "time": datetime.now().isoformat(),
                "level": "yellow",
                "probability": round(attack_probability * 100, 2),
                "detail": f"Suspicious activity! {suspicious_count} suspicious flows detected."
            })
    else:
        monitoring_pool.append(False)

        suspicious_count = sum(monitoring_pool)
        if suspicious_count < 4:
            metrics["current_alarm"] = "green"

    if len(metrics["alarm_history"]) > MAX_ALARM_HISTORY:
        metrics["alarm_history"] = metrics["alarm_history"][-MAX_ALARM_HISTORY:]

    return alarm_level

def process_flow_binary(features_row):
    if binary_model is None:
        return 0, 0.0, "Model Not Loaded"

    prediction = binary_model.predict(features_row)[0]
    proba = binary_model.predict_proba(features_row)[0]
    attack_prob = float(proba[1]) if len(proba) > 1 else float(proba[0])

    label = "Attack" if prediction == 1 else "Normal"
    return int(prediction), attack_prob, label

def process_flow_multiclass(features_row):
    if multiclass_model is None:
        return 0, 0.0, "Model Not Loaded"

    prediction = multiclass_model.predict(features_row)[0]
    proba = multiclass_model.predict_proba(features_row)[0]

    benign_prob = float(proba[0])
    attack_prob = 1.0 - benign_prob

    label = MULTICLASS_LABELS.get(int(prediction), "Unknown")
    is_attack = 1 if int(prediction) != 0 else 0

    return is_attack, attack_prob, label

def process_new_csvs():
    processed_files = set()

    while True:
        if not os.path.exists(CSV_DIR):
            time.sleep(1)
            continue

        all_csvs = sorted([f for f in os.listdir(CSV_DIR) if f.endswith('.csv')])

        for csv_file in all_csvs:
            if csv_file in processed_files:
                continue

            file_path = os.path.join(CSV_DIR, csv_file)

            try:
                df = pd.read_csv(file_path)

                if len(df) > 0 and df.iloc[0, 0] == df.columns[0]:
                    df = df.iloc[1:].reset_index(drop=True)

                if df.empty:
                    processed_files.add(csv_file)
                    continue

                mode = metrics["active_mode"]
                print(f"\n[EVALUATION] Analyzing {len(df)} flows from {csv_file} (Mode: {mode})")

                df_clean, src_ips = preprocess_dataframe(df)

                if current_traffic_state == "benign":
                    actual_labels = pd.Series([0] * len(df_clean))
                elif current_traffic_state == "attack":
                    actual_labels = pd.Series([1] * len(df_clean))
                else:
                    actual_labels = src_ips.apply(lambda ip: 1 if ip in ATTACKER_IPS else 0)

                for i in range(len(df_clean)):
                    row = df_clean.iloc[[i]]
                    actual = int(actual_labels.iloc[i])

                    if mode == "binary":
                        predicted, attack_prob, label = process_flow_binary(row)
                    elif mode == "multiclass":
                        predicted, attack_prob, label = process_flow_multiclass(row)

                    else:
                        predicted, attack_prob, label = 0, 0.0, "Unknown Mode"

                    update_confusion_matrix(actual, predicted)

                    alarm_level = evaluate_alarm(attack_prob)

                    if predicted == 1 and label not in ["Normal", "Benign", "N/A", "Model Not Loaded"]:
                        metrics["attack_type_counts"][label] = metrics["attack_type_counts"].get(label, 0) + 1

                    flow_info = {
                        "time": datetime.now().isoformat(),
                        "src_ip": str(src_ips.iloc[i]),
                        "actual": "Attack" if actual == 1 else "Normal",
                        "predicted": label,
                        "probability": round(attack_prob * 100, 2),
                        "alarm": alarm_level,
                        "correct": actual == predicted
                    }
                    metrics["recent_flows"].append(flow_info)

                    if len(metrics["recent_flows"]) > MAX_RECENT_FLOWS:
                        metrics["recent_flows"] = metrics["recent_flows"][-MAX_RECENT_FLOWS:]

                print(f"[RESULT] Acc: {metrics['accuracy']}% | Alarm: {metrics['current_alarm'].upper()} | "
                      f"TP:{metrics['TP']} TN:{metrics['TN']} FP:{metrics['FP']} FN:{metrics['FN']}")

                try:
                    capture_end = float(csv_file.split('_')[0])
                    latency = time.time() - capture_end
                    metrics["system_latency"] = round(latency, 2)
                except Exception:
                    pass

                processed_files.add(csv_file)
                os.remove(file_path)

            except Exception as e:
                print(f"[ERROR] Failed to process {csv_file}: {e}")

        time.sleep(1)

@app.on_event("startup")
async def startup_event():
    loop = asyncio.get_event_loop()
    loop.run_in_executor(None, process_new_csvs)

@app.get("/metrics")
def get_metrics():
    response = metrics.copy()
    response["current_traffic_state"] = current_traffic_state
    return response

@app.post("/set_mode")
def set_mode(mode: str):
    valid_modes = ["binary", "multiclass", "pipeline"]
    if mode not in valid_modes:
        return {"status": "Error", "detail": f"Invalid mode. Valid modes: {valid_modes}"}
    metrics["active_mode"] = mode
    print(f"[CONFIG] Model mode changed to: {mode}")
    return {"status": "Mode changed", "active_mode": mode}

@app.get("/alarm_history")
def get_alarm_history():
    return {"alarms": metrics["alarm_history"]}

@app.post("/reset")
def reset_metrics():
    global metrics, monitoring_pool, current_traffic_state
    monitoring_pool.clear()
    metrics.update({
        "TP": 0, "TN": 0, "FP": 0, "FN": 0,
        "total_flows": 0,
        "accuracy": 0.0,
        "system_latency": 0.0,
        "current_alarm": "green",
        "red_alarm_count": 0,
        "yellow_alarm_count": 0,
        "attack_type_counts": {},
        "recent_flows": [],
        "alarm_history": []
    })
    current_traffic_state = "mixed"
    print("[CONFIG] All metrics and alarm pool reset.")
    return {"status": "Metrics reset"}

@app.post("/set_traffic_state")
def set_traffic_state(state: str):
    global current_traffic_state
    if state in ["benign", "attack", "mixed"]:
        current_traffic_state = state
        print(f"[CONFIG] Traffic state forced to: {state}")
        return {"status": "success", "state": state}
    return {"status": "error", "detail": "Invalid state"}