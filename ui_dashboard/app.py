import streamlit as st
import requests
import pandas as pd
import plotly.graph_objects as go
import os
import socket
from datetime import timedelta, datetime

CONTROL_API_URL = "http://control_api:8080"
ATTACKER_API_URL = "http://target_node:8001"
BENIGN_API_URL = "http://target_node:8002"
PCAP_DIR = "/data/pcaps"

MODE_LABELS = {
    "binary": "Binary (Normal / Attack)",
    "multiclass": "Multiclass (Attack Type)"
}

st.set_page_config(
    page_title="IDS Simulation",
    layout="wide",
    initial_sidebar_state="collapsed"
)

st.markdown("""
<style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap');
    * { font-family: 'Inter', sans-serif; }

    .stApp { background-color: #050505; color: #c9d1d9; }
    .stDeployButton { display: none !important; }
    header { visibility: hidden !important; }
    #MainMenu { visibility: hidden !important; }
    [data-testid="stHeader"] { display: none !important; }
    section[data-testid="stSidebar"] { display: none !important; }

    /* Section headers */
    .sec-head {
        font-size: 11px;
        font-weight: 600;
        color: #7d8590;
        text-transform: uppercase;
        letter-spacing: 1.2px;
        padding-bottom: 6px;
        margin-bottom: 10px;
        border-bottom: 1px solid #21262d;
    }

    /* Alarm bars */
    .alarm-bar {
        padding: 10px 14px;
        border-radius: 4px;
        margin-bottom: 10px;
        font-size: 13px;
        font-weight: 500;
    }
    .alarm-green {
        background: #0d1f0d;
        border-left: 3px solid #238636;
        color: #56d364;
    }
    .alarm-yellow {
        background: #1f1d0d;
        border-left: 3px solid #d29922;
        color: #e3b341;
    }
    .alarm-red {
        background: #1f0d0d;
        border-left: 3px solid #da3633;
        color: #f85149;
    }

    /* Metric rows */
    .m-row {
        display: flex;
        justify-content: space-between;
        align-items: center;
        padding: 6px 0;
        border-bottom: 1px solid #161b22;
        font-size: 13px;
    }
    .m-row:last-child { border-bottom: none; }
    .m-key { color: #7d8590; }
    .m-val { color: #e6edf3; font-weight: 600; font-variant-numeric: tabular-nums; }

    /* Log entries */
    .log-line {
        font-size: 11px;
        padding: 4px 0;
        border-bottom: 1px solid #161b22;
        font-family: 'Consolas', monospace;
        line-height: 1.5;
    }
    .c-red { color: #f85149; }
    .c-yellow { color: #e3b341; }
    .c-green { color: #56d364; }
    .c-dim { color: #484f58; }

    /* Mode tags */
    .mtag {
        display: inline-block;
        padding: 2px 8px;
        border-radius: 3px;
        font-size: 11px;
        font-weight: 600;
    }
    .mtag-binary { background: #1f3d5c; color: #58a6ff; }
    .mtag-multiclass { background: #2d1f4e; color: #bc8cff; }
    .mtag-pipeline { background: #0d3028; color: #3fb950; }

    /* Button styling */
    .stButton > button {
        background: #21262d !important;
        color: #c9d1d9 !important;
        border: 1px solid #30363d !important;
        border-radius: 4px !important;
        font-size: 13px !important;
        font-weight: 500 !important;
    }
    .stButton > button:hover {
        background: #30363d !important;
        border-color: #484f58 !important;
    }

    /* Divider override */
    hr { border-color: #21262d !important; margin: 12px 0 !important; }
</style>
""", unsafe_allow_html=True)

def get_pcap_files():
    try:
        files = os.listdir(PCAP_DIR)
        return ["Select"] + sorted([f for f in files if f.endswith(".pcap")])
    except:
        return ["Select"]

def send_command(url, endpoint, params=None):
    try:
        if params:
            return requests.post(f"{url}/{endpoint}", params=params, timeout=5).json()
        return requests.post(f"{url}/{endpoint}", timeout=5).json()
    except Exception as e:
        return {"status": "Error", "detail": str(e)}

def fetch_metrics():
    try:
        return requests.get(f"{CONTROL_API_URL}/metrics", timeout=5).json()
    except:
        return {
            "TP": 0, "TN": 0, "FP": 0, "FN": 0,
            "total_flows": 0, "accuracy": 0.0,
            "active_mode": "binary", "current_alarm": "green",
            "red_alarm_count": 0, "yellow_alarm_count": 0,
            "attack_type_counts": {}, "recent_flows": [],
            "alarm_history": []
        }

benign_pcaps = get_pcap_files()
attack_pcaps = get_pcap_files()

st.markdown("""
<div style="border-bottom:1px solid #21262d; padding-bottom:10px; margin-bottom:16px;">
    <span style="font-size:15px; font-weight:600; color:#e6edf3; letter-spacing:0.5px;">
        NETWORK ANOMALY DETECTION SYSTEM
    </span>
    <span style="float:right; font-size:12px; color:#484f58;">IDS Simulation Dashboard</span>
</div>
""", unsafe_allow_html=True)

col_left, col_live = st.columns([1, 3], gap="medium")

with col_left:
    st.markdown('<div class="sec-head">MODEL CONFIGURATION</div>', unsafe_allow_html=True)
    mode_options = list(MODE_LABELS.values())
    mode_keys = list(MODE_LABELS.keys())
    selected_label = st.selectbox(
        "Mode", mode_options, index=0,
        key="mode_sel", label_visibility="collapsed"
    )
    selected_mode = mode_keys[mode_options.index(selected_label)]
    if st.button("Apply Mode", use_container_width=True):
        result = send_command(CONTROL_API_URL, "set_mode", {"mode": selected_mode})
        if result.get("status") == "Mode changed":
            st.toast("Mode updated.")

    st.divider()
    st.markdown('<div class="sec-head">BENIGN TRAFFIC</div>', unsafe_allow_html=True)
    sel_benign = st.selectbox(
        "Benign PCAP", benign_pcaps,
        key="bp", label_visibility="collapsed"
    )
    bc1, bc2 = st.columns(2)
    if bc1.button("Start", key="sb", use_container_width=True):
        if sel_benign:
            send_command(ATTACKER_API_URL, "stop")
            send_command(BENIGN_API_URL, "start", {"pcap_filename": sel_benign})
            send_command(CONTROL_API_URL, "set_traffic_state", {"state": "benign"})
            st.toast("Benign traffic started. (Attack stopped)")
    if bc2.button("Stop", key="stb", use_container_width=True):
        send_command(BENIGN_API_URL, "stop")
        send_command(CONTROL_API_URL, "set_traffic_state", {"state": "mixed"})
        st.toast("Benign traffic stopped.")

    st.divider()
    st.markdown('<div class="sec-head">ATTACK TRAFFIC</div>', unsafe_allow_html=True)
    sel_attack = st.selectbox(
        "Attack PCAP", attack_pcaps,
        key="ap", label_visibility="collapsed"
    )
    ac1, ac2 = st.columns(2)
    if ac1.button("Inject", key="sa", use_container_width=True):
        if sel_attack:
            send_command(BENIGN_API_URL, "stop")
            send_command(ATTACKER_API_URL, "start", {"pcap_filename": sel_attack})
            send_command(CONTROL_API_URL, "set_traffic_state", {"state": "attack"})
            st.toast("Attack traffic injected. (Benign stopped)")
    if ac2.button("Stop", key="sta", use_container_width=True):
        send_command(ATTACKER_API_URL, "stop")
        send_command(CONTROL_API_URL, "set_traffic_state", {"state": "mixed"})
        st.toast("Attack traffic stopped.")

    st.divider()
    if st.button("Reset All Metrics", use_container_width=True):
        send_command(CONTROL_API_URL, "reset")
        st.toast("Metrics reset.")

with col_live:
    @st.fragment(run_every=timedelta(seconds=2))
    def live_panels():
        col_center, col_right = st.columns([2, 1], gap="medium")
        with col_center:
            m = fetch_metrics()
            alarm = m.get("current_alarm", "green")
            tp = m.get("TP", 0)
            tn = m.get("TN", 0)
            fp = m.get("FP", 0)
            fn = m.get("FN", 0)
            total = m.get("total_flows", 0)
            acc = m.get("accuracy", 0.0)
            lat = m.get("system_latency", 0.0)
            active = m.get("active_mode", "binary")

            st.markdown('<div class="sec-head">NETWORK TOPOLOGY</div>', unsafe_allow_html=True)

            node_pos = {
                "Attacker":   (0.12, 0.85),
                "Benign":     (0.12, 0.15),
                "IDS Target": (0.52, 0.50),
                "AI Engine":  (0.88, 0.50),
            }

            def get_ip(hostname):
                try:
                    return socket.gethostbyname(hostname)
                except Exception:
                    return None
            recent_flows = m.get("recent_flows", [])
            active_nodes = set()
            now = datetime.now()
            
            traffic_state = m.get("current_traffic_state", "mixed")
            if traffic_state == "attack":
                active_nodes.add("Attacker")
                active_nodes.add("IDS Target")
            elif traffic_state == "benign":
                active_nodes.add("Benign")
                active_nodes.add("IDS Target")

            for f in recent_flows[-20:]:
                try:
                    flow_time = datetime.fromisoformat(f["time"])
                    if (now - flow_time).total_seconds() < 4:
                        active_nodes.add("IDS Target")
                        active_nodes.add("AI Engine")
                        break
                except Exception:
                    pass

            node_col = {
                "Attacker": "#da3633" if "Attacker" in active_nodes else "#30363d",
                "Benign": "#238636" if "Benign" in active_nodes else "#30363d",
                "IDS Target": "#1f6feb" if alarm == "green" else ("#d29922" if alarm == "yellow" else "#da3633"),
                "AI Engine": "#8b949e" if "AI Engine" in active_nodes else "#30363d",
            }

            edges = [
                ("Attacker", "IDS Target"),
                ("Benign", "IDS Target"),
                ("IDS Target", "AI Engine"),
            ]

            fig = go.Figure()

            for src, dst in edges:
                x0, y0 = node_pos[src]
                x1, y1 = node_pos[dst]

                ec = "#30363d"
                width = 1.5

                if src in active_nodes:
                    if src == "Attacker":
                        ec = "#da3633"
                        width = 2.5
                    elif src == "Benign":
                        ec = "#238636"
                        width = 2.5
                    elif src == "IDS Target" and "AI Engine" in active_nodes:
                        ec = "#1f6feb"
                        width = 2.5

                fig.add_trace(go.Scatter(
                    x=[x0, x1], y=[y0, y1], mode="lines",
                    line=dict(color=ec, width=width, dash="dot" if src == "Attacker" else "solid"),
                    hoverinfo="skip", showlegend=False
                ))

            for name, (x, y) in node_pos.items():
                fig.add_trace(go.Scatter(
                    x=[x], y=[y], mode="markers+text",
                    marker=dict(size=24, color=node_col[name], line=dict(width=1.5, color="#0d1117"), symbol="square"),
                    text=[name], textposition="bottom center",
                    textfont=dict(size=10, color="#7d8590", family="Inter"),
                    hoverinfo="text", hovertext=name, showlegend=False
                ))

            if total > 0:
                fig.add_annotation(x=0.32, y=0.53, text=f"{total} flows",
                                   showarrow=False, font=dict(size=10, color="#484f58"))
                fig.add_annotation(x=0.70, y=0.53, text=u"\u2192 AI",
                                   showarrow=False, font=dict(size=10, color="#484f58"))

            fig.update_layout(
                height=250, margin=dict(t=5, b=5, l=5, r=5),
                paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                xaxis=dict(visible=False, range=[-0.05, 1.05]),
                yaxis=dict(visible=False, range=[-0.1, 1.1]),
            )
            st.plotly_chart(fig, use_container_width=True)

            st.markdown('<div class="sec-head">CONFUSION MATRIX</div>', unsafe_allow_html=True)
            z = [[tn, fp], [fn, tp]]
            txt = [[f"TN  {tn}", f"FP  {fp}"], [f"FN  {fn}", f"TP  {tp}"]]

            fig_cm = go.Figure(data=go.Heatmap(
                z=z, x=["Pred: Normal", "Pred: Attack"], y=["Real: Normal", "Real: Attack"],
                text=txt, texttemplate="%{text}",
                textfont={"size": 13, "color": "#e6edf3"},
                colorscale=[[0, "#161b22"], [0.5, "#1f3d5c"], [1, "#1f6feb"]],
                showscale=False, hoverinfo="skip"
            ))
            fig_cm.update_layout(
                height=180, margin=dict(t=5, b=5, l=5, r=5),
                paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                font=dict(color="#7d8590", size=11, family="Inter"),
                yaxis=dict(autorange="reversed"),
            )
            st.plotly_chart(fig_cm, use_container_width=True)

            st.markdown('<div class="sec-head">PERFORMANCE</div>', unsafe_allow_html=True)
            mode_class = f"mtag-{active}"
            mode_disp = MODE_LABELS.get(active, active)
            st.markdown(f"""
            <div class="m-row"><span class="m-key">Total Flows</span><span class="m-val">{total}</span></div>
            <div class="m-row"><span class="m-key">Processing Latency</span><span class="m-val">{lat}s</span></div>
            <div class="m-row"><span class="m-key">Accuracy</span><span class="m-val">{acc}%</span></div>
            <div class="m-row"><span class="m-key">Active Mode</span><span class="mtag {mode_class}">{mode_disp}</span></div>
            """, unsafe_allow_html=True)

            atypes = m.get("attack_type_counts", {})
            if atypes:
                st.markdown('<div class="sec-head" style="margin-top:12px;">ATTACK TYPES</div>', unsafe_allow_html=True)
                at_total = sum(atypes.values())
                at_html = ""
                for aname, cnt in sorted(atypes.items(), key=lambda x: -x[1]):
                    pct = round(cnt / at_total * 100, 1) if at_total > 0 else 0
                    at_html += f'<div class="m-row"><span class="m-key">{aname}</span><span class="m-val">{cnt} <span class="c-dim" style="font-weight:400;">({pct}%)</span></span></div>'
                st.markdown(at_html, unsafe_allow_html=True)

        with col_right:
            st.markdown('<div class="sec-head">SYSTEM STATUS</div>', unsafe_allow_html=True)
            alarm_cfg = {
                "green":  ("SECURE", "No anomaly detected", "alarm-green"),
                "yellow": ("SUSPICIOUS", "Monitoring threshold exceeded", "alarm-yellow"),
                "red":    ("CRITICAL", "High-confidence attack detected", "alarm-red"),
            }
            a_title, a_desc, a_cls = alarm_cfg.get(alarm, alarm_cfg["green"])

            st.markdown(f"""
            <div class="alarm-bar {a_cls}">
                <div style="font-weight:700;font-size:13px;">{a_title}</div>
                <div style="font-size:11px;opacity:0.7;margin-top:2px;">{a_desc}</div>
            </div>
            <div class="m-row"><span class="m-key">Red Alarms</span><span class="m-val c-red">{m.get('red_alarm_count', 0)}</span></div>
            <div class="m-row"><span class="m-key">Yellow Alarms</span><span class="m-val c-yellow">{m.get('yellow_alarm_count', 0)}</span></div>
            """, unsafe_allow_html=True)

            st.markdown('<div class="sec-head" style="margin-top:14px;">RECENT FLOWS</div>', unsafe_allow_html=True)
            recent = m.get("recent_flows", [])
            if recent:
                lines = ""
                for f in reversed(recent[-12:]):
                    t = f.get("time", "")[11:19]
                    pred = f.get("predicted", "?")
                    prob = f.get("probability", 0)
                    alv = f.get("alarm", "green")
                    ok = f.get("correct", False)

                    cc = "c-green" if ok else "c-red"
                    ac = {"red": "c-red", "yellow": "c-yellow"}.get(alv, "c-dim")

                    lines += f'<div class="log-line"><span class="c-dim">{t}</span> <span class="{cc}">{pred}</span> <span class="c-dim">{prob}%</span> <span class="{ac}">[{alv[0].upper()}]</span></div>'
                st.markdown(lines, unsafe_allow_html=True)
            else:
                st.markdown('<div class="log-line c-dim">Waiting for data...</div>', unsafe_allow_html=True)

            ahist = m.get("alarm_history", [])
            st.markdown('<div class="sec-head" style="margin-top:14px;">ALARM LOG</div>', unsafe_allow_html=True)
            if ahist:
                ahtml = ""
                for a in reversed(ahist[-8:]):
                    lv = a.get("level", "green")
                    t = a.get("time", "")[11:19]
                    prob = a.get("probability", 0)
                    lc = "c-red" if lv == "red" else "c-yellow"
                    ahtml += f'<div class="log-line"><span class="c-dim">{t}</span> <span class="{lc}">[{lv.upper()}]</span> <span class="c-dim">{prob}%</span></div>'
                st.markdown(ahtml, unsafe_allow_html=True)
            else:
                st.markdown('<div class="log-line c-dim">No alarms triggered.</div>', unsafe_allow_html=True)

    live_panels()
