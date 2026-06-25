# Network Anomaly Simulation

This is a dockerized testbed for simulating and detecting network anomalies. It replays PCAP files and classifies the traffic using machine learning models in real-time.

## Dependencies

Before running, you need to add two things:
1. **CICFlowMeter**: Clone [CICFlowMeter](https://github.com/ahlashkari/CICFlowMeter), build it, and put the compiled folder into `target_system/` as `CICFlowMeter-master`.
2. **ML Models**: Put your own trained `binary_model.pkl` and `multiclass_model.pkl` files into the `control_api/` folder.

## How to Run

1. Put your `.pcap` files into `shared_data/pcaps/`.
2. Run `docker-compose up --build -d`
3. Go to `http://localhost:8501`

## Usage

Select a PCAP file from the dashboard menu and click Start. The system will start replaying the traffic and show live classification metrics.

## Notes

- **Initial Delay**: First flows appear after 5s. To change this, edit `CAPTURE_DURATION` in `pipeline_manager.py`.
- **Mixed Traffic**: Playing Attack and Benign traffic simultaneously is prevented by design to ensure accurate metrics. Starting one automatically stops the other.
- **Troubleshooting**: Make sure ports `8501`, `8080`, `8001`, and `8002` are free before starting docker.
- **Model Features**: Your models must be trained on CICFlowMeter features. Make sure you drop these identifier columns during your training to match the system: `Flow ID`, `Source IP`, `Destination IP`, `Source Port`, `Destination Port`, `Timestamp`, `Label`.
