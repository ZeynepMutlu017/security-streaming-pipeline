# Real-time Network Intrusion Detection Pipeline

**Work in progress** — Data Engineering Bootcamp final project (Veri Bilimi Okulu, 2026–2027)

A streaming security analytics pipeline that replays real network traffic from the **CIC-IDS2017** dataset through **Kafka**, detects attacks such as **brute force, port scans and DDoS** with rule-based **Spark Structured Streaming** jobs, and visualizes alerts in **Elasticsearch + Kibana**. Detection quality is evaluated against the dataset's ground-truth labels.


---

## Architecture

```
CSV replay producer ──▶ Kafka ──▶ Spark Structured Streaming ──▶ Elasticsearch ──▶ Kibana
     (Python)          (flows)     (clean → detect → alert)      (flows / alerts)  (dashboards)
```

1. **Producer** reads cleaned CIC-IDS2017 flow records, sorts them by event time and publishes them to Kafka as JSON.
2. **Spark Structured Streaming** consumes the topic, applies the same cleaning logic as the batch analysis and runs time-windowed detection rules.
3. **Elasticsearch** stores raw flows and generated alerts in separate indices.
4. **Kibana** provides dashboards for analysts: alert timeline, top offending IPs, attack-type distribution.

## Dataset

[CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) — Canadian Institute for Cybersecurity, University of New Brunswick. Five days of realistic network traffic with labelled attacks.

This project uses the **GeneratedLabelledFlows** CSVs, which include source/destination IPs and timestamps (the ML-ready `MachineLearningCSV` version drops these columns, which time-windowed detection rules require).


## Data quality findings

Full analysis: [`notebooks/01_data_quality.ipynb`](notebooks/01_data_quality.ipynb)

Before writing any detection rule, the dataset was profiled with Spark. Key findings:

- **Timestamps lack AM/PM.** Afternoon hours are stored in 12-hour format (`1:00` = 13:00) in all three files. This was verified, not assumed: attack labels line up with the official attack schedule only when hours 1–5 are read as 13–17. Fix: if hour < 8, add 12 hours.
- **TCP flag columns are unreliable.** `SYN Flag Count` is identical to `Fwd PSH Flags` in every row, which is impossible for real traffic (a known CICFlowMeter bug). Detection rules therefore rely on **behaviour** rather than flags.
- **All NaN/Infinity values share one root cause:** division by zero in zero-duration flows (`Flow Bytes/s`, `Flow Packets/s`).
- **Rare impossible values (<0.1% of rows):** 55 negative flow durations; overflow errors (huge negative values) in header length and `min_seg_size_forward` columns.
- **Redundant columns:** 10 constant (all-zero) columns, a duplicated `Fwd Header Length` column, and several exact duplicates.
- **Other checks:** column names contain leading spaces; `Flow ID` is not unique; 10,654 distinct IPs, all valid IPv4; labels are clean; 7 exact duplicate rows.
- **Class balance varies strongly by file** (3% vs ~56% attacks), so evaluation metrics will be reported per file / attack type.

**Cleaning decisions:** strip column names, parse and fix timestamps into `event_time`, drop rows with negative duration and exact duplicates, drop constant/duplicate/unreliable columns, and avoid the provided rate columns.

## Cleaning

Full notebook: [`notebooks/02_cleaning.ipynb`](notebooks/02_cleaning.ipynb)

- **Rows:** 958,121 → **958,059**. The 55 rows with negative duration (all BENIGN) and 7 exact duplicates were dropped; no attack flows were lost.
- **Timestamps:** parsed and corrected into `event_time` (hours below 8 shifted by +12).
- **Columns:** 85 → 13, renamed to snake_case for Kafka/Elasticsearch compatibility. Constant, duplicate and unreliable columns are excluded.
- **Output:** `data/processed/flows_clean` (Parquet).

**Validation against the official attack schedule**

| Attack | Official | Data (`event_time`) | Flows |
|---|---|---|---|
| FTP-Patator | 09:20–10:20 | 09:17–10:30 | 7,938 |
| SSH-Patator | 14:00–15:00 | 14:09–15:11 | 5,897 |
| PortScan | 13:55–15:29 | 13:05–15:23 | 158,930 |
| DDoS | 15:56–16:16 | 15:56–16:16 | 128,027 |

- Attack windows match the schedule within a few minutes.
- Only 8 PortScan flows appear before 13:55; they look like preliminary test connections from the attacker. Labels are not modified.
- Because of NAT, the attacker appears as **172.16.0.1** (the firewall's internal address) inside the network, so alerts will report this IP.

**Clean dataset schema**

| Column | Type | Description |
|---|---|---|
| `event_time` | timestamp | Flow start time (minute resolution, AM/PM corrected) |
| `src_ip`, `dst_ip` | string | Source / destination IP |
| `src_port`, `dst_port` | int | Source / destination port |
| `protocol` | int | 6 = TCP, 17 = UDP, 0 = other |
| `duration_us` | int | Flow duration in microseconds |
| `fwd_packets`, `bwd_packets` | int | Packets in forward / backward direction |
| `fwd_bytes`, `bwd_bytes` | long | Bytes in forward / backward direction |
| `label` | string | Ground-truth label (BENIGN or attack type) |
| `source_file` | string | Original CSV file |

## Detection rules

Full notebook: [`notebooks/03_detection_prototyping.ipynb`](notebooks/03_detection_prototyping.ipynb)

The rules were prototyped in batch on the clean dataset before moving to streaming. Traffic is grouped **per source IP in 1-minute tumbling windows** (56,162 windows, 176 of them contain attack flows), and thresholds were derived from the data by comparing BENIGN and attack windows.

**Window features**

| Feature | Description |
|---|---|
| `flows` | Number of flows |
| `client_dst_ports` | Distinct destination ports, counting only flows with `src_port >= 1024` (excludes server responses) |
| `ftp_ssh_flows` | Flows to port 21 or 22 |

**Rules** (evaluated in priority order)

| Priority | Rule | Condition | Target label |
|---|---|---|---|
| 1 | Port scan | `client_dst_ports >= 500` | PortScan |
| 2 | Brute force | `ftp_ssh_flows >= 20` and `ftp_ssh_flows / flows >= 0.8` | FTP-Patator, SSH-Patator |
| 3 | DoS / DDoS | `flows >= 2000` | DDoS |

**Window-level results**

| Rule | TP | FP | FN | Precision | Recall |
|---|---|---|---|---|---|
| Brute force | 123 | 0 | 4 | 1.000 | 0.969 |
| Port scan | 11 | 0 | 16 | 1.000 | 0.407 |
| DoS / DDoS | 20 | 2 | 2 | 0.909 | 0.909 |

- No attack was reported as the wrong attack type.
- Only 2 false alarms among 55,986 BENIGN windows: heavy legitimate traffic from 192.168.10.14 and the DDoS targeted server's own response traffic.

**Attack-level results:** all four attack types were detected.

| Attack | First labelled flow | First alert |
|---|---|---|
| FTP-Patator | 09:17 | 09:19 (official start 09:20) |
| SSH-Patator | 14:09 | 14:09 |
| PortScan | 13:05 | 14:51 |
| DDoS | 15:56 | 15:56 |

**Key observations**

- **Server responses look like scans.** A BENIGN window with 1,894 distinct destination ports is the DDoS targeted server (192.168.10.50) answering attack traffic: 2,022 of its 2,085 flows come from source port 80. Counting only client-side flows (`src_port >= 1024`) removes it.
- **Nmap's footprint.** With the firewall off (14:51–15:23), scan windows reach ~1,000 distinct ports per minute, matching Nmap's default top 1,000 ports. The busiest BENIGN window reaches 193, so the threshold (500) sits well between the two.
- **Port scan phases.** Preliminary connections (13:05–13:52) and scanning with the firewall on (13:55–14:16, only 5 ports visible behind the firewall) do not look like scans in this capture. This drives the low window-level recall; scans that reach the network are detected in their first minute.
- **Brute force vs. scan.** During the firewall-on phase, scan windows reach 20+ flows to port 21/22. The ratio condition (`>= 0.8`) prevents them from being reported as brute force.

**Limitations**

- Thresholds are tuned on this dataset; round values were chosen to avoid overfitting.
- A slow scan touching fewer than 500 ports per minute would be missed.
- The DoS/DDoS rule works per source IP. In this capture the three DDoS attackers appear behind a single NAT address (172.16.0.1), so the attack looks like a single-source DoS. A real distributed attack from many IPs would need a per-destination rule.

## Tech stack

Kafka 4.1 · Spark 4.1 (PySpark, Structured Streaming) · Elasticsearch 9.1 · Kibana 9.1 · Docker Compose · JupyterLab

## Project structure

```
security-streaming-pipeline/
├── data/                         # Raw CSVs and processed Parquet (not committed)
│   └── processed/flows_clean/    # Output of 02_cleaning
├── notebooks/
│   ├── 01_data_quality.ipynb           # Data profiling, findings and cleaning decisions
│   ├── 02_cleaning.ipynb               # Cleaning, validation and Parquet export
│   └── 03_detection_prototyping.ipynb  # Window features, rule thresholds and evaluation
├── producer/                     # Kafka replay producer
├── spark_jobs/                   # Streaming detection jobs
├── kibana/                       # Exported dashboards
├── docker-compose.yml
└── README.md
```


## Getting started

### 1. Get the data

1. Download `GeneratedLabelledFlows.zip` from the [official dataset page](https://www.unb.ca/cic/datasets/ids-2017.html).
2. Extract these three CSV files into `data/`:
   - `Tuesday-WorkingHours.pcap_ISCX.csv`
   - `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv`
   - `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv`.

> **Windows note:** the folder inside the zip is named `TrafficLabelling ` with a trailing space, which Windows Explorer and PowerShell cannot extract. Extract the needed files directly with Python instead:
>
> ```bash
> python -c "import zipfile; z=zipfile.ZipFile('GeneratedLabelledFlows.zip'); [open('data/'+n.split('/')[-1],'wb').write(z.read(n)) for n in z.namelist() if n.split('/')[-1].startswith(('Tuesday','Friday-WorkingHours-Afternoon'))]"
> ```

### 2. Start the services

```bash
docker compose up -d
```

| Service | URL |
|---|---|
| JupyterLab (Spark) | http://localhost:8888 |
| Spark UI | http://localhost:4040 |
| Elasticsearch | http://localhost:9200 |
| Kibana | http://localhost:5601 |

Kafka is available at `localhost:9092` from the host and `kafka:29092` from other containers. The project folders are mounted into the Spark container under `/opt/project`.

> Allocate at least 8 GB of memory to Docker. Security is disabled for Elasticsearch and JupyterLab runs without a token — **local development only**.

### 3. Run the notebooks

Open JupyterLab and run the notebooks in order: `01_data_quality.ipynb`, `02_cleaning.ipynb` and `03_detection_prototyping.ipynb`. The second notebook writes the clean dataset to `data/processed/flows_clean`, which the third notebook reads.

## Roadmap

- [x] Project setup and Docker infrastructure (Kafka, Spark, Elasticsearch, Kibana)
- [x] Data quality analysis and cleaning decisions
- [x] Cleaning notebook and clean Parquet dataset
- [x] Detection rule prototyping and threshold selection (batch)
- [ ] Kafka replay producer
- [ ] Spark streaming job: Kafka → Elasticsearch
- [ ] Streaming detection rules: brute force, port scan, DDoS
- [ ] Kibana dashboards
- [ ] Evaluation against ground-truth labels

## Acknowledgements

- Spark image (`veribilimiokulu/pyspark`) and parts of the Kafka configuration are based on the Veri Bilimi Okulu Data Engineering Bootcamp environment.
- Dataset: Iman Sharafaldin, Arash Habibi Lashkari, and Ali A. Ghorbani, "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization", *ICISSP*, Portugal, January 2018.