# PCAP Visual Analyzer

**Project ID:** P04  
**Student:** Deacu Costin  
**University:** Ovidius University of Constanța  
**Email:** costin.deacu@365.univ-ovidius.ro

## 1. Project Overview

PCAP Visual Analyzer is a Python-based network traffic analysis application that processes PCAP and PCAPNG files and automatically generates an interactive HTML report.

The application is designed to help network analysts understand network communication, protocol distribution and traffic patterns through visual representations.

## 2. Main Features

### 2.1 Protocol Analysis
- Protocol hierarchy identification.
- Packet distribution by protocol.
- Traffic volume calculation.
- Interactive charts.

### 2.2 Network Conversation Analysis
- Identification of network conversations.
- Top 10 conversations.
- Source and destination IP addresses and ports.
- Network communication graph.

### 2.3 Traffic Timeline
- Packet distribution per second.
- Average packets per second.
- Identification of traffic peaks.
- 95th percentile threshold.

### 2.4 Network Information Extraction
- DNS domain extraction.
- HTTP Host extraction.
- TLS Server Name Indication (SNI) extraction.

## 3. Technologies

- Python 3.12
- Wireshark 4.6.10
- TShark
- PyShark
- Plotly
- NetworkX
- NumPy
- Pandas

## 4. Project Structure

```text
CSSVT_P04/
├── data/
├── reports/
├── screenshots/
├── src/
├── .venv/
├── main.py
├── marker.py
├── requirements.txt
├── test_capture.py
├── test_reader.py
├── test_protocols.py
├── test_conversations.py
├── test_timeline.py
└── test_extraction.py
```

## 5. Installation

Requirements:
- Python 3.12 or newer.
- Wireshark with TShark.
- Windows operating system.

Create a virtual environment:

```powershell
python -m venv .venv
```

Activate it:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install dependencies:

```powershell
pip install -r requirements.txt
```

## 6. Running the Application

Place the input capture in the `data` directory.

Activate the virtual environment and execute:

```powershell
python main.py
```

The application processes the capture and generates the final HTML report.

## 7. Generated Reports

The application generates the following reports:

- protocol_distribution.html
- protocol_volume.html
- network_communication_graph.html
- traffic_timeline.html
- traffic_extraction.html
- pcap_analysis_report.html

All reports are saved in the `reports` directory.

## 8. Demonstration Results

The initial demonstration capture contained 1,378 packets.

The analysis identified:
- 64 network conversations.
- 38 host communication links.
- 106 seconds of traffic.
- 5 detected traffic peaks.
- 37 DNS entries.
- 3 HTTP entries.
- 4 TLS SNI entries.

## 9. Limitations

- Encrypted traffic limits application-level visibility.
- DNS, HTTP and TLS extraction depends on the information available in the capture.
- Some TLS connections may not expose SNI.
- Results depend on the quality and duration of the input capture.
- Interactive charts may require an internet connection when external visualization resources are used.

## 10. Author

**Deacu Costin**  
Project P04  
Ovidius University of Constanța  
costin.deacu@365.univ-ovidius.ro